from concurrent.futures import ThreadPoolExecutor
import json
import socket
import struct
import threading
import pytest
import requests
from cryptography.exceptions import InvalidTag
from crypto.keys import KeyBundle, fingerprint, b64, unb64
from crypto.vault import encrypt_file, CHUNK_SIZE
from network.client import VaultClient, SocketClient
from network.protocol import SecureChannel, receive_frame, MAX_FRAME
from network.identity import initialize
from web.services import VaultError

PASSWORD = "Correct lab password 123!"


def make_client(server, tmp_path, name):
    client = VaultClient(server["url"], server["ca"], server["info"], KeyBundle.generate(), tmp_path / (name + "-trust.json"))
    client.register(name, PASSWORD)
    return client


def test_https_socket_share_revoke_tamper_and_pins(live_server, tmp_path):
    alice = make_client(live_server, tmp_path, "alice")
    bob = make_client(live_server, tmp_path, "bob")
    carol = make_client(live_server, tmp_path, "carol")
    try:
        source = tmp_path / "sensitive.txt"; source.write_bytes(b"private data" * 50000)
        uploaded = alice.upload(source)
        file_id = uploaded["file_id"]
        assert uploaded["chunks"] > 1
        assert alice.list_files()[0]["id"] == file_id
        with pytest.raises(ValueError): alice.share(file_id, "bob")
        alice.trust("bob", fingerprint(bob.bundle.public()))
        alice.share(file_id, "bob")
        bob.trust("alice", fingerprint(alice.bundle.public()))
        downloaded = tmp_path / "downloaded"
        bob.download(file_id, downloaded, transport="rest")
        assert downloaded.read_bytes() == source.read_bytes()
        with pytest.raises(VaultError): carol.download(file_id, tmp_path / "unauthorized")
        path = live_server["service"].store.blobs / file_id / "0.bin"
        original = path.read_bytes(); path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        with pytest.raises(ValueError): bob.download(file_id, downloaded)
        assert downloaded.read_bytes() == source.read_bytes()
        path.write_bytes(original)
        alice.revoke(file_id, "bob")
        assert bob.list_files() == []
        with pytest.raises(VaultError): bob.download(file_id, downloaded)
        info = live_server["info"]
        with pytest.raises(ValueError):
            with SocketClient("127.0.0.1", info["socket_port"], "0" * 64, alice.token): pass
        other = tmp_path / "other"; initialize(other)
        with pytest.raises(requests.exceptions.SSLError):
            requests.get(live_server["url"] + "/health", verify=str(other / "cert.pem"), timeout=5)
    finally:
        for client in (alice, bob, carol): client.close()


def test_three_simultaneous_authenticated_socket_clients(live_server, tmp_path):
    clients = [make_client(live_server, tmp_path, name) for name in ("user1", "user2", "user3")]
    barrier = threading.Barrier(3)
    def transfer(index):
        client = clients[index]
        source = tmp_path / f"source-{index}"
        source.write_bytes(bytes([index + 1]) * (CHUNK_SIZE + 37))
        directory = tmp_path / f"encrypted-{index}"
        record = encrypt_file(source, client.username, client.bundle, directory)
        with client.transport() as channel:
            # All three authenticated connections must be alive before transfers start.
            barrier.wait(timeout=15)
            file_id = channel.call("begin", record=record)["file_id"]
            for i in range(record["manifest"]["chunk_count"]):
                data = (directory / f"{i}.bin").read_bytes()
                channel.call("put", file_id=file_id, index=i, data=b64(data))
            channel.call("finish", file_id=file_id)
            assert channel.call("record", file_id=file_id)["manifest"] == record["manifest"]
            for i in range(record["manifest"]["chunk_count"]):
                assert unb64(channel.call("get", file_id=file_id, index=i)["data"]) == (directory / f"{i}.bin").read_bytes()
        client.download(file_id, tmp_path / f"download-{index}")
        assert (tmp_path / f"download-{index}").read_bytes() == source.read_bytes()
        return file_id
    try:
        with ThreadPoolExecutor(max_workers=3) as pool: ids = list(pool.map(transfer, range(3)))
        assert len(set(ids)) == 3
    finally:
        for client in clients: client.close()


def test_channel_replay_and_frame_bounds():
    a, b = socket.socketpair()
    try:
        a.settimeout(2); b.settimeout(2)
        sender = SecureChannel(a, b"secret" * 8, b"transcript")
        receiver = SecureChannel(b, b"secret" * 8, b"transcript", server=True)
        sender.send({"hello": 1})
        assert receiver.receive() == {"hello": 1}
        sender.send_sequence = 0  # Adversarial replay of an old sequence number.
        sender.send({"hello": 1})
        with pytest.raises(InvalidTag): receiver.receive()
        a.sendall(struct.pack(">I", MAX_FRAME + 1))
        with pytest.raises(ValueError): receive_frame(b)
    finally: a.close(); b.close()


def test_lab_port_scanner_on_local_server(live_server):
    from lab.port_scanner import scan
    port = live_server["info"]["socket_port"]
    assert scan("127.0.0.1", [port])["ports"][0]["status"] == "open"
