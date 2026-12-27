"""Length-prefixed frames with authenticated ephemeral DH and directional AEAD."""
from hashlib import sha256
from hmac import compare_digest
import json
import secrets
import struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from crypto import dh
from crypto.keys import b64, unb64, canonical, ec_public, load_ec_public, derive

MAX_FRAME = 2 * 1024 * 1024


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk: raise ConnectionError("Kết nối đóng giữa khung tin.")
        data.extend(chunk)
    return bytes(data)


def send_frame(sock, data):
    if not 1 <= len(data) <= MAX_FRAME: raise ValueError("Khung tin quá lớn hoặc rỗng.")
    sock.sendall(struct.pack(">I", len(data)) + data)


def receive_frame(sock, limit=MAX_FRAME):
    size = struct.unpack(">I", read_exact(sock, 4))[0]
    if not 1 <= size <= limit: raise ValueError("Khung tin vượt giới hạn.")
    return read_exact(sock, size)


def validate_hello(hello):
    if (not isinstance(hello, dict) or set(hello) != {"v", "group", "public", "nonce"}
        or hello["v"] != 1 or hello["group"] != dh.GROUP): raise ValueError("Handshake sai phiên bản/nhóm.")
    if not isinstance(hello["public"], str) or not 1 <= len(hello["public"]) <= 768:
        raise ValueError("Khóa DH sai độ dài.")
    if len(unb64(hello["nonce"])) != 32: raise ValueError("Nonce handshake sai.")
    return int(hello["public"], 16)


def make_hello(public):
    return {"v": 1, "group": dh.GROUP, "public": format(public, "x"), "nonce": b64(secrets.token_bytes(32))}


class SecureChannel:
    def __init__(self, sock, shared_secret, transcript, server=False):
        self.sock, self.transcript_hash = sock, sha256(transcript).digest()
        material = derive(shared_secret, self.transcript_hash, b"vault-channel-v1", 64)
        c2s, s2c = material[:32], material[32:]
        self.sender = AESGCM(s2c if server else c2s)
        self.receiver = AESGCM(c2s if server else s2c)
        self.send_sequence = self.receive_sequence = 0

    def send(self, value):
        if self.send_sequence >= 2**64: raise ValueError("Hết bộ đếm phiên.")
        seq = self.send_sequence.to_bytes(8, "big")
        ciphertext = self.sender.encrypt(b"\0" * 4 + seq, canonical(value), self.transcript_hash + seq)
        send_frame(self.sock, ciphertext)
        self.send_sequence += 1

    def receive(self):
        if self.receive_sequence >= 2**64: raise ValueError("Hết bộ đếm phiên.")
        seq = self.receive_sequence.to_bytes(8, "big")
        raw = self.receiver.decrypt(b"\0" * 4 + seq, receive_frame(self.sock), self.transcript_hash + seq)
        value = json.loads(raw)
        self.receive_sequence += 1
        if not isinstance(value, dict): raise ValueError("Thông điệp phải là object JSON.")
        return value


def server_handshake(sock, signing_key):
    client = json.loads(receive_frame(sock, 8192))
    peer = validate_hello(client)
    private, public = dh.generate()
    secret = dh.shared(private, peer)
    server = make_hello(public)
    transcript = canonical({"client": client, "server": server})
    signature = signing_key.sign(transcript, ec.ECDSA(hashes.SHA256()))
    send_frame(sock, canonical({"hello": server, "identity": ec_public(signing_key), "signature": b64(signature)}))
    return SecureChannel(sock, secret, transcript, server=True)


def client_handshake(sock, expected_fingerprint):
    if not isinstance(expected_fingerprint, str) or len(expected_fingerprint) != 64:
        raise ValueError("Cần fingerprint máy chủ đã kiểm tra qua kênh tin cậy.")
    private, public = dh.generate()
    client = make_hello(public)
    send_frame(sock, canonical(client))
    response = json.loads(receive_frame(sock, 8192))
    identity = unb64(response["identity"])
    if not compare_digest(sha256(identity).hexdigest(), expected_fingerprint):
        raise ValueError("Fingerprint máy chủ sai. Có thể kết nối nhầm hoặc bị MITM.")
    peer = validate_hello(response["hello"])
    transcript = canonical({"client": client, "server": response["hello"]})
    load_ec_public(response["identity"]).verify(unb64(response["signature"]), transcript, ec.ECDSA(hashes.SHA256()))
    return SecureChannel(sock, dh.shared(private, peer), transcript)
