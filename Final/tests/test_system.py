import copy
from hashlib import sha256
import json
from pathlib import Path
import pytest
from crypto.keys import KeyBundle, b64, canonical
from crypto.vault import encrypt_file, open_record, make_grant
from monitor.agent import Notifier, ResourceMonitor
from web.app import create_app
from web.models import Store
from web.services import VaultService, VaultError

PASSWORD = "Correct lab password 123!"


def test_password_salts_lockout_expiry_and_logout(tmp_path):
    now = [1000.0]
    sent = []
    notifier = Notifier(deliver=sent.append)
    service = VaultService(Store(tmp_path), notifier=notifier, clock=lambda: now[0], lock_seconds=30)
    service.register("alice", PASSWORD); service.register("bob", PASSWORD)
    with service.store.connect() as db:
        rows = db.execute("SELECT password FROM users").fetchall()
        assert rows[0][0] != rows[1][0] and PASSWORD not in rows[0][0]
    for _ in range(5):
        with pytest.raises(VaultError): service.login("alice", "wrong")
    assert len(sent) == 1
    with pytest.raises(VaultError) as error: service.login("alice", PASSWORD)
    assert error.value.status == 429
    now[0] += 31
    token = service.login("alice", PASSWORD)["token"]
    assert service.authenticate(token)["username"] == "alice"
    service.logout(token)
    with pytest.raises(VaultError): service.authenticate(token)
    token = service.login("alice", PASSWORD)["token"]
    now[0] += 3601
    with pytest.raises(VaultError): service.authenticate(token)
    assert service.store.verify_audit()


def test_ciphertext_acl_share_revoke_and_replay(service, accounts, tmp_path):
    bundles, _ = accounts
    source = tmp_path / "confidential.txt"
    plaintext = b"TOP SECRET contents never stored by the server" * 20000
    source.write_bytes(plaintext)
    directory = tmp_path / "encrypted"
    record = encrypt_file(source, "alice", bundles["alice"], directory)
    file_id = service.begin_upload("alice", record)["file_id"]
    with pytest.raises(VaultError): service.finish_upload("alice", file_id)
    with pytest.raises(VaultError): service.get_record("bob", file_id)
    for index in range(record["manifest"]["chunk_count"]):
        service.put_chunk("alice", file_id, index, (directory / f"{index}.bin").read_bytes())
    service.finish_upload("alice", file_id)
    with pytest.raises(VaultError): service.put_chunk("alice", file_id, 0, (directory / "0.bin").read_bytes())
    for path in service.store.blobs.rglob("*.bin"):
        assert plaintext[:64] not in path.read_bytes()
    with service.store.connect() as db:
        assert source.name not in db.execute("SELECT record FROM files").fetchone()[0]
    key, _ = open_record(record, bundles["alice"], "alice", bundles["alice"].public())
    grant = make_grant(record["manifest"], bundles["alice"], "bob", bundles["bob"].public(), key, 0)
    service.share("alice", file_id, grant)
    shared = service.get_record("bob", file_id)
    assert open_record(shared, bundles["bob"], "bob", bundles["alice"].public())[0] == key
    with pytest.raises(VaultError): service.get_chunk("carol", file_id, 0)
    with pytest.raises(VaultError): service.share("bob", file_id, grant)
    payload = {"action": "revoke", "file_id": file_id, "recipient": "bob", "acl_version": 1}
    signed = {"payload": payload, "signature": b64(bundles["alice"].sign(canonical(payload)))}
    service.revoke("alice", file_id, signed)
    with pytest.raises(VaultError): service.get_chunk("bob", file_id, 0)
    with pytest.raises(VaultError): service.share("alice", file_id, grant)
    with pytest.raises(VaultError): service.revoke("alice", file_id, signed)
    assert service.list_files("bob") == []
    assert service.store.verify_audit()
    with service.store.connect(write=True) as db: db.execute("UPDATE audit SET actor='tampered' WHERE id=1")
    assert not service.store.verify_audit()


def test_reject_forged_records_and_key_replacement(service, accounts, tmp_path):
    bundles, _ = accounts
    with pytest.raises(VaultError): service.publish_keys("alice", KeyBundle.generate().public())
    source = tmp_path / "a"; source.write_bytes(b"test")
    record = encrypt_file(source, "alice", bundles["alice"], tmp_path / "chunks")
    altered = copy.deepcopy(record); altered["manifest"]["chunks"][0]["sha256"] = "0" * 64
    with pytest.raises(VaultError): service.begin_upload("alice", altered)
    with pytest.raises(VaultError): service.begin_upload("bob", record)
    with pytest.raises(VaultError): service.get_chunk("alice", "../../etc/passwd", 0)
    private = {**bundles["alice"].public(), "d": "secret"}
    with pytest.raises(ValueError): service.publish_keys("alice", private)


def test_pending_cleanup_releases_quota(service, accounts, tmp_path):
    bundles, _ = accounts
    source = tmp_path / "pending"; source.write_bytes(b"pending upload")
    record = encrypt_file(source, "alice", bundles["alice"], tmp_path / "chunks")
    file_id = service.begin_upload("alice", record)["file_id"]
    assert service.pending_uploads("alice")[0]["id"] == file_id
    with pytest.raises(VaultError): service.cancel_upload("bob", file_id)
    service.cancel_upload("alice", file_id)
    assert service.pending_uploads("alice") == []
    assert not (service.store.blobs / file_id).exists()


def test_flask_rest_csrf_roles_and_cipher_chart(service, accounts, tmp_path):
    bundles, tokens = accounts
    app = create_app(service, secure=False)
    client = app.test_client()
    headers = {"Authorization": "Bearer " + tokens["alice"]}
    assert client.get("/api/files").status_code == 401
    assert client.get("/api/metrics", headers={"Authorization": "Bearer " + tokens["bob"]}).status_code == 403
    assert client.get("/api/metrics", headers=headers).status_code == 200
    assert client.post("/api/login", json=[]).status_code == 400
    assert client.post("/api/files", json={}, headers=headers).status_code == 400
    assert client.post("/api/files", json={"manifest": {"file_id": 42}, "signature": "", "grant": {}}, headers=headers).status_code == 400
    assert client.post("/api/register", json={"username": "bad", "password": "short"}).status_code == 400
    assert client.post("/login", data={"username": "alice", "password": PASSWORD}).status_code == 403
    assert client.get("/login").status_code == 200
    with client.session_transaction() as session: csrf = session["csrf"]
    result = client.post("/login", data={"username": "alice", "password": PASSWORD, "csrf": csrf})
    assert result.status_code == 302
    assert b"CPU" in client.get("/").data
    client.get("/cipher-lab")
    with client.session_transaction() as session: csrf = session["csrf"]
    result = client.post("/cipher-lab", data={"csrf": csrf, "text": "ATTACK", "key": "3", "algorithm": "Caesar", "operation": "encrypt"})
    assert b"DWWDFN" in result.data and b"<svg" in result.data
    source = tmp_path / "rest.txt"; source.write_bytes(b"hello REST")
    record = encrypt_file(source, "alice", bundles["alice"], tmp_path / "enc")
    file_id = record["manifest"]["file_id"]
    assert client.post("/api/files", json=record, headers=headers).status_code == 201
    data = (tmp_path / "enc/0.bin").read_bytes()
    assert client.put(f"/api/files/{file_id}/chunks/0", data=data, headers=headers).status_code == 200
    assert client.post(f"/api/files/{file_id}/finish", headers=headers).status_code == 200
    assert client.get(f"/api/files/{file_id}/chunks/0", headers=headers).data == data
    assert client.get(f"/api/files/{file_id}", headers=headers).json["manifest"] == record["manifest"]
    assert "nosniff" == result.headers["X-Content-Type-Options"]


def test_telegram_cooldown_without_sending_and_psutil():
    now, sent = [0.0], []
    notifier = Notifier(clock=lambda: now[0], deliver=sent.append, cooldown=300)
    assert notifier.alert("login", "one")
    assert not notifier.alert("login", "two")
    now[0] += 31
    assert notifier.alert("resource", "three")
    now[0] += 270
    assert notifier.alert("login", "four")
    assert sent == ["one", "three", "four"]
    sample = ResourceMonitor(Notifier()).sample()
    assert 0 <= sample["ram_percent"] <= 100 and sample["process_rss"] > 0
