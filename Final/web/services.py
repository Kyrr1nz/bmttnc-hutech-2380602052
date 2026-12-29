"""Authorization and ciphertext persistence shared by REST and socket transports."""
from hashlib import sha256, scrypt
from hmac import compare_digest
import json
import os
import re
import secrets
import sqlite3
import shutil
import tempfile
import time
import uuid
from crypto.keys import canonical, b64, unb64, fingerprint, validate_public, verify
from crypto.vault import validate_manifest


class VaultError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    result = scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024 * 1024)
    return b64(salt) + ":" + b64(result)


def password_ok(password, stored):
    return compare_digest(password_hash(password, unb64(stored.split(":")[0])), stored)


class VaultService:
    def __init__(self, store, notifier=None, lock_seconds=300, max_failures=5, clock=time.time):
        self.store, self.notifier = store, notifier
        self.lock_seconds, self.max_failures, self.clock = lock_seconds, max_failures, clock
        self.dummy_hash = password_hash(secrets.token_urlsafe(32))

    @staticmethod
    def validate_credentials(username, password):
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_-]{3,32}", username):
            raise VaultError("Tên đăng nhập gồm 3-32 ký tự A-Z, a-z, 0-9, _ hoặc -.")
        if not isinstance(password, str) or not 10 <= len(password) <= 256:
            raise VaultError("Mật khẩu dài 10-256 ký tự.")

    def register(self, username, password, admin=False):
        self.validate_credentials(username, password)
        hashed = password_hash(password)
        try:
            with self.store.connect(write=True) as db:
                db.execute("INSERT INTO users(username,password,admin) VALUES(?,?,?)", (username, hashed, int(admin)))
                self.store.audit(db, "register", username)
        except sqlite3.IntegrityError as exc: raise VaultError("Tên đăng nhập đã được sử dụng.", 409) from exc
        return {"username": username}

    def login(self, username, password):
        if not isinstance(username, str) or len(username) > 32 or not isinstance(password, str) or len(password) > 256:
            raise VaultError("Thông tin đăng nhập không đúng.", 401)
        error, result, alert = None, None, False
        with self.store.connect(write=True) as db:
            row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            now = self.clock()
            if row and row["locked_until"] > now:
                self.store.audit(db, "login_locked", username)
                error = VaultError("Thông tin đăng nhập không đúng hoặc tài khoản tạm khóa.", 429)
            elif not password_ok(password, row["password"] if row else self.dummy_hash):
                failed = (row["failed"] if row and not row["locked_until"] else 0) + 1
                if row:
                    until = now + self.lock_seconds if failed >= self.max_failures else 0
                    db.execute("UPDATE users SET failed=?,locked_until=? WHERE username=?", (failed, until, username))
                self.store.audit(db, "login_failed", username, failed=failed)
                alert = bool(row and failed >= self.max_failures)
                error = VaultError("Thông tin đăng nhập không đúng hoặc tài khoản tạm khóa.", 401)
            else:
                db.execute("UPDATE users SET failed=0,locked_until=0 WHERE username=?", (username,))
                token = secrets.token_urlsafe(32)
                db.execute("DELETE FROM tokens WHERE expires<=?", (now,))
                db.execute("INSERT INTO tokens VALUES(?,?,?)", (sha256(token.encode()).hexdigest(), username, now + 3600))
                self.store.audit(db, "login_ok", username)
                result = {"token": token, "username": username, "admin": bool(row["admin"]), "expires_in": 3600}
        if alert and self.notifier: self.notifier.alert("login:" + username, "Vault: tài khoản " + username + " tạm khóa do đăng nhập sai.")
        if error: raise error
        return result

    def authenticate(self, token):
        if not isinstance(token, str) or len(token) > 128: raise VaultError("Cần đăng nhập.", 401)
        with self.store.connect() as db:
            row = db.execute("SELECT u.* FROM tokens t JOIN users u ON u.username=t.username WHERE t.digest=? AND t.expires>?",
                             (sha256(token.encode()).hexdigest(), self.clock())).fetchone()
        if not row: raise VaultError("Phiên không hợp lệ hoặc hết hạn.", 401)
        return dict(row)

    def logout(self, token):
        with self.store.connect(write=True) as db:
            db.execute("DELETE FROM tokens WHERE digest=?", (sha256(token.encode()).hexdigest(),))

    def publish_keys(self, user, public):
        validate_public(public)
        with self.store.connect(write=True) as db:
            row = db.execute("SELECT public FROM users WHERE username=?", (user,)).fetchone()
            if row[0] and json.loads(row[0]) != public:
                raise VaultError("Tài khoản đã gắn khóa khác. Không hỗ trợ thay khóa tại chỗ.", 409)
            db.execute("UPDATE users SET public=? WHERE username=?", (canonical(public).decode(), user))
            self.store.audit(db, "publish_key", user, fingerprint=fingerprint(public))
        return {"fingerprint": fingerprint(public)}

    def public_key(self, user):
        with self.store.connect() as db: return self._public(db, user)

    @staticmethod
    def _public(db, user):
        if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9_-]{3,32}", user):
            raise VaultError("Tên người dùng không hợp lệ.")
        row = db.execute("SELECT public FROM users WHERE username=?", (user,)).fetchone()
        if not row or not row[0]: raise VaultError("Người dùng chưa công bố khóa.", 404)
        return json.loads(row[0])

    @staticmethod
    def _id(file_id):
        try:
            if str(uuid.UUID(file_id)) != file_id: raise ValueError()
        except (ValueError, TypeError, AttributeError) as exc: raise VaultError("ID tệp sai.") from exc
        return file_id

    def _file(self, db, user, file_id, owner=False, ready=True):
        self._id(file_id)
        row = db.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        if not row or (owner and row["owner"] != user) or (ready and not row["ready"]):
            raise VaultError("Không tìm thấy tệp hoặc không có quyền.", 404)
        if not owner and not db.execute("SELECT 1 FROM grants WHERE file_id=? AND recipient=?", (file_id, user)).fetchone():
            raise VaultError("Không tìm thấy tệp hoặc không có quyền.", 404)
        return row

    def _check_grant(self, db, m, grant, recipient, acl_version):
        if not isinstance(grant, dict) or set(grant) != {"payload", "signature"}: raise VaultError("Grant không hợp lệ.")
        payload = grant["payload"]
        expected = {"file_id", "manifest_hash", "recipient", "key_id", "acl_version", "wrapped"}
        if not isinstance(payload, dict) or set(payload) != expected: raise VaultError("Grant không hợp lệ.")
        public = self._public(db, recipient)
        if (payload["recipient"] != recipient or payload["file_id"] != m["file_id"]
            or payload["manifest_hash"] != sha256(canonical(m)).hexdigest()
            or payload["key_id"] != fingerprint(public) or type(payload["acl_version"]) is not int
            or payload["acl_version"] != acl_version): raise VaultError("Grant lỗi hoặc phiên bản ACL cũ.", 409)
        if len(canonical(payload["wrapped"])) > 4096: raise VaultError("Envelope quá lớn.")
        if not verify(self._public(db, m["owner"]), canonical(payload), unb64(grant["signature"])):
            raise VaultError("Chữ ký grant sai.")

    def begin_upload(self, user, record):
        if not isinstance(record, dict) or set(record) != {"manifest", "signature", "grant"}: raise VaultError("Record sai.")
        m = validate_manifest(record["manifest"])
        if m["owner"] != user: raise VaultError("Chủ tệp sai.", 403)
        size = sum(c["size"] for c in m["chunks"])
        with self.store.connect(write=True) as db:
            public = self._public(db, user)
            if m["key_id"] != fingerprint(public) or not verify(public, canonical(m), unb64(record["signature"])):
                raise VaultError("Chữ ký manifest sai.")
            self._check_grant(db, m, record["grant"], user, 0)
            quota = db.execute("SELECT COALESCE(SUM(bytes),0),SUM(ready=0),COUNT(*) FROM files WHERE owner=?", (user,)).fetchone()
            if quota[0] + size > 512 * 1024 * 1024 or (quota[1] or 0) >= 5 or quota[2] >= 1000:
                raise VaultError("Vượt quota 512 MiB, 1.000 tệp hoặc 5 upload chưa hoàn tất.", 413)
            if db.execute("SELECT 1 FROM files WHERE id=?", (m["file_id"],)).fetchone():
                raise VaultError("ID tệp đã tồn tại.", 409)
            stored = {"manifest": m, "signature": record["signature"]}
            db.execute("INSERT INTO files(id,owner,record,bytes,created) VALUES(?,?,?,?,?)",
                       (m["file_id"], user, canonical(stored).decode(), size, self.clock()))
            db.execute("INSERT INTO grants VALUES(?,?,?)", (m["file_id"], user, canonical(record["grant"]).decode()))
            (self.store.blobs / m["file_id"]).mkdir(mode=0o700, exist_ok=True)
            self.store.audit(db, "upload_begin", user, file_id=m["file_id"], bytes=size)
        return {"file_id": m["file_id"]}

    def pending_uploads(self, user):
        with self.store.connect() as db:
            return [dict(row) for row in db.execute("SELECT id,bytes,created FROM files WHERE owner=? AND ready=0", (user,))]

    def cancel_upload(self, user, file_id):
        with self.store.connect(write=True) as db:
            row = self._file(db, user, file_id, owner=True, ready=False)
            if row["ready"]: raise VaultError("Không hủy tệp đã hoàn tất.", 409)
            db.execute("DELETE FROM grants WHERE file_id=?", (file_id,))
            db.execute("DELETE FROM files WHERE id=?", (file_id,))
            shutil.rmtree(self.store.blobs / file_id, ignore_errors=True)
            self.store.audit(db, "upload_cancel", user, file_id=file_id)
        return {"cancelled": file_id}

    def put_chunk(self, user, file_id, index, data):
        with self.store.connect(write=True) as db:
            row = self._file(db, user, file_id, owner=True, ready=False)
            if row["ready"]: raise VaultError("Tệp hoàn tất là bất biến.", 409)
            m = json.loads(row["record"])["manifest"]
            if type(index) is not int or not 0 <= index < m["chunk_count"]: raise VaultError("Index sai.")
            expected = m["chunks"][index]
            if not isinstance(data, bytes) or len(data) != expected["size"] or sha256(data).hexdigest() != expected["sha256"]:
                raise VaultError("SHA-256 hoặc kích thước chunk sai.")
            target = self.store.blobs / file_id / f"{index}.bin"
            fd, temp = tempfile.mkstemp(dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as stream: stream.write(data)
                os.replace(temp, target)
            finally:
                if os.path.exists(temp): os.unlink(temp)
        return {"index": index}

    def finish_upload(self, user, file_id):
        with self.store.connect(write=True) as db:
            row = self._file(db, user, file_id, owner=True, ready=False)
            m = json.loads(row["record"])["manifest"]
            for i, expected in enumerate(m["chunks"]):
                path = self.store.blobs / file_id / f"{i}.bin"
                if not path.exists() or path.stat().st_size != expected["size"] or sha256(path.read_bytes()).hexdigest() != expected["sha256"]:
                    raise VaultError("Thiếu hoặc sai chunk; chưa công bố tệp.", 409)
            db.execute("UPDATE files SET ready=1 WHERE id=?", (file_id,))
            self.store.audit(db, "upload_finish", user, file_id=file_id)
        return {"file_id": file_id, "ready": True}

    def list_files(self, user):
        with self.store.connect() as db:
            rows = db.execute("SELECT f.id,f.owner,f.bytes,f.created,f.acl_version FROM files f JOIN grants g ON f.id=g.file_id WHERE g.recipient=? AND f.ready=1 ORDER BY f.created DESC", (user,))
            result = []
            for row in rows:
                item = dict(row)
                item["recipients"] = [r[0] for r in db.execute("SELECT recipient FROM grants WHERE file_id=?", (row["id"],))] if row["owner"] == user else []
                result.append(item)
            return result

    def get_record(self, user, file_id):
        with self.store.connect(write=True) as db:
            row = self._file(db, user, file_id)
            grant = db.execute("SELECT envelope FROM grants WHERE file_id=? AND recipient=?", (file_id, user)).fetchone()[0]
            self.store.audit(db, "download_begin", user, file_id=file_id)
            return {**json.loads(row["record"]), "grant": json.loads(grant), "acl_version": row["acl_version"]}

    def get_chunk(self, user, file_id, index):
        with self.store.connect() as db:
            row = self._file(db, user, file_id)
            m = json.loads(row["record"])["manifest"]
            if type(index) is not int or not 0 <= index < m["chunk_count"]: raise VaultError("Index sai.")
            path = self.store.blobs / file_id / f"{index}.bin"
            if not path.exists(): raise VaultError("Chunk trên máy chủ bị thiếu.", 409)
            return path.read_bytes()

    def share(self, user, file_id, grant):
        with self.store.connect(write=True) as db:
            row = self._file(db, user, file_id, owner=True)
            recipient = grant["payload"]["recipient"]
            if recipient == user: raise VaultError("Không thay grant của chủ tệp.")
            self._check_grant(db, json.loads(row["record"])["manifest"], grant, recipient, row["acl_version"])
            db.execute("INSERT INTO grants VALUES(?,?,?) ON CONFLICT(file_id,recipient) DO UPDATE SET envelope=excluded.envelope",
                       (file_id, recipient, canonical(grant).decode()))
            db.execute("UPDATE files SET acl_version=acl_version+1 WHERE id=?", (file_id,))
            self.store.audit(db, "share", user, file_id=file_id, recipient=recipient)
        return {"shared": recipient}

    def revoke(self, user, file_id, signed):
        payload = signed["payload"]
        if not isinstance(payload, dict): raise VaultError("Payload thu hồi không hợp lệ.")
        with self.store.connect(write=True) as db:
            row = self._file(db, user, file_id, owner=True)
            if (set(payload) != {"action", "file_id", "recipient", "acl_version"}
                or payload["action"] != "revoke" or payload["file_id"] != file_id
                or payload["acl_version"] != row["acl_version"] or payload["recipient"] == user):
                raise VaultError("Yêu cầu thu hồi lỗi hoặc ACL cũ.", 409)
            if not verify(self._public(db, user), canonical(payload), unb64(signed["signature"])):
                raise VaultError("Chữ ký thu hồi sai.")
            db.execute("DELETE FROM grants WHERE file_id=? AND recipient=?", (file_id, payload["recipient"]))
            db.execute("UPDATE files SET acl_version=acl_version+1 WHERE id=?", (file_id,))
            self.store.audit(db, "revoke", user, file_id=file_id, recipient=payload["recipient"])
        return {"revoked": payload["recipient"]}
