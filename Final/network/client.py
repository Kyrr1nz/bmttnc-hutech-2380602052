"""Desktop-facing client. All plaintext and unwrapped file keys stay here."""
from contextlib import AbstractContextManager, nullcontext
import json
import os
from pathlib import Path
import socket
import tempfile
from urllib.parse import urlparse, quote
import requests
from crypto.keys import fingerprint, canonical, b64, unb64
from crypto.vault import encrypt_file, decrypt_file, open_record, make_grant
from .protocol import client_handshake
from web.services import VaultError


class SocketClient(AbstractContextManager):
    def __init__(self, host, port, fingerprint_value, token):
        self.host, self.port, self.pin, self.token = host, port, fingerprint_value, token
        self.sock = None

    def __enter__(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=30)
        try:
            self.channel = client_handshake(self.sock, self.pin)
            self.call("auth", token=self.token)
            return self
        except Exception:
            self.sock.close()
            raise

    def call(self, action, **values):
        self.channel.send({"action": action, **values})
        response = self.channel.receive()
        if not response.get("ok"): raise VaultError(response.get("error", "Socket request failed"), response.get("status", 400))
        return response["result"]

    def __exit__(self, *args):
        if self.sock: self.sock.close()


class VaultClient:
    def __init__(self, url, ca, server_info, bundle, trust_path="client-data/trusted-keys.json", lab_http=False):
        parsed = urlparse(url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("URL máy chủ không hợp lệ.")
        if parsed.query or parsed.fragment or parsed.path not in ("", "/"): raise ValueError("URL cần là địa chỉ gốc.")
        if parsed.scheme == "http" and not lab_http: raise ValueError("Chỉ dùng HTTP với --lab-http trong lab.")
        if parsed.scheme == "https" and not Path(ca).is_file(): raise ValueError("Cần bản sao chứng chỉ máy chủ đã xác thực.")
        self.url, self.ca, self.host = url.rstrip("/"), str(ca), parsed.hostname
        self.info = json.loads(Path(server_info).read_text()) if isinstance(server_info, (str, Path)) else server_info
        self.bundle, self.trust_path = bundle, Path(trust_path)
        self.token = self.username = None
        self.session = requests.Session()
        # Do not silently send lab credentials through environment HTTP proxies.
        self.session.trust_env = False

    def request(self, method, path, **kwargs):
        headers = dict(kwargs.pop("headers", {}))
        if self.token: headers["Authorization"] = "Bearer " + self.token
        response = self.session.request(method, self.url + path, headers=headers,
                                        verify=self.ca, timeout=(5, 30), allow_redirects=False, **kwargs)
        if not 200 <= response.status_code < 300:
            try: message = response.json().get("error", "Yêu cầu thất bại.")
            except (ValueError, AttributeError): message = f"HTTP {response.status_code}"
            raise VaultError(message, response.status_code)
        return response

    def register(self, username, password):
        self.request("POST", "/api/register", json={"username": username, "password": password})
        return self.login(username, password)

    def login(self, username, password):
        response = self.request("POST", "/api/login", json={"username": username, "password": password}).json()
        self.token, self.username = response["token"], response["username"]
        try:
            try: public = self.request("GET", "/api/keys/" + quote(username, safe="")).json()
            except VaultError as exc:
                if exc.status != 404: raise
                public = self.bundle.public()
                self.request("POST", "/api/keys", json=public)
            if public != self.bundle.public(): raise ValueError("Khóa hiện tại không khớp tài khoản. Hãy nhập đúng tệp khóa.")
        except Exception:
            self.logout()
            raise
        return {"username": username, "fingerprint": fingerprint(public)}

    def logout(self):
        try:
            if self.token: self.request("POST", "/api/logout")
        finally: self.token = self.username = None

    def close(self):
        try: self.logout()
        finally: self.session.close()

    def public_key(self, username, require_trust=True):
        public = self.request("GET", "/api/keys/" + quote(username, safe="")).json()
        fp = fingerprint(public)
        if username == self.username:
            if public != self.bundle.public(): raise ValueError("Khóa tài khoản bị thay đổi.")
        elif require_trust:
            known = json.loads(self.trust_path.read_text()) if self.trust_path.exists() else {}
            if known.get(username) != fp:
                raise ValueError(f"Chưa tin khóa {username} hoặc khóa đã đổi. Fingerprint: {fp}. Xác minh ngoài băng rồi dùng chức năng Tin khóa.")
        return public

    def trust(self, username, expected_fingerprint):
        public = self.public_key(username, require_trust=False)
        if fingerprint(public) != expected_fingerprint: raise ValueError("Fingerprint người nhận không khớp.")
        known = json.loads(self.trust_path.read_text()) if self.trust_path.exists() else {}
        if username in known and known[username] != expected_fingerprint:
            raise ValueError("Khóa đã ghim bị thay đổi. Cần điều tra trước khi sửa trust store thủ công.")
        known[username] = expected_fingerprint
        self.trust_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.trust_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as stream: stream.write(canonical(known))
        return {"trusted": username, "fingerprint": expected_fingerprint}

    def list_files(self): return self.request("GET", "/api/files").json()["files"]

    def transport(self):
        if not self.token: raise ValueError("Cần đăng nhập trước.")
        return SocketClient(self.host, self.info["socket_port"], self.info["channel_fingerprint"], self.token)

    def upload(self, path, transport="socket"):
        if not self.username: raise ValueError("Cần đăng nhập trước.")
        if transport not in ("socket", "rest"): raise ValueError("Transport phải là socket hoặc rest.")
        with tempfile.TemporaryDirectory(prefix="vault-encrypted-") as directory:
            record = encrypt_file(path, self.username, self.bundle, directory)
            file_id = record["manifest"]["file_id"]
            try:
                with (self.transport() if transport == "socket" else nullcontext()) as channel:
                    if channel: channel.call("begin", record=record)
                    else: self.request("POST", "/api/files", json=record)
                    for index in range(record["manifest"]["chunk_count"]):
                        ciphertext = (Path(directory) / f"{index}.bin").read_bytes()
                        if channel: channel.call("put", file_id=file_id, index=index, data=b64(ciphertext))
                        else: self.request("PUT", f"/api/files/{file_id}/chunks/{index}", data=ciphertext,
                                           headers={"Content-Type": "application/octet-stream"})
                    if channel: channel.call("finish", file_id=file_id)
                    else: self.request("POST", f"/api/files/{file_id}/finish")
            except Exception:
                # A failed transfer must not permanently consume the pending-upload quota.
                try: self.request("DELETE", f"/api/uploads/{file_id}")
                except Exception: pass  # CLI can list/cancel leftovers after a disconnected session.
                raise
            return {"file_id": file_id, "chunks": record["manifest"]["chunk_count"]}

    def download(self, file_id, destination, transport="socket"):
        if transport not in ("socket", "rest"): raise ValueError("Transport phải là socket hoặc rest.")
        with (self.transport() if transport == "socket" else nullcontext()) as channel:
            record = channel.call("record", file_id=file_id) if channel else self.request("GET", f"/api/files/{file_id}").json()
            public = self.public_key(record["manifest"]["owner"])
            def read(index):
                if channel: return unb64(channel.call("get", file_id=file_id, index=index)["data"])
                return self.request("GET", f"/api/files/{file_id}/chunks/{index}").content
            return decrypt_file(record, self.bundle, self.username, public, read, destination)

    def share(self, file_id, recipient):
        record = self.request("GET", f"/api/files/{file_id}").json()
        if record["manifest"]["owner"] != self.username: raise ValueError("Chỉ chủ tệp được cấp quyền trên máy chủ.")
        key, _ = open_record(record, self.bundle, self.username, self.bundle.public())
        grant = make_grant(record["manifest"], self.bundle, recipient, self.public_key(recipient), key, record["acl_version"])
        return self.request("POST", f"/api/files/{file_id}/shares", json=grant).json()

    def revoke(self, file_id, recipient):
        record = self.request("GET", f"/api/files/{file_id}").json()
        payload = {"action": "revoke", "file_id": file_id, "recipient": recipient, "acl_version": record["acl_version"]}
        return self.request("POST", f"/api/files/{file_id}/revoke",
                            json={"payload": payload, "signature": b64(self.bundle.sign(canonical(payload)))}).json()
