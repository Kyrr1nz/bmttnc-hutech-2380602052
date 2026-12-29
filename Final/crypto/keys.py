"""Key bundles, encrypted private-key files, signatures and hybrid key wrapping."""
import base64
import json
import os
from pathlib import Path
import secrets
import tempfile
from hashlib import sha256
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .rsa import RSAKey


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def b64(data): return base64.b64encode(data).decode("ascii")


def unb64(text):
    if not isinstance(text, str): raise ValueError("Base64 phải là chuỗi.")
    try: return base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc: raise ValueError("Base64 không hợp lệ.") from exc


def derive(secret, salt, info, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


def ec_public(key):
    return b64(key.public_key().public_bytes(serialization.Encoding.X962,
                                            serialization.PublicFormat.UncompressedPoint))


def load_ec_public(value):
    raw = unb64(value)
    if len(raw) != 65: raise ValueError("Cần khóa công khai P-256.")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def fingerprint(public): return sha256(canonical(public)).hexdigest()


def validate_public(public):
    if not isinstance(public, dict) or set(public) != {"v", "kind", "enc", "sign"} or public["v"] != 1:
        raise ValueError("Định dạng khóa công khai sai.")
    if public["kind"] == "RSA":
        for name in ("enc", "sign"):
            if set(public[name]) != {"n", "e"}: raise ValueError("Không gửi khóa riêng lên máy chủ.")
            RSAKey.from_dict(public[name])
    elif public["kind"] == "ECC":
        load_ec_public(public["enc"]); load_ec_public(public["sign"])
        if public["enc"] == public["sign"]: raise ValueError("Tách khóa ECDH và ECDSA.")
    else: raise ValueError("Chỉ hỗ trợ RSA hoặc ECC.")
    return public


def verify(public, message, signature):
    try:
        if public["kind"] == "RSA": return RSAKey.from_dict(public["sign"]).verify(message, signature)
        load_ec_public(public["sign"]).verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError): return False


class KeyBundle:
    def __init__(self, kind, encryption, signing):
        self.kind, self.encryption, self.signing = kind, encryption, signing

    @classmethod
    def generate(cls, kind="ECC", bits=3072):
        if kind == "RSA":
            # Different keys for the two purposes, even when using different padding.
            return cls(kind, RSAKey.generate(bits), RSAKey.generate(bits))
        if kind == "ECC":
            return cls(kind, ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1()))
        raise ValueError("Chỉ hỗ trợ RSA hoặc ECC.")

    def public(self):
        export = (lambda k: k.to_dict()) if self.kind == "RSA" else ec_public
        return {"v": 1, "kind": self.kind, "enc": export(self.encryption), "sign": export(self.signing)}

    def sign(self, message):
        if self.kind == "RSA": return self.signing.sign(message)
        return self.signing.sign(message, ec.ECDSA(hashes.SHA256()))

    def private_dict(self):
        def export(k):
            if self.kind == "RSA": return k.to_dict(private=True)
            return hex(k.private_numbers().private_value)
        return {"v": 1, "kind": self.kind, "enc": export(self.encryption), "sign": export(self.signing)}

    @classmethod
    def from_private(cls, data):
        if data.get("v") != 1 or data.get("kind") not in ("RSA", "ECC"): raise ValueError("Khóa không hợp lệ.")
        def load(value):
            if data["kind"] == "RSA":
                key = RSAKey.from_dict(value)
                if key.d is None: raise ValueError("Thiếu khóa riêng.")
                return key
            return ec.derive_private_key(int(value, 16), ec.SECP256R1())
        bundle = cls(data["kind"], load(data["enc"]), load(data["sign"]))
        validate_public(bundle.public())
        return bundle

    def save(self, path, password):
        if len(password) < 10: raise ValueError("Mật khẩu bảo vệ khóa cần ít nhất 10 ký tự.")
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        key = Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(password.encode())
        header = {"v": 1, "kdf": "scrypt-32768-8-1", "salt": b64(salt), "nonce": b64(nonce)}
        obj = {**header, "ciphertext": b64(AESGCM(key).encrypt(nonce, canonical(self.private_dict()), canonical(header)))}
        path = Path(path)
        fd, temp = tempfile.mkstemp(prefix=".vault-key-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream: stream.write(canonical(obj))
            os.replace(temp, path)
        finally:
            if os.path.exists(temp): os.unlink(temp)

    @classmethod
    def load(cls, path, password):
        path = Path(path)
        if path.stat().st_size > 32768: raise ValueError("Tệp khóa quá lớn.")
        obj = json.loads(path.read_bytes())
        if obj.get("v") != 1 or obj.get("kdf") != "scrypt-32768-8-1": raise ValueError("Định dạng khóa sai.")
        header = {k: obj[k] for k in ("v", "kdf", "salt", "nonce")}
        salt, nonce = unb64(obj["salt"]), unb64(obj["nonce"])
        if len(salt) != 16 or len(nonce) != 12: raise ValueError("Tham số khóa sai.")
        key = Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(password.encode())
        try: raw = AESGCM(key).decrypt(nonce, unb64(obj["ciphertext"]), canonical(header))
        except InvalidTag as exc: raise ValueError("Sai mật khẩu hoặc tệp khóa bị sửa.") from exc
        return cls.from_private(json.loads(raw))


def wrap_key(public, file_key, context):
    validate_public(public)
    if public["kind"] == "RSA":
        return {"kind": "RSA-OAEP-SHA256", "data": b64(RSAKey.from_dict(public["enc"]).encrypt(file_key, context))}
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    secret = ephemeral.exchange(ec.ECDH(), load_ec_public(public["enc"]))
    salt, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    kek = derive(secret, salt, b"vault-wrap-v1\0" + context)
    return {"kind": "ECDH-P256-HKDF-AESGCM", "ephemeral": ec_public(ephemeral),
            "salt": b64(salt), "nonce": b64(nonce), "data": b64(AESGCM(kek).encrypt(nonce, file_key, context))}


def unwrap_key(bundle, envelope, context):
    if bundle.kind == "RSA" and envelope["kind"] == "RSA-OAEP-SHA256":
        key = bundle.encryption.decrypt(unb64(envelope["data"]), context)
    elif bundle.kind == "ECC" and envelope["kind"] == "ECDH-P256-HKDF-AESGCM":
        salt, nonce = unb64(envelope["salt"]), unb64(envelope["nonce"])
        if len(salt) != 32 or len(nonce) != 12: raise ValueError("Tham số wrap sai.")
        secret = bundle.encryption.exchange(ec.ECDH(), load_ec_public(envelope["ephemeral"]))
        kek = derive(secret, salt, b"vault-wrap-v1\0" + context)
        key = AESGCM(kek).decrypt(nonce, unb64(envelope["data"]), context)
    else: raise ValueError("Thuật toán bọc khóa không phù hợp.")
    if len(key) != 32: raise ValueError("Khóa tệp sai độ dài.")
    return key
