"""Streaming client-side file encryption; the server never runs these functions."""
from hashlib import sha256
from pathlib import Path
import json
import os
import secrets
import tempfile
import uuid
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .keys import b64, unb64, canonical, fingerprint, verify, wrap_key, unwrap_key

CHUNK_SIZE = 256 * 1024
MAX_FILE_SIZE = 128 * 1024 * 1024


def chunk_aad(file_id, owner, index, count):
    return canonical({"v": 1, "file_id": file_id, "owner": owner, "index": index, "count": count})


def nonce_for(prefix, index):
    if len(prefix) != 8 or not 0 <= index <= 0xFFFFFFFF: raise ValueError("Nonce không hợp lệ.")
    return prefix + index.to_bytes(4, "big")


def grant_context(file_id, recipient, key_id):
    return canonical({"v": 1, "file_id": file_id, "recipient": recipient, "key_id": key_id})


def make_grant(manifest, bundle, recipient, recipient_public, file_key, acl_version):
    key_id = fingerprint(recipient_public)
    payload = {"file_id": manifest["file_id"], "manifest_hash": sha256(canonical(manifest)).hexdigest(),
               "recipient": recipient, "key_id": key_id, "acl_version": acl_version,
               "wrapped": wrap_key(recipient_public, file_key, grant_context(manifest["file_id"], recipient, key_id))}
    return {"payload": payload, "signature": b64(bundle.sign(canonical(payload)))}


def validate_manifest(m):
    fields = {"v", "file_id", "owner", "key_id", "chunk_size", "chunk_count", "chunks", "nonce_prefix", "metadata"}
    if not isinstance(m, dict) or set(m) != fields or m["v"] != 1: raise ValueError("Manifest sai phiên bản.")
    if not isinstance(m["file_id"], str) or str(uuid.UUID(m["file_id"])) != m["file_id"]:
        raise ValueError("ID tệp không hợp lệ.")
    if m["chunk_size"] != CHUNK_SIZE or type(m["chunk_count"]) is not int:
        raise ValueError("Cấu hình chunk sai.")
    if not 1 <= m["chunk_count"] <= MAX_FILE_SIZE // CHUNK_SIZE:
        raise ValueError("Quá giới hạn tệp.")
    if not isinstance(m["owner"], str) or not 1 <= len(m["owner"]) <= 32:
        raise ValueError("Chủ tệp không hợp lệ.")
    if not isinstance(m["key_id"], str) or len(m["key_id"]) != 64: raise ValueError("Key ID sai.")
    if len(unb64(m["nonce_prefix"])) != 8: raise ValueError("Nonce prefix sai.")
    if len(unb64(m["metadata"])) > 4096: raise ValueError("Metadata quá dài.")
    if not isinstance(m["chunks"], list) or len(m["chunks"]) != m["chunk_count"]:
        raise ValueError("Danh sách chunk sai.")
    for i, chunk in enumerate(m["chunks"]):
        if not isinstance(chunk, dict) or set(chunk) != {"size", "sha256"}:
            raise ValueError("Chunk không hợp lệ.")
        size, digest = chunk["size"], chunk["sha256"]
        if type(size) is not int or not 16 <= size <= CHUNK_SIZE + 16:
            raise ValueError("Kích thước chunk sai.")
        if i < m["chunk_count"] - 1 and size != CHUNK_SIZE + 16:
            raise ValueError("Chunk giữa bị cắt ngắn.")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("SHA-256 không hợp lệ.")
    return m


def encrypt_file(source, owner, bundle, directory):
    source, directory = Path(source), Path(directory)
    size = source.stat().st_size
    if size > MAX_FILE_SIZE: raise ValueError("Tệp vượt 128 MiB.")
    count = max(1, (size + CHUNK_SIZE - 1) // CHUNK_SIZE)
    directory.mkdir(parents=True, exist_ok=True)
    file_id, key, prefix = str(uuid.uuid4()), secrets.token_bytes(32), secrets.token_bytes(8)
    aes, digest, chunks, actual_size = AESGCM(key), sha256(), [], 0
    with source.open("rb") as stream:
        for index in range(count):
            raw = stream.read(CHUNK_SIZE)
            digest.update(raw); actual_size += len(raw)
            ciphertext = aes.encrypt(nonce_for(prefix, index), raw, chunk_aad(file_id, owner, index, count))
            (directory / f"{index}.bin").write_bytes(ciphertext)
            chunks.append({"size": len(ciphertext), "sha256": sha256(ciphertext).hexdigest()})
        if actual_size != size or stream.read(1): raise ValueError("Tệp thay đổi trong lúc mã hóa; hãy thử lại.")
    metadata = {"name": source.name[:255], "size": size, "sha256": digest.hexdigest()}
    meta = aes.encrypt(nonce_for(prefix, 0xFFFFFFFF), canonical(metadata), chunk_aad(file_id, owner, "metadata", count))
    manifest = {"v": 1, "file_id": file_id, "owner": owner, "key_id": fingerprint(bundle.public()),
                "chunk_size": CHUNK_SIZE, "chunk_count": count, "chunks": chunks,
                "nonce_prefix": b64(prefix), "metadata": b64(meta)}
    return {"manifest": manifest, "signature": b64(bundle.sign(canonical(manifest))),
            "grant": make_grant(manifest, bundle, owner, bundle.public(), key, 0)}


def open_record(record, bundle, recipient, owner_public):
    m = validate_manifest(record["manifest"])
    if m["key_id"] != fingerprint(owner_public) or not verify(owner_public, canonical(m), unb64(record["signature"])):
        raise ValueError("Chữ ký manifest hoặc danh tính chủ tệp sai.")
    grant, key_id = record["grant"]["payload"], fingerprint(bundle.public())
    if grant["recipient"] != recipient or grant["file_id"] != m["file_id"] or grant["key_id"] != key_id:
        raise ValueError("Quyền chia sẻ không thuộc khóa/người dùng hiện tại.")
    if grant["manifest_hash"] != sha256(canonical(m)).hexdigest(): raise ValueError("Grant sai manifest.")
    if not verify(owner_public, canonical(grant), unb64(record["grant"]["signature"])):
        raise ValueError("Chữ ký quyền chia sẻ sai.")
    key = unwrap_key(bundle, grant["wrapped"], grant_context(m["file_id"], recipient, key_id))
    raw = AESGCM(key).decrypt(nonce_for(unb64(m["nonce_prefix"]), 0xFFFFFFFF), unb64(m["metadata"]),
                              chunk_aad(m["file_id"], m["owner"], "metadata", m["chunk_count"]))
    meta = json.loads(raw)
    if set(meta) != {"name", "size", "sha256"} or type(meta["size"]) is not int or not 0 <= meta["size"] <= MAX_FILE_SIZE:
        raise ValueError("Metadata không hợp lệ.")
    if not isinstance(meta["name"], str) or not isinstance(meta["sha256"], str) or len(meta["sha256"]) != 64:
        raise ValueError("Metadata không hợp lệ.")
    return key, meta


def decrypt_file(record, bundle, recipient, owner_public, read_chunk, destination):
    key, meta = open_record(record, bundle, recipient, owner_public)
    m, digest, size = record["manifest"], sha256(), 0
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".vault-", suffix=".part", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            for i, expected in enumerate(m["chunks"]):
                ciphertext = read_chunk(i)
                if len(ciphertext) != expected["size"] or sha256(ciphertext).hexdigest() != expected["sha256"]:
                    raise ValueError(f"Chunk {i} bị sửa hoặc thiếu.")
                raw = AESGCM(key).decrypt(nonce_for(unb64(m["nonce_prefix"]), i), ciphertext,
                                           chunk_aad(m["file_id"], m["owner"], i, m["chunk_count"]))
                stream.write(raw); digest.update(raw); size += len(raw)
        if size != meta["size"] or digest.hexdigest() != meta["sha256"]:
            raise ValueError("SHA-256 toàn tệp không khớp; không xuất bản tệp.")
        os.replace(temp, destination)
    finally:
        if os.path.exists(temp): os.unlink(temp)
    return meta


def file_digest(path):
    digest, size = sha256(), 0
    with Path(path).open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE): digest.update(chunk); size += len(chunk)
    return {"v": 1, "size": size, "sha256": digest.hexdigest()}


def sign_file(path, bundle):
    payload = file_digest(path)
    return {"payload": payload, "public": bundle.public(), "signature": b64(bundle.sign(canonical(payload)))}


def verify_file(path, signed, trusted_public):
    return (signed["public"] == trusted_public and signed["payload"] == file_digest(path)
            and verify(trusted_public, canonical(signed["payload"]), unb64(signed["signature"])))
