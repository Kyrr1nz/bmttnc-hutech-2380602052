from datetime import datetime, timedelta, timezone
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from crypto.keys import ec_public, unb64


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream: stream.write(data)


def initialize(root, hosts=("localhost", "127.0.0.1"), https_port=8443, socket_port=9444):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    key_path = root / "channel-key.pem"
    if not key_path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        private_write(key_path, key.private_bytes(serialization.Encoding.PEM,
                      serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    channel_key = load_channel_key(root)
    cert_path, tls_path = root / "cert.pem", root / "tls-key.pem"
    if not cert_path.exists() or not tls_path.exists():
        if cert_path.exists() or tls_path.exists(): raise ValueError("Thiếu một phần cặp khóa TLS; hãy khôi phục bản sao lưu.")
        tls_key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Secure File Vault Lab")])
        names = []
        for host in hosts:
            try: names.append(x509.IPAddress(ipaddress.ip_address(host)))
            except ValueError: names.append(x509.DNSName(host))
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName(names), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(tls_key, hashes.SHA256()))
        private_write(tls_path, tls_key.private_bytes(serialization.Encoding.PEM,
                      serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    cookie = root / "cookie-secret"
    if not cookie.exists(): private_write(cookie, os.urandom(32))
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    info = {"hosts": list(hosts), "https_port": https_port, "socket_port": socket_port,
            "channel_fingerprint": sha256(unb64(ec_public(channel_key))).hexdigest(),
            "tls_cert_sha256": cert.fingerprint(hashes.SHA256()).hex()}
    (root / "server-info.json").write_text(json.dumps(info, indent=2) + "\n")
    return info


def load_channel_key(root):
    return serialization.load_pem_private_key((Path(root) / "channel-key.pem").read_bytes(), password=None)
