import argparse
from getpass import getpass
import json
from pathlib import Path
from crypto.keys import KeyBundle, fingerprint, validate_public
from crypto.vault import sign_file, verify_file
from crypto import stego
from network.client import VaultClient


def main():
    parser = argparse.ArgumentParser(description="CLI Secure File Vault, chạy từ thư mục Final")
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--algorithm", choices=["RSA", "ECC"], default="ECC")
    keygen.add_argument("--bits", type=int, choices=[2048, 3072, 4096], default=3072)
    keygen.add_argument("--output", required=True)
    public = sub.add_parser("public")
    public.add_argument("--key", required=True); public.add_argument("--output", required=True)
    sign = sub.add_parser("sign")
    sign.add_argument("file"); sign.add_argument("--key", required=True); sign.add_argument("--output", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("file"); verify.add_argument("--signature", required=True); verify.add_argument("--public", required=True)
    hide = sub.add_parser("hide")
    hide.add_argument("image"); hide.add_argument("payload"); hide.add_argument("--output", required=True)
    extract = sub.add_parser("extract")
    extract.add_argument("image"); extract.add_argument("--output", required=True)
    remote = sub.add_parser("remote")
    remote.add_argument("--url", default="https://localhost:8443")
    remote.add_argument("--ca", default="data/cert.pem")
    remote.add_argument("--server-info", default="data/server-info.json")
    remote.add_argument("--key", required=True)
    remote.add_argument("--username", required=True)
    remote.add_argument("--trust-store", default="client-data/trusted-keys.json")
    remote.add_argument("--lab-http", action="store_true")
    operations = remote.add_subparsers(dest="operation", required=True)
    for name in ("register", "list", "pending"): operations.add_parser(name)
    cancel = operations.add_parser("cancel"); cancel.add_argument("file_id")
    upload = operations.add_parser("upload"); upload.add_argument("file"); upload.add_argument("--transport", choices=["socket", "rest"], default="socket")
    download = operations.add_parser("download"); download.add_argument("file_id"); download.add_argument("--output", required=True); download.add_argument("--transport", choices=["socket", "rest"], default="socket")
    trust = operations.add_parser("trust"); trust.add_argument("recipient"); trust.add_argument("fingerprint")
    lookup = operations.add_parser("fingerprint"); lookup.add_argument("recipient")
    for name in ("share", "revoke"):
        command = operations.add_parser(name); command.add_argument("file_id"); command.add_argument("recipient")
    args = parser.parse_args()
    if args.command == "keygen":
        password = getpass("Mật khẩu bảo vệ khóa (>=10 ký tự): ")
        if len(password) < 10: raise SystemExit("Mật khẩu khóa cần ít nhất 10 ký tự.")
        if password != getpass("Nhập lại: "): raise SystemExit("Hai mật khẩu không khớp.")
        bundle = KeyBundle.generate(args.algorithm, args.bits)
        bundle.save(args.output, password)
        print("Fingerprint:", fingerprint(bundle.public())); return
    if args.command == "verify":
        public = validate_public(json.loads(Path(args.public).read_text()))
        print("Fingerprint người ký cần đối chiếu ngoài băng:", fingerprint(public))
        valid = verify_file(args.file, json.loads(Path(args.signature).read_text()), public)
        print("VALID" if valid else "INVALID")
        raise SystemExit(0 if valid else 1)
    if args.command == "hide":
        stego.hide(args.image, args.output, Path(args.payload).read_bytes())
        print("Đã giấu payload. Chỉ giấu khóa dự phòng đã mã hóa bằng mật khẩu."); return
    if args.command == "extract":
        Path(args.output).write_bytes(stego.extract(args.image)); print("Đã trích xuất."); return
    bundle = KeyBundle.load(args.key, getpass("Mật khẩu tệp khóa: "))
    if args.command == "public":
        Path(args.output).write_text(json.dumps(bundle.public(), indent=2)); print(fingerprint(bundle.public())); return
    if args.command == "sign":
        Path(args.output).write_text(json.dumps(sign_file(args.file, bundle), indent=2)); print("Đã ký."); return
    client = VaultClient(args.url, args.ca, args.server_info, bundle, args.trust_store, args.lab_http)
    try:
        password = getpass("Mật khẩu tài khoản: ")
        if args.operation == "register": result = client.register(args.username, password)
        else:
            client.login(args.username, password)
            if args.operation == "list": result = client.list_files()
            elif args.operation == "pending": result = client.request("GET", "/api/uploads").json()
            elif args.operation == "cancel": result = client.request("DELETE", f"/api/uploads/{args.file_id}").json()
            elif args.operation == "upload": result = client.upload(args.file, args.transport)
            elif args.operation == "download":
                if Path(args.output).exists(): raise ValueError("Tệp đích đã tồn tại; chọn đường dẫn khác.")
                result = client.download(args.file_id, args.output, args.transport)
            elif args.operation == "fingerprint": result = {"username": args.recipient, "fingerprint": fingerprint(client.public_key(args.recipient, require_trust=False))}
            elif args.operation == "trust": result = client.trust(args.recipient, args.fingerprint)
            elif args.operation == "share": result = client.share(args.file_id, args.recipient)
            else: result = client.revoke(args.file_id, args.recipient)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    finally: client.close()


if __name__ == "__main__": main()
