"""Run from Final/: python manage.py --help."""
import argparse
from getpass import getpass
import json
import logging
import os
from pathlib import Path
import threading
from network.identity import initialize, load_channel_key
from network.server import VaultSocketServer
from monitor.agent import Notifier, ResourceMonitor
from web.models import Store
from web.services import VaultService
from web.app import create_app


def main():
    parser = argparse.ArgumentParser(description="Secure File Vault - Đề 2, chỉ dùng trong lab")
    parser.add_argument("--data", default="data", help="Thư mục trạng thái máy chủ")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Sinh chứng chỉ tự ký và danh tính kênh socket")
    init.add_argument("--hosts", default="localhost,127.0.0.1", help="DNS/IP trong SAN, phân cách dấu phẩy")
    admin = sub.add_parser("create-admin", help="Tạo tài khoản quản trị, nhập mật khẩu tương tác")
    admin.add_argument("username")
    run = sub.add_parser("serve", help="Chạy HTTPS + socket + giám sát")
    run.add_argument("--bind", default="127.0.0.1")
    run.add_argument("--https-port", type=int, default=8443)
    run.add_argument("--socket-port", type=int, default=9444)
    run.add_argument("--lab-http", action="store_true", help="HTTP thay HTTPS để so sánh gói tin trong lab")
    run.add_argument("--cpu-threshold", type=float, default=85)
    run.add_argument("--ram-threshold", type=float, default=85)
    run.add_argument("--lock-seconds", type=int, default=300)
    sub.add_parser("audit-check", help="Kiểm tra chuỗi băm nhật ký")
    args = parser.parse_args()
    os.umask(0o077)
    root = Path(args.data)
    if args.command == "init":
        info = initialize(root, hosts=tuple(args.hosts.split(",")))
        print(json.dumps(info, indent=2)); return
    store = Store(root)
    notifier = Notifier()
    service = VaultService(store, notifier=notifier, lock_seconds=getattr(args, "lock_seconds", 300))
    if args.command == "create-admin":
        password = getpass("Mật khẩu quản trị (>=10 ký tự): ")
        if password != getpass("Nhập lại: "): raise SystemExit("Hai mật khẩu không khớp.")
        service.register(args.username, password, admin=True)
        print("Đã tạo quản trị viên."); return
    if args.command == "audit-check":
        valid = store.verify_audit()
        print("Audit chain:", "OK" if valid else "INVALID")
        raise SystemExit(0 if valid else 1)
    if not (root / "cert.pem").exists():
        raise SystemExit("Chạy python manage.py init trước. Thêm --hosts nếu dùng IP máy ảo.")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if args.lock_seconds < 1: raise SystemExit("--lock-seconds phải dương.")
    if not 1 <= args.https_port <= 65535 or not 1 <= args.socket_port <= 65535 or args.https_port == args.socket_port:
        raise SystemExit("Cần hai cổng khác nhau trong khoảng 1-65535.")
    if args.lab_http: logging.warning("LAB HTTP: thông tin đăng nhập không được TLS bảo vệ. Chỉ dùng tài khoản lab.")
    monitor = ResourceMonitor(notifier, cpu_threshold=args.cpu_threshold, ram_threshold=args.ram_threshold)
    monitor.start()
    server = VaultSocketServer((args.bind, args.socket_port), service, load_channel_key(root))
    info_path = root / "server-info.json"
    info = json.loads(info_path.read_text())
    info.update(https_port=args.https_port, socket_port=args.socket_port)
    info_path.write_text(json.dumps(info, indent=2) + "\n")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    app = create_app(service, monitor, (root / "cookie-secret").read_bytes(), secure=not args.lab_http)
    context = None if args.lab_http else (str(root / "cert.pem"), str(root / "tls-key.pem"))
    print(f"Socket: {args.bind}:{args.socket_port}; server pin: {json.loads((root/'server-info.json').read_text())['channel_fingerprint']}")
    try:
        app.run(host=args.bind, port=args.https_port, ssl_context=context, threaded=True, use_reloader=False, debug=False)
    finally:
        server.shutdown(); server.server_close(); monitor.stop()


if __name__ == "__main__": main()
