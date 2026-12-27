import argparse
import json
from pathlib import Path
import time
from urllib.parse import urlparse
import requests
from .common import lab_target


def main():
    parser = argparse.ArgumentParser(description="Tối đa 8 lần thử sai cố định, 1 lần/giây, tài khoản lab")
    parser.add_argument("--url", default="https://127.0.0.1:8443")
    parser.add_argument("--ca", default="data/cert.pem")
    parser.add_argument("--username", required=True)
    parser.add_argument("--attempts", type=int, default=6)
    parser.add_argument("--lab-http", action="store_true")
    parser.add_argument("--output", default="lab-output/password-probe.json")
    args = parser.parse_args()
    parsed = urlparse(args.url)
    if parsed.hostname is None: parser.error("Thiếu địa chỉ máy lab.")
    lab_target(parsed.hostname)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and args.lab_http): parser.error("Cần HTTPS hoặc --lab-http.")
    if not 1 <= args.attempts <= 8: parser.error("Giới hạn 1-8 lần thử.")
    result = []
    with requests.Session() as session:
        session.trust_env = False
        for i in range(args.attempts):
            started = time.perf_counter()
            response = session.post(args.url.rstrip("/") + "/api/login",
                                    json={"username": args.username, "password": "intentionally-wrong-lab-password"},
                                    verify=args.ca, timeout=10, allow_redirects=False)
            result.append({"attempt": i + 1, "http_status": response.status_code,
                           "milliseconds": round((time.perf_counter() - started) * 1000, 3)})
            time.sleep(1)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__": main()
