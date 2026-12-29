import argparse
import json
from pathlib import Path
import socket
import time
from .common import lab_target, lab_ports


def scan(target, ports):
    target = lab_target(target)
    ports = lab_ports(",".join(map(str, ports)))
    results = []
    for port in ports:
        started = time.perf_counter()
        with socket.socket() as client:
            client.settimeout(0.5)
            result = client.connect_ex((target, port))
        results.append({"port": port, "status": "open" if result == 0 else "closed_or_filtered",
                        "milliseconds": round((time.perf_counter() - started) * 1000, 3)})
        time.sleep(0.2)
    return {"target": target, "method": "TCP connect", "ports": results}


def main():
    parser = argparse.ArgumentParser(description="TCP Port Scanner chỉ dành cho mạng lab")
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--ports", default="8080,8443,9444")
    parser.add_argument("--output", default="lab-output/ports.json")
    args = parser.parse_args()
    result = scan(args.target, lab_ports(args.ports))
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__": main()
