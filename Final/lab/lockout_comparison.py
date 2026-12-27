"""Compare policies against isolated Flask test clients; no remote password attack."""
import argparse
import json
from pathlib import Path
import tempfile
import time
from web.app import create_app
from web.models import Store
from web.services import VaultService


def compare():
    results = []
    for name, threshold in (("before_lockout", 100), ("after_lockout", 5)):
        with tempfile.TemporaryDirectory(prefix="vault-policy-lab-") as root:
            now = [time.time()]
            service = VaultService(Store(root), max_failures=threshold, clock=lambda: now[0])
            service.register("labuser", "Correct lab password 123!")
            client = create_app(service, secure=False).test_client()
            samples = []
            for attempt in range(6):
                started = time.perf_counter()
                response = client.post("/api/login", json={"username": "labuser", "password": "wrong-lab-password"})
                samples.append({"attempt": attempt + 1, "status": response.status_code,
                                "milliseconds": round((time.perf_counter() - started) * 1000, 3)})
            correct = client.post("/api/login", json={"username": "labuser", "password": "Correct lab password 123!"}).status_code
            now[0] += 301
            recovered = client.post("/api/login", json={"username": "labuser", "password": "Correct lab password 123!"}).status_code
            results.append({"policy": name, "threshold": threshold, "incorrect_attempts": samples,
                            "correct_password_immediately_after": correct, "correct_password_after_301_seconds": recovered})
    assert results[0]["correct_password_immediately_after"] == 200
    assert results[1]["correct_password_immediately_after"] == 429
    assert results[1]["correct_password_after_301_seconds"] == 200
    return {"method": "isolated Flask test_client, simulated expiry clock; no packets sent", "results": results}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="lab-output/lockout-comparison.json")
    args = parser.parse_args()
    result = compare()
    path = Path(args.output); path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2)); print(json.dumps(result, indent=2))


if __name__ == "__main__": main()
