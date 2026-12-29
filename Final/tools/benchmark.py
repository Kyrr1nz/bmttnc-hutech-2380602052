"""Actual measurements; no fixed/example numbers are presented as results."""
import argparse
import csv
from datetime import datetime, timezone
import json
import platform
from pathlib import Path
from statistics import median
import time
import cryptography
import psutil
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from crypto.rsa import RSAKey


def measure(operation, repeats):
    values, result = [], None
    for _ in range(repeats):
        started = time.perf_counter_ns()
        result = operation()
        values.append((time.perf_counter_ns() - started) / 1_000_000)
    return {"median_ms": round(median(values), 6), "samples_ms": [round(v, 6) for v in values]}, result


def run(keygen_repeats=3, repeats=20):
    message = b"Secure File Vault measured signing benchmark v1"
    results = []
    for kind in ("RSA-3072-self", "ECDSA-P256-library"):
        if kind.startswith("RSA"):
            keygen, key = measure(lambda: RSAKey.generate(3072), keygen_repeats)
            sign, signature = measure(lambda: key.sign(message), repeats)
            def check():
                if not key.public().verify(message, signature): raise AssertionError("RSA verify failed")
            verification, _ = measure(check, repeats)
            public_bytes = rsa.RSAPublicNumbers(key.e, key.n).public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            key_bits = 3072
        else:
            keygen, key = measure(lambda: ec.generate_private_key(ec.SECP256R1()), keygen_repeats)
            sign, signature = measure(lambda: key.sign(message, ec.ECDSA(hashes.SHA256())), repeats)
            verification, _ = measure(lambda: key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256())), repeats)
            public_bytes = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            key_bits = 256
        results.append({"algorithm": kind, "key_bits": key_bits, "equivalent_security_bits": 128,
                        "public_spki_der_bytes": len(public_bytes), "signature_bytes": len(signature),
                        "keygen": keygen, "sign": sign, "verify": verification})
    return {"measured_at_utc": datetime.now(timezone.utc).isoformat(), "python": platform.python_version(),
            "platform": platform.system() + " " + platform.release(), "logical_cpus": psutil.cpu_count(),
            "cryptography": cryptography.__version__, "keygen_repeats": keygen_repeats, "operation_repeats": repeats,
            "message_bytes": len(message), "rsa_pss_salt_bytes": 32,
            "notes": "RSA arithmetic/Miller-Rabin/PSS are Python implementations; ECC uses native library code. Timings compare these implementations, not intrinsic algorithm speed. P-256 and RSA-3072 have about 128-bit classical strength (NIST SP 800-57 Part 1 Rev.5 Table 2). ECDSA DER length may vary.",
            "results": results}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--keygen-repeats", type=int, default=3)
    parser.add_argument("--repeats", type=int, default=20)
    parser.add_argument("--output", default="lab-output/benchmark.json")
    args = parser.parse_args()
    if not 1 <= args.keygen_repeats <= 20 or not 1 <= args.repeats <= 1000: parser.error("Số lần lặp ngoài giới hạn.")
    result = run(args.keygen_repeats, args.repeats)
    path = Path(args.output); path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2))
    with path.with_suffix(".csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["algorithm", "key_bits", "classical_security_bits", "public_spki_der_bytes", "signature_bytes", "keygen_median_ms", "sign_median_ms", "verify_median_ms"])
        for row in result["results"]:
            writer.writerow([row["algorithm"], row["key_bits"], row["equivalent_security_bits"], row["public_spki_der_bytes"], row["signature_bytes"],
                             row["keygen"]["median_ms"], row["sign"]["median_ms"], row["verify"]["median_ms"]])
    print(path.with_suffix(".csv").read_text())


if __name__ == "__main__": main()
