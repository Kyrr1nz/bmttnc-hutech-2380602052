"""Decode Base64 text as UTF-8."""

import base64
import binascii
from pathlib import Path


def decode(encoded: str) -> str:
    try:
        return base64.b64decode(encoded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError("Input is not valid Base64-encoded UTF-8 text") from exc


if __name__ == "__main__":
    data_file = Path(__file__).parent / "data.txt"
    try:
        print("Decoded:", decode(data_file.read_text(encoding="utf-8").strip()))
    except (ValueError, OSError) as exc:
        print("Error:", exc)
