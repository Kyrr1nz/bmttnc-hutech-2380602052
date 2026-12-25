"""Encode UTF-8 text with Base64 (encoding is not encryption)."""

import base64
from pathlib import Path


def encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


if __name__ == "__main__":
    message = input("Text to encode: ")
    encoded = encode(message)
    (Path(__file__).parent / "data.txt").write_text(encoded, encoding="utf-8")
    print("Encoded text saved to data.txt")
