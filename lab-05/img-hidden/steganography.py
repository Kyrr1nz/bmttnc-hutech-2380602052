"""LSB image steganography. Save as PNG because JPEG alters embedded bits."""

from pathlib import Path
from PIL import Image

MAGIC = b"PIS5"


def _bits(data: bytes):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def hide(input_path: str | Path, output_path: str | Path, message: str) -> None:
    image = Image.open(input_path).convert("RGB")
    payload = MAGIC + len(message.encode("utf-8")).to_bytes(4, "big") + message.encode("utf-8")
    pixels = list(image.getdata())
    capacity = len(pixels) * 3 // 8 - 8
    if len(message.encode("utf-8")) > capacity:
        raise ValueError(f"Message too large; image can hold about {capacity} UTF-8 bytes")
    bit_iter = iter(_bits(payload))
    out = []
    done = False
    for pixel in pixels:
        channels = list(pixel)
        for i in range(3):
            try:
                channels[i] = (channels[i] & 0xFE) | next(bit_iter)
            except StopIteration:
                done = True
                break
        out.append(tuple(channels))
        if done:
            out.extend(pixels[len(out):])
            break
    result = Image.new("RGB", image.size)
    result.putdata(out)
    result.save(output_path, format="PNG")


def reveal(image_path: str | Path) -> str:
    image = Image.open(image_path).convert("RGB")
    bits = (channel & 1 for pixel in image.getdata() for channel in pixel)
    def read_byte() -> int:
        value = 0
        for _ in range(8):
            value = (value << 1) | next(bits)
        return value
    try:
        header = bytes(read_byte() for _ in range(8))
        if header[:4] != MAGIC:
            raise ValueError("No Lab 5 message found in this image")
        length = int.from_bytes(header[4:], "big")
        data = bytes(read_byte() for _ in range(length))
        return data.decode("utf-8")
    except (StopIteration, UnicodeDecodeError) as exc:
        raise ValueError("Image data is incomplete or corrupted") from exc
