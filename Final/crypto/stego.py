"""One LSB per RGB channel in PNG; CRC detects damage, not malicious forgery."""
from pathlib import Path
import struct
import zlib
from PIL import Image

MAGIC = b"SVLSB1"
HEADER = len(MAGIC) + 8


def capacity(width, height): return max(0, width * height * 3 // 8 - HEADER)


def hide(source, destination, payload):
    if Path(source).resolve() == Path(destination).resolve(): raise ValueError("Hãy lưu sang ảnh khác.")
    with Image.open(source) as original:
        if original.format != "PNG": raise ValueError("Ảnh đầu vào phải là PNG.")
        image = original.convert("RGBA")
    if image.width * image.height * 3 < HEADER * 8 or len(payload) > capacity(*image.size):
        raise ValueError("Payload vượt dung lượng LSB.")
    packet = MAGIC + struct.pack(">II", len(payload), zlib.crc32(payload)) + payload
    pixels = bytearray(image.tobytes())
    for i in range(len(packet) * 8):
        pixel, channel = divmod(i, 3)
        offset = pixel * 4 + channel
        bit = (packet[i // 8] >> (7 - i % 8)) & 1
        pixels[offset] = (pixels[offset] & 0xFE) | bit
    Image.frombytes("RGBA", image.size, bytes(pixels)).save(destination, format="PNG")


def extract(source):
    with Image.open(source) as original:
        if original.format != "PNG": raise ValueError("Cần ảnh PNG.")
        image = original.convert("RGBA")
    pixels = image.tobytes()
    def read(count):
        result = bytearray(count)
        for i in range(count * 8):
            pixel, channel = divmod(i, 3)
            result[i // 8] |= (pixels[pixel * 4 + channel] & 1) << (7 - i % 8)
        return bytes(result)
    if image.width * image.height * 3 < HEADER * 8: raise ValueError("Ảnh không chứa header LSB.")
    header = read(HEADER)
    if header[:len(MAGIC)] != MAGIC: raise ValueError("Không tìm thấy dữ liệu LSB.")
    size, crc = struct.unpack(">II", header[len(MAGIC):])
    if size > capacity(*image.size): raise ValueError("Header LSB hỏng.")
    payload = read(HEADER + size)[HEADER:]
    if zlib.crc32(payload) != crc: raise ValueError("Dữ liệu LSB bị hỏng.")
    return payload
