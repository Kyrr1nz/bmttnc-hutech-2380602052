from pathlib import Path
from steganography import hide


if __name__ == "__main__":
    source = Path(__file__).with_name("image.jpg")
    output = Path(__file__).with_name("encoded_image.png")
    message = input("Message to hide: ")
    hide(source, output, message)
    print(f"Saved hidden message to {output.name}")
