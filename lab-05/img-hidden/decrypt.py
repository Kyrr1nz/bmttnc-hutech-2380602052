from pathlib import Path
from steganography import reveal


if __name__ == "__main__":
    image = Path(__file__).with_name("encoded_image.png")
    try:
        print("Hidden message:", reveal(image))
    except (FileNotFoundError, ValueError) as exc:
        print("Error:", exc)
