"""
PNG LSB steganography using Pillow (PIL).
- hide_text(input_png_path, output_png_path, message)
- extract_text(image_path)
"""
from typing import Tuple
from PIL import Image

BITS_FOR_LENGTH = 32  # store message length in bits


def _set_bit(value: int, bit: int) -> int:
    return (value & ~1) | (bit & 1)


def _get_bit(value: int) -> int:
    return value & 1


def hide_text(input_png_path: str, output_png_path: str, message: str) -> None:
    img = Image.open(input_png_path)
    img = img.convert('RGB')
    pixels = img.load()

    data = message.encode('utf-8')
    bitstream = []
    length = len(data)
    # prepend 32-bit length (bytes count)
    for i in range(BITS_FOR_LENGTH):
        bitstream.append((length >> (BITS_FOR_LENGTH - 1 - i)) & 1)
    for byte in data:
        for i in range(8):
            bitstream.append((byte >> (7 - i)) & 1)

    width, height = img.size
    capacity = width * height * 3
    if len(bitstream) > capacity:
        raise ValueError("Message too long to hide in this image")

    idx = 0
    for y in range(height):
        for x in range(width):
            if idx >= len(bitstream):
                break
            r, g, b = pixels[x, y]
            for channel in range(3):
                if idx >= len(bitstream):
                    break
                bit = bitstream[idx]
                if channel == 0:
                    r = _set_bit(r, bit)
                elif channel == 1:
                    g = _set_bit(g, bit)
                else:
                    b = _set_bit(b, bit)
                idx += 1
            pixels[x, y] = (r, g, b)
        if idx >= len(bitstream):
            break

    img.save(output_png_path, format='PNG')


def extract_text(image_path: str) -> str:
    img = Image.open(image_path)
    img = img.convert('RGB')
    pixels = img.load()
    width, height = img.size

    bits = []
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            bits.extend([_get_bit(r), _get_bit(g), _get_bit(b)])

    # read length
    if len(bits) < BITS_FOR_LENGTH:
        raise ValueError("Image too small or no data")
    length = 0
    for i in range(BITS_FOR_LENGTH):
        length = (length << 1) | bits[i]

    # read message bytes
    needed = BITS_FOR_LENGTH + length * 8
    if needed > len(bits):
        raise ValueError("Encoded data incomplete or corrupted")
    data = bytearray()
    idx = BITS_FOR_LENGTH
    for _ in range(length):
        byte = 0
        for i in range(8):
            byte = (byte << 1) | bits[idx]
            idx += 1
        data.append(byte)
    return data.decode('utf-8', errors='replace')


def demo() -> Tuple[str, str]:
    # This demo requires providing actual image paths by the caller.
    # Here we just return function names to indicate usage.
    return (
        "Use hide_text(input.png, output.png, 'Secret')",
        "Use extract_text(output.png)",
    )

if __name__ == "__main__":
    print("-- Steganography (PNG LSB) --")
    print("1. Hide text in PNG")
    print("2. Extract text from PNG")
    ch = input("Select: ")
    if ch == '1':
        in_path = input("Input PNG path: ")
        out_path = input("Output PNG path: ") or "output.png"
        msg = input("Message to hide: ") or "Secret"
        try:
            hide_text(in_path, out_path, msg)
            print("Hidden message saved to:", out_path)
        except Exception as e:
            print("Error:", e)
    elif ch == '2':
        path = input("PNG path: ")
        try:
            msg = extract_text(path)
            print("Extracted message:", msg)
        except Exception as e:
            print("Error:", e)
    else:
        print("Invalid choice")
