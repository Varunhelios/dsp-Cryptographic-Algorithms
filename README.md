# Cryptography Demo Suite (Python)

This project demonstrates multiple classical and modern cryptographic algorithms. Each algorithm is implemented in its own Python module with `encrypt()` and `decrypt()` methods where applicable, and a simple text-based menu in `main.py` lets you interactively try them.

## Algorithms Included

- Caesar Cipher — `ciphers/caesar.py`
- Monoalphabetic Cipher — `ciphers/monoalphabetic.py`
- Playfair Cipher — `ciphers/playfair.py`
- Hill Cipher (2x2) — `ciphers/hill.py`
- Vigenère (Polyalphabetic) — `ciphers/vigenere.py`
- One-Time Pad — `ciphers/otp.py`
- Simple Feistel Block Cipher — `ciphers/feistel.py`
- RSA (keygen, encrypt, decrypt) — `crypto/rsa.py`
- Steganography (PNG LSB) — `stego/lsb_png.py`

> Note: All implementations are educational. Do not use them for real security.

## Requirements

- Python 3.9+
- `numpy` (for Hill cipher)
- `Pillow` (for PNG steganography)

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run

From the project root:

```bash
python main.py
```

Follow the on-screen menu to select an algorithm. Each option demonstrates encryption and decryption for a sample input (you can provide your own input as well).

## Steganography Usage

- Hide text in a PNG:
  - Choose menu option 9 → 1.
  - Provide an input `.png` path, an output path, and the message to hide.
- Extract text from a PNG:
  - Choose menu option 9 → 2.
  - Provide the path to the stego image.

## RSA Notes

- Generates small keys for demonstration (default 256-bit) using Miller–Rabin primality test.
- No padding is used (raw RSA). For real applications, use proper padding (e.g., OAEP) and audited libraries.

## File Structure

```
.
├─ ciphers/
│  ├─ __init__.py
│  ├─ caesar.py
│  ├─ monoalphabetic.py
│  ├─ playfair.py
│  ├─ hill.py
│  ├─ vigenere.py
│  ├─ otp.py
│  └─ feistel.py
├─ crypto/
│  ├─ __init__.py
│  └─ rsa.py
├─ stego/
│  ├─ __init__.py
│  └─ lsb_png.py
├─ main.py
├─ requirements.txt
└─ README.md
```

## Quick Demos (non-interactive)

Each module has a `demo()` function and can be run directly, e.g.:

```bash
python -m ciphers.caesar
python -m ciphers.vigenere
python -m crypto.rsa
```

## Disclaimer

These implementations are for learning purposes only. Do not use them to protect sensitive information.
