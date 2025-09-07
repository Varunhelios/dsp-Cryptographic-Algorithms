"""
Caesar Cipher implementation.
Provides CaesarCipher with encrypt and decrypt methods.
"""
from typing import Tuple

class CaesarCipher:
    def __init__(self, shift: int = 3):
        self.shift = shift % 26

    @staticmethod
    def _shift_char(ch: str, shift: int) -> str:
        if 'A' <= ch <= 'Z':
            base = ord('A')
            return chr((ord(ch) - base + shift) % 26 + base)
        if 'a' <= ch <= 'z':
            base = ord('a')
            return chr((ord(ch) - base + shift) % 26 + base)
        return ch

    def encrypt(self, plaintext: str) -> str:
        return ''.join(self._shift_char(ch, self.shift) for ch in plaintext)

    def decrypt(self, ciphertext: str) -> str:
        return ''.join(self._shift_char(ch, -self.shift) for ch in ciphertext)


def demo() -> Tuple[str, str]:
    text = "Attack at dawn!"
    c = CaesarCipher(shift=3)
    enc = c.encrypt(text)
    dec = c.decrypt(enc)
    return enc, dec

if __name__ == "__main__":
    try:
        s = input("Shift (e.g., 3): ")
        shift = int(s) if s.strip() != "" else 3
    except Exception:
        shift = 3
    text = input("Text: ") or "Attack at dawn!"
    c = CaesarCipher(shift=shift)
    enc = c.encrypt(text)
    dec = c.decrypt(enc)
    print("[Caesar] Encrypted:", enc)
    print("[Caesar] Decrypted:", dec)
