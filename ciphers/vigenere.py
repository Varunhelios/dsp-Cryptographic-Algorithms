"""
Vigenere (polyalphabetic) cipher.
"""
from typing import Tuple

class VigenereCipher:
    def __init__(self, key: str):
        if not key:
            raise ValueError("Key must be non-empty")
        self.key = ''.join(ch for ch in key if ch.isalpha())
        if not self.key:
            raise ValueError("Key must contain at least one alphabetic character")

    @staticmethod
    def _shift_char(ch: str, k: int) -> str:
        if 'A' <= ch <= 'Z':
            base = ord('A')
            return chr((ord(ch) - base + k) % 26 + base)
        if 'a' <= ch <= 'z':
            base = ord('a')
            return chr((ord(ch) - base + k) % 26 + base)
        return ch

    def encrypt(self, plaintext: str) -> str:
        res = []
        j = 0
        for ch in plaintext:
            if ch.isalpha():
                k = ord(self.key[j % len(self.key)].lower()) - ord('a')
                res.append(self._shift_char(ch, k))
                j += 1
            else:
                res.append(ch)
        return ''.join(res)

    def decrypt(self, ciphertext: str) -> str:
        res = []
        j = 0
        for ch in ciphertext:
            if ch.isalpha():
                k = ord(self.key[j % len(self.key)].lower()) - ord('a')
                res.append(self._shift_char(ch, -k))
                j += 1
            else:
                res.append(ch)
        return ''.join(res)


def demo() -> Tuple[str, str]:
    v = VigenereCipher("LEMON")
    text = "ATTACK AT DAWN"
    enc = v.encrypt(text)
    dec = v.decrypt(enc)
    return enc, dec

if __name__ == "__main__":
    print("-- Vigenere Cipher --")
    key = input("Key: ") or "LEMON"
    v = VigenereCipher(key)
    text = input("Text: ") or "ATTACK AT DAWN"
    enc = v.encrypt(text)
    dec = v.decrypt(enc)
    print("[Vigenere] Encrypted:", enc)
    print("[Vigenere] Decrypted:", dec)
