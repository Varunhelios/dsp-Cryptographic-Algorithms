"""
Monoalphabetic substitution cipher.
Allows providing a 26-letter key (mapping A..Z). Non-letters are passed through.
"""
import random
import string
from typing import Dict, Tuple, Optional

ALPHABET = string.ascii_uppercase

class MonoalphabeticCipher:
    def __init__(self, key: Optional[str] = None):
        """
        key: 26 unique uppercase letters mapping A..Z -> key[i]
        If None, a random key is generated.
        """
        if key is None:
            key = self.generate_random_key()
        key = key.upper()
        if len(key) != 26 or sorted(key) != sorted(ALPHABET):
            raise ValueError("Key must be a permutation of 26 uppercase letters")
        self.enc_map: Dict[str, str] = {p: c for p, c in zip(ALPHABET, key)}
        self.dec_map: Dict[str, str] = {c: p for p, c in zip(ALPHABET, key)}

    @staticmethod
    def generate_random_key() -> str:
        letters = list(ALPHABET)
        random.shuffle(letters)
        return ''.join(letters)

    def encrypt(self, plaintext: str) -> str:
        out = []
        for ch in plaintext:
            if ch.isalpha():
                is_lower = ch.islower()
                c = self.enc_map[ch.upper()]
                out.append(c.lower() if is_lower else c)
            else:
                out.append(ch)
        return ''.join(out)

    def decrypt(self, ciphertext: str) -> str:
        out = []
        for ch in ciphertext:
            if ch.isalpha():
                is_lower = ch.islower()
                p = self.dec_map[ch.upper()]
                out.append(p.lower() if is_lower else p)
            else:
                out.append(ch)
        return ''.join(out)


def demo() -> Tuple[str, str, str]:
    text = "HELLO WORLD"
    key = MonoalphabeticCipher.generate_random_key()
    c = MonoalphabeticCipher(key)
    enc = c.encrypt(text)
    dec = c.decrypt(enc)
    return key, enc, dec

if __name__ == "__main__":
    print("-- Monoalphabetic Cipher --")
    key_in = input("Enter 26-letter key (blank = random): ")
    if not key_in:
        key_in = MonoalphabeticCipher.generate_random_key()
        print("Generated key:", key_in)
    try:
        c = MonoalphabeticCipher(key_in)
    except Exception as e:
        print("Invalid key:", e)
        raise SystemExit(1)
    text = input("Text: ") or "HELLO WORLD"
    enc = c.encrypt(text)
    dec = c.decrypt(enc)
    print("[Monoalphabetic] Encrypted:", enc)
    print("[Monoalphabetic] Decrypted:", dec)
