"""
One-Time Pad (OTP) demo using XOR on bytes.
Generates random key equal to message length during encryption.
"""
import os
from typing import Tuple, Optional

class OneTimePadCipher:
    @staticmethod
    def xor_bytes(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def encrypt(self, plaintext: str, key: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        data = plaintext.encode('utf-8')
        if key is None:
            key = os.urandom(len(data))
        if len(key) < len(data):
            raise ValueError("Key must be at least as long as the plaintext bytes")
        cipher = self.xor_bytes(data, key)
        return cipher, key

    def decrypt(self, ciphertext: bytes, key: bytes) -> str:
        plain_bytes = self.xor_bytes(ciphertext, key)
        return plain_bytes.decode('utf-8', errors='replace')


def demo() -> Tuple[str, str]:
    otp = OneTimePadCipher()
    text = "Hello OTP"
    cipher, key = otp.encrypt(text)
    dec = otp.decrypt(cipher, key)
    return cipher.hex(), dec

if __name__ == "__main__":
    print("-- One-Time Pad --")
    text = input("Plaintext: ") or "Hello OTP"
    key_hex = input("Key (hex, blank to generate): ")
    otp = OneTimePadCipher()
    if key_hex.strip():
        try:
            key = bytes.fromhex(key_hex.strip())
        except ValueError:
            print("Invalid hex for key")
            raise SystemExit(1)
        ct, k = otp.encrypt(text, key=key)
    else:
        ct, k = otp.encrypt(text)
    dec = otp.decrypt(ct, k)
    print("[OTP] Cipher (hex):", ct.hex())
    print("[OTP] Key    (hex):", k.hex())
    print("[OTP] Decrypted:", dec)
