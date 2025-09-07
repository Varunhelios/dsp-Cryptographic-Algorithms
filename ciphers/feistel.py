"""
Simple Feistel-like block cipher (educational, NOT secure).
- 64-bit (8-byte) blocks
- 16 rounds
- PKCS#7-like padding for text to bytes
"""
import struct
import hashlib
from typing import Tuple, List

BLOCK_SIZE = 8
ROUNDS = 16

class FeistelBlockCipher:
    def __init__(self, key: bytes):
        if not key:
            raise ValueError("Key must be non-empty bytes")
        self.key = key
        self.round_keys = self._derive_round_keys(key)

    @staticmethod
    def _derive_round_keys(key: bytes) -> List[bytes]:
        # Derive 16 round keys from master key using SHA256 chaining
        rk = []
        seed = key
        for r in range(ROUNDS):
            seed = hashlib.sha256(seed + r.to_bytes(2, 'big')).digest()
            rk.append(seed[:4])  # 32-bit round key
        return rk

    @staticmethod
    def _F(right32: int, rk: bytes) -> int:
        # Simple mixing function: add round key, rotate, and apply non-linear step
        k = int.from_bytes(rk, 'big')
        x = (right32 + k) & 0xFFFFFFFF
        # rotate left by 7
        x = ((x << 7) | (x >> (32 - 7))) & 0xFFFFFFFF
        # non-linear: mix via hash nibble selection
        h = hashlib.sha256(x.to_bytes(4, 'big')).digest()
        s = int.from_bytes(h[:4], 'big')
        return s

    @staticmethod
    def _pad(data: bytes) -> bytes:
        pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
        if pad_len == 0:
            pad_len = BLOCK_SIZE
        return data + bytes([pad_len] * pad_len)

    @staticmethod
    def _unpad(data: bytes) -> bytes:
        if not data:
            return data
        pad_len = data[-1]
        if pad_len < 1 or pad_len > BLOCK_SIZE or data[-pad_len:] != bytes([pad_len] * pad_len):
            raise ValueError("Invalid padding")
        return data[:-pad_len]

    @staticmethod
    def _split_block(block: bytes) -> Tuple[int, int]:
        L, R = struct.unpack('>II', block)
        return L, R

    @staticmethod
    def _join_block(L: int, R: int) -> bytes:
        return struct.pack('>II', L & 0xFFFFFFFF, R & 0xFFFFFFFF)

    def encrypt_block(self, block: bytes) -> bytes:
        L, R = self._split_block(block)
        for r in range(ROUNDS):
            F = self._F(R, self.round_keys[r])
            L, R = R, (L ^ F) & 0xFFFFFFFF
        return self._join_block(L, R)

    def decrypt_block(self, block: bytes) -> bytes:
        L, R = self._split_block(block)
        for r in reversed(range(ROUNDS)):
            F = self._F(L, self.round_keys[r])
            L, R = (R ^ F) & 0xFFFFFFFF, L
        return self._join_block(L, R)

    def encrypt(self, plaintext: str) -> bytes:
        data = plaintext.encode('utf-8')
        data = self._pad(data)
        out = bytearray()
        for i in range(0, len(data), BLOCK_SIZE):
            out.extend(self.encrypt_block(data[i:i+BLOCK_SIZE]))
        return bytes(out)

    def decrypt(self, ciphertext: bytes) -> str:
        if len(ciphertext) % BLOCK_SIZE != 0:
            raise ValueError("Ciphertext must be multiple of 8 bytes")
        out = bytearray()
        for i in range(0, len(ciphertext), BLOCK_SIZE):
            out.extend(self.decrypt_block(ciphertext[i:i+BLOCK_SIZE]))
        plain = self._unpad(bytes(out))
        return plain.decode('utf-8', errors='replace')


def demo() -> Tuple[str, str]:
    key = b'secretkey'
    f = FeistelBlockCipher(key)
    text = "Feistel demo text"
    ct = f.encrypt(text)
    pt = f.decrypt(ct)
    return ct.hex(), pt

if __name__ == "__main__":
    print("-- Simple Feistel Block Cipher --")
    key = (input("Key (string): ") or "secretkey").encode('utf-8')
    f = FeistelBlockCipher(key)
    text = input("Plaintext: ") or "Feistel demo text"
    ct = f.encrypt(text)
    pt = f.decrypt(ct)
    print("[Feistel] Cipher (hex):", ct.hex())
    print("[Feistel] Decrypted:", pt)
