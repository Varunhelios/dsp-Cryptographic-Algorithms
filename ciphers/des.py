"""
Educational DES (Data Encryption Standard) implementation.
- 64-bit blocks (8 bytes), 56-bit effective key (8 bytes given, parity ignored)
- 16-round Feistel network with standard DES tables
- ECB mode with PKCS#7-like padding for string encrypt/decrypt demo

This code is for learning purposes only; DES is obsolete and insecure for
real-world use. Prefer modern algorithms like AES.
"""
from __future__ import annotations

from typing import Tuple, List

BLOCK_SIZE = 8  # bytes

# Initial Permutation (IP)
IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

# Final Permutation (FP)
FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

# Expansion E (32 -> 48)
E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

# Permutation P (32-bit)
P = [
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25,
]

# Permuted Choice 1 (PC-1) for key (64 -> 56)
PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

# Permuted Choice 2 (PC-2) for key (56 -> 48)
PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

# Number of left shifts for each round
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# S-boxes (8 boxes of 4x16)
SBOXES = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]


def _permute(bits: int, table: List[int], input_len: int) -> int:
    """Permute bits according to table (1-indexed positions)."""
    out = 0
    for idx in table:
        out = (out << 1) | ((bits >> (input_len - idx)) & 1)
    return out


def _left_rotate28(x: int, s: int) -> int:
    x &= (1 << 28) - 1
    return ((x << s) | (x >> (28 - s))) & ((1 << 28) - 1)


def _sbox_substitution(x48: int) -> int:
    out32 = 0
    for i in range(8):
        # take 6-bit chunk
        chunk = (x48 >> (42 - 6 * i)) & 0x3F
        row = ((chunk & 0b100000) >> 4) | (chunk & 0b000001)  # b1b6
        col = (chunk >> 1) & 0b1111  # b2..b5
        s = SBOXES[i][row][col]
        out32 = (out32 << 4) | s
    return out32


class DESEncryptor:
    def __init__(self, key: bytes):
        if len(key) != 8:
            raise ValueError("DES key must be 8 bytes")
        self.key = int.from_bytes(key, 'big')
        self.round_keys = self._key_schedule(self.key)

    @staticmethod
    def _key_schedule(key64: int) -> List[int]:
        # Apply PC1 (64 -> 56)
        k56 = _permute(key64, PC1, 64)
        C = (k56 >> 28) & ((1 << 28) - 1)
        D = k56 & ((1 << 28) - 1)
        rks: List[int] = []
        for s in SHIFTS:
            C = _left_rotate28(C, s)
            D = _left_rotate28(D, s)
            cd = (C << 28) | D
            rk = _permute(cd, PC2, 56)  # 48-bit round key
            rks.append(rk)
        return rks

    @staticmethod
    def _f(r32: int, rk48: int) -> int:
        # E expand to 48, XOR with rk, S-box to 32, permute P
        e = _permute(r32, E, 32)
        x = e ^ rk48
        s = _sbox_substitution(x)
        p = _permute(s, P, 32)
        return p

    @staticmethod
    def _ip(x64: int) -> int:
        return _permute(x64, IP, 64)

    @staticmethod
    def _fp(x64: int) -> int:
        return _permute(x64, FP, 64)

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

    def encrypt_block(self, block8: bytes) -> bytes:
        x = int.from_bytes(block8, 'big')
        x = self._ip(x)
        L = (x >> 32) & 0xFFFFFFFF
        R = x & 0xFFFFFFFF
        for i in range(16):
            L, R = R, L ^ self._f(R, self.round_keys[i])
            L &= 0xFFFFFFFF; R &= 0xFFFFFFFF
        preout = (R << 32) | L
        y = self._fp(preout)
        return y.to_bytes(8, 'big')

    def decrypt_block(self, block8: bytes) -> bytes:
        x = int.from_bytes(block8, 'big')
        x = self._ip(x)
        L = (x >> 32) & 0xFFFFFFFF
        R = x & 0xFFFFFFFF
        for i in range(15, -1, -1):
            L, R = R, L ^ self._f(R, self.round_keys[i])
            L &= 0xFFFFFFFF; R &= 0xFFFFFFFF
        preout = (R << 32) | L
        y = self._fp(preout)
        return y.to_bytes(8, 'big')

    def encrypt(self, plaintext: str) -> bytes:
        data = self._pad(plaintext.encode('utf-8'))
        out = bytearray()
        for i in range(0, len(data), BLOCK_SIZE):
            out.extend(self.encrypt_block(data[i:i+BLOCK_SIZE]))
        return bytes(out)

    def decrypt(self, ciphertext: bytes) -> str:
        if len(ciphertext) % BLOCK_SIZE != 0:
            raise ValueError("Ciphertext length must be multiple of 8")
        out = bytearray()
        for i in range(0, len(ciphertext), BLOCK_SIZE):
            out.extend(self.decrypt_block(ciphertext[i:i+BLOCK_SIZE]))
        plain = self._unpad(bytes(out))
        return plain.decode('utf-8', errors='replace')


def demo() -> Tuple[str, str]:
    key = b"8bytekey"
    des = DESEncryptor(key)
    text = "DES demo text"
    ct = des.encrypt(text)
    pt = des.decrypt(ct)
    return ct.hex(), pt


if __name__ == "__main__":
    print("-- DES (Educational) --")
    key_in = (input("Key (8 chars, default '8bytekey'): ") or "8bytekey").encode('utf-8')
    if len(key_in) != 8:
        print("Key must be exactly 8 bytes; truncating/padding with zeros as demo")
        key_in = (key_in + b"\x00" * 8)[:8]
    des = DESEncryptor(key_in)
    pt = input("Plaintext: ") or "DES demo text"
    ct = des.encrypt(pt)
    dec = des.decrypt(ct)
    print("[DES] Cipher (hex):", ct.hex())
    print("[DES] Decrypted:", dec)
