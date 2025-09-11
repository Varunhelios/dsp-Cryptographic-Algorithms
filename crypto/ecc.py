"""
Elliptic Curve cryptography demo (ECDH + a very simple ECIES-like encryption).

Implements minimal elliptic curve arithmetic over a prime field and provides:
- Key pair generation (private scalar, public point)
- ECDH shared secret derivation
- Simple ECIES-style encryption using XOR with a key derived from the shared secret

Curve: secp256k1 parameters (for illustration). This is educational code only.
Do NOT use in production.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Optional, Tuple

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
Gx = 55066263022277343669578718895168534326250603453777594175500187360389116729240
Gy = 32670510020758816978083085130507043184471273380659243275938904335757337482424
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@dataclass(frozen=True)
class ECPoint:
    x: Optional[int]
    y: Optional[int]

    def is_infinity(self) -> bool:
        return self.x is None and self.y is None


INF = ECPoint(None, None)
G = ECPoint(Gx, Gy)


def mod_inv(a: int, m: int) -> int:
    # Extended Euclidean Algorithm
    if a == 0:
        raise ZeroDivisionError("inverse of 0")
    lm, hm = 1, 0
    low, high = a % m, m
    while low > 1:
        r = high // low
        nm, new = hm - lm * r, high - low * r
        lm, low, hm, high = nm, new, lm, low
    return lm % m


def point_add(p: ECPoint, q: ECPoint) -> ECPoint:
    if p.is_infinity():
        return q
    if q.is_infinity():
        return p
    if p.x == q.x and (p.y != q.y or p.y == 0):
        return INF
    if p.x == q.x:
        # p == q, use tangent
        s = (3 * p.x * p.x + A) * mod_inv(2 * p.y, P) % P
    else:
        # chord slope
        s = (q.y - p.y) * mod_inv((q.x - p.x) % P, P) % P
    rx = (s * s - p.x - q.x) % P
    ry = (s * (p.x - rx) - p.y) % P
    return ECPoint(rx, ry)


def scalar_mult(k: int, p: ECPoint) -> ECPoint:
    if k % N == 0 or p.is_infinity():
        return INF
    result = INF
    addend = p
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


class ECC:
    def __init__(self):
        pass

    def generate_keypair(self) -> Tuple[int, ECPoint]:
        priv = int.from_bytes(os.urandom(32), 'big') % N
        if priv == 0:
            priv = 1
        pub = scalar_mult(priv, G)
        return priv, pub

    def ecdh(self, priv: int, peer_pub: ECPoint) -> bytes:
        S = scalar_mult(priv, peer_pub)
        if S.is_infinity():
            raise ValueError("Invalid shared point (infinity)")
        # Use x-coordinate as input to KDF
        x_bytes = S.x.to_bytes(32, 'big')
        return hashlib.sha256(x_bytes).digest()

    def enc(self, peer_pub: ECPoint, plaintext: bytes) -> Tuple[ECPoint, bytes]:
        # ECIES-like: choose ephemeral k, compute R = kG, shared = k*peer_pub, derive key, XOR
        k, R = self.generate_keypair()
        shared_key = self.ecdh(k, peer_pub)
        keystream = hashlib.sha256(shared_key + b'ECIES').digest()
        # XOR stream up to plaintext length (extend if needed)
        stream = bytearray()
        while len(stream) < len(plaintext):
            keystream = hashlib.sha256(keystream).digest()
            stream.extend(keystream)
        ct = bytes(a ^ b for a, b in zip(plaintext, stream[: len(plaintext)]))
        return R, ct

    def dec(self, priv: int, R: ECPoint, ciphertext: bytes) -> bytes:
        shared_key = self.ecdh(priv, R)
        keystream = hashlib.sha256(shared_key + b'ECIES').digest()
        stream = bytearray()
        while len(stream) < len(ciphertext):
            keystream = hashlib.sha256(keystream).digest()
            stream.extend(keystream)
        pt = bytes(a ^ b for a, b in zip(ciphertext, stream[: len(ciphertext)]))
        return pt


def demo() -> Tuple[bytes, bytes]:
    ecc = ECC()
    # Alice
    a_priv, a_pub = ecc.generate_keypair()
    # Bob
    b_priv, b_pub = ecc.generate_keypair()
    # Encrypt msg to Bob using his public key
    msg = b"Hello ECC"
    R, ct = ecc.enc(b_pub, msg)
    pt = ecc.dec(b_priv, R, ct)
    assert pt == msg
    return ct, pt


if __name__ == "__main__":
    print("-- ECC Demo (secp256k1) --")
    ecc = ECC()
    a_priv, a_pub = ecc.generate_keypair()
    b_priv, b_pub = ecc.generate_keypair()
    print("Alice public:", (a_pub.x, a_pub.y))
    print("Bob public:", (b_pub.x, b_pub.y))
    # ECDH
    a_key = ecc.ecdh(a_priv, b_pub)
    b_key = ecc.ecdh(b_priv, a_pub)
    print("ECDH match:", a_key == b_key)
    # ECIES demo
    msg = (input("Message to encrypt (default: Hello ECC): ") or "Hello ECC").encode("utf-8")
    R, ct = ecc.enc(b_pub, msg)
    pt = ecc.dec(b_priv, R, ct)
    print("Cipher (hex):", ct.hex())
    print("Decrypted:", pt.decode('utf-8', errors='replace'))
