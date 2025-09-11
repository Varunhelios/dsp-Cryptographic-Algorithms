"""
Diffie-Hellman (DH) key exchange demo using a safe prime group (educational only).
Generates a safe prime p = 2q + 1 and a generator g (defaults to 2), then
performs a key exchange between two parties A and B to derive a shared secret.

NOTE: This is for learning purposes only. Do not use in production.
"""
from __future__ import annotations

import random
import secrets
from dataclasses import dataclass
from typing import Tuple

# Miller-Rabin primality test (copied/simplified from crypto.rsa)

def _is_probable_prime(n: int, k: int = 8) -> bool:
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for p in small_primes:
        if n % p == 0:
            return n == p
    # write n-1 = 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(k):
        a = random.randrange(2, n - 2)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_safe_prime(bits: int) -> Tuple[int, int]:
    """Generate a safe prime p = 2q + 1 of approx 'bits' bits and return (p, q)."""
    assert bits >= 64, "Use at least 64 bits (bigger is safer but slower)."
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1  # ensure high and low bits
        if not _is_probable_prime(q):
            continue
        p = 2 * q + 1
        if _is_probable_prime(p):
            return p, q


@dataclass
class DHParams:
    p: int  # safe prime
    g: int  # generator


class DiffieHellman:
    def __init__(self, bits: int = 256):
        # generate params
        p, _ = _generate_safe_prime(bits)
        self.params = DHParams(p=p, g=2)
        # private/public for this party
        self.priv = self._gen_private()
        self.pub = self._gen_public(self.priv)

    def _gen_private(self) -> int:
        # 2..p-2
        return secrets.randbelow(self.params.p - 3) + 2

    def _gen_public(self, priv: int) -> int:
        return pow(self.params.g, priv, self.params.p)

    def generate_peer(self) -> Tuple[int, int]:
        """Generate a second party for demo, returning (privB, pubB)."""
        priv_b = self._gen_private()
        pub_b = self._gen_public(priv_b)
        return priv_b, pub_b

    def derive_shared(self, other_public: int, priv: int | None = None) -> int:
        if priv is None:
            priv = self.priv
        if not (2 <= other_public <= self.params.p - 2):
            raise ValueError("Invalid peer public value")
        return pow(other_public, priv, self.params.p)


def demo() -> Tuple[int, int, int]:
    """
    Demonstrate DH key exchange. Returns (A_shared, B_shared, p) for quick verification.
    """
    dh = DiffieHellman(bits=256)  # small for speed in demo
    # Party A already has (privA, pubA) inside dh
    A_priv, A_pub = dh.priv, dh.pub
    # Party B
    B_priv, B_pub = dh.generate_peer()
    # Exchange pubA <-> pubB and derive
    A_shared = dh.derive_shared(B_pub, A_priv)
    B_shared = dh.derive_shared(A_pub, B_priv)
    assert A_shared == B_shared
    return A_shared, B_shared, dh.params.p


if __name__ == "__main__":
    print("-- Diffie-Hellman Demo --")
    bits_in = input("Safe prime size in bits (e.g., 256): ")
    try:
        bits = int(bits_in) if bits_in.strip() else 256
    except Exception:
        bits = 256
    dh = DiffieHellman(bits=bits)
    print("Parameters:")
    print("p:", dh.params.p)
    print("g:", dh.params.g)
    print("A public:", dh.pub)
    B_priv, B_pub = dh.generate_peer()
    print("B public:", B_pub)
    A_shared = dh.derive_shared(B_pub)
    B_shared = dh.derive_shared(dh.pub, B_priv)
    print("Shared (A):", A_shared)
    print("Shared (B):", B_shared)
    print("Match:", A_shared == B_shared)
