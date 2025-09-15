"""
Pseudo-Random Number Generators (educational):
- LCG: Linear Congruential Generator
- BBS: Blum Blum Shub (bit-level, cryptographically inspired)

These are for learning purposes. Parameters chosen are small defaults for speed.
"""
from __future__ import annotations

import math
import secrets
from typing import List, Tuple


class LCG:
    """Linear Congruential Generator.
    State update: X_{n+1} = (a*X_n + c) mod m
    """
    def __init__(self, seed: int, a: int = 1664525, c: int = 1013904223, m: int = 2**32):
        if m <= 0:
            raise ValueError("Modulus m must be positive")
        self.a = a % m
        self.c = c % m
        self.m = m
        self.state = seed % m

    def next(self) -> int:
        self.state = (self.a * self.state + self.c) % self.m
        return self.state

    def sequence(self, n: int) -> List[int]:
        return [self.next() for _ in range(n)]

    def random_bytes(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            x = self.next()
            out.extend(x.to_bytes(4, 'big'))
        return bytes(out[:n])


# Helpers for primes for BBS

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
        a = secrets.randbelow(n - 3) + 2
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


def _gen_prime_3mod4(bits: int) -> int:
    assert bits >= 16
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1  # ensure top and odd
        if p % 4 != 3:
            p += (3 - p) % 4  # bump to 3 mod 4
        if _is_probable_prime(p):
            return p


class BBS:
    """Blum Blum Shub generator.
    x_{n+1} = x_n^2 mod N, output the LSB of x_n (or multiple bits).
    N should be a product of two large primes p, q congruent to 3 mod 4.
    """
    def __init__(self, N: int, seed: int | None = None):
        if N <= 0:
            raise ValueError("Modulus N must be positive")
        self.N = N
        if seed is None:
            seed = secrets.randbelow(N - 2) + 2
        if math.gcd(seed, N) != 1:
            # find a coprime seed
            while math.gcd(seed, N) != 1:
                seed = secrets.randbelow(N - 2) + 2
        self.state = pow(seed, 2, N)

    @staticmethod
    def generate_modulus(bits: int = 128) -> Tuple[int, int, int]:
        """Generate (p, q, N) with p ≡ q ≡ 3 (mod 4)."""
        half = max(16, bits // 2)
        p = _gen_prime_3mod4(half)
        q = _gen_prime_3mod4(half)
        while p == q:
            q = _gen_prime_3mod4(half)
        return p, q, p * q

    def next_bit(self) -> int:
        self.state = pow(self.state, 2, self.N)
        return self.state & 1

    def next_bits(self, k: int) -> int:
        val = 0
        for _ in range(k):
            val = (val << 1) | self.next_bit()
        return val

    def next_bytes(self, n: int) -> bytes:
        out = bytearray()
        for _ in range(n):
            out.append(self.next_bits(8))
        return bytes(out)


def demo_lcg() -> List[int]:
    l = LCG(seed=12345)
    return l.sequence(10)


def demo_bbs() -> Tuple[str, int]:
    p, q, N = BBS.generate_modulus(bits=64)
    g = BBS(N)
    data = g.next_bytes(16)
    return data.hex(), N
