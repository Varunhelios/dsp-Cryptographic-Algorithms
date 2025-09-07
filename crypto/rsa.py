"""
RSA demo: key generation, encryption, decryption (no padding, educational only).
"""
import random
from typing import Tuple

# Miller-Rabin primality test

def _is_probable_prime(n: int, k: int = 8) -> bool:
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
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


def _generate_prime(bits: int) -> int:
    while True:
        p = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(p):
            return p


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m


class RSA:
    def __init__(self, bits: int = 512):
        # generate two primes of bits/2
        p = _generate_prime(bits // 2)
        q = _generate_prime(bits // 2)
        self.n = p * q
        phi = (p - 1) * (q - 1)
        self.e = 65537
        if phi % self.e == 0:
            # fallback choose another e
            self.e = 3
            while egcd(self.e, phi)[0] != 1:
                self.e += 2
        self.d = modinv(self.e, phi)

    def encrypt_int(self, m: int) -> int:
        if m >= self.n:
            raise ValueError("Message integer too large for this modulus")
        return pow(m, self.e, self.n)

    def decrypt_int(self, c: int) -> int:
        return pow(c, self.d, self.n)

    def encrypt(self, message: str) -> int:
        m = int.from_bytes(message.encode('utf-8'), 'big')
        return self.encrypt_int(m)

    def decrypt(self, ciphertext_int: int) -> str:
        m = self.decrypt_int(ciphertext_int)
        # reconstruct minimal bytes
        length = (m.bit_length() + 7) // 8
        return m.to_bytes(length, 'big').decode('utf-8', errors='replace')


def demo() -> Tuple[int, str]:
    rsa = RSA(bits=256)  # smaller for speed/demo
    message = "Hello RSA"
    c = rsa.encrypt(message)
    p = rsa.decrypt(c)
    return c, p

if __name__ == "__main__":
    print("-- RSA Demo --")
    try:
        bits_in = input("Key size in bits (e.g., 256): ")
        bits = int(bits_in) if bits_in.strip() else 256
    except Exception:
        bits = 256
    print("Generating keys... (this may take a moment)")
    rsa = RSA(bits=bits)
    print("Public key (e, n):", rsa.e, rsa.n)
    print("Private exponent d:", rsa.d)
    msg = input("Message to encrypt: ") or "Hello RSA"
    m_int = int.from_bytes(msg.encode('utf-8'), 'big')
    if m_int >= rsa.n:
        print("Message too long for modulus; try a shorter message or larger key size.")
    else:
        c = rsa.encrypt(msg)
        p = rsa.decrypt(c)
        print("[RSA] Cipher (int):", c)
        print("[RSA] Decrypted:", p)
