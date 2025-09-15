"""
Cryptography demo suite with multiple algorithms.
Run this file to see a text-based menu.
"""
import os
from typing import Optional

from ciphers.caesar import CaesarCipher
from ciphers.monoalphabetic import MonoalphabeticCipher
from ciphers.playfair import PlayfairCipher
from ciphers.hill import HillCipher
from ciphers.vigenere import VigenereCipher
from ciphers.otp import OneTimePadCipher
from ciphers.feistel import FeistelBlockCipher
from ciphers.des import DESEncryptor
from crypto.rsa import RSA
from crypto.dh import DiffieHellman
from crypto.ecc import ECC
from crypto.prng import LCG, BBS
from stego.lsb_png import hide_text, extract_text


def clear():
    os.system('cls' if os.name == 'nt' else 'clear')


def pause():
    input("\nPress Enter to continue...")


def menu() -> None:
    while True:
        clear()
        print("=== Cryptography Demo Suite ===")
        print("1. Caesar Cipher")
        print("2. Monoalphabetic Cipher")
        print("3. Playfair Cipher")
        print("4. Hill Cipher (2x2)")
        print("5. Vigenere Cipher")
        print("6. One-Time Pad (OTP)")
        print("7. Block Cipher (Simple Feistel)")
        print("8. Steganography (PNG LSB)")
        print("9. Blum Blum Shub (BBS) Generator")
        print("10. Diffie-Hellman (key exchange)")
        print("11. Linear Congruential Generator (LCG)")
        print("12. Data Encryption Standard (DES)")
        print("13. RSA (demo)")
        print("14. Elliptic Curve Cryptography (ECC)")
        print("0. Exit")
        choice = input("Select an option: ")
        if choice == '1':
            run_caesar()
        elif choice == '2':
            run_monoalphabetic()
        elif choice == '3':
            run_playfair()
        elif choice == '4':
            run_hill()
        elif choice == '5':
            run_vigenere()
        elif choice == '6':
            run_otp()
        elif choice == '7':
            run_feistel()
        elif choice == '8':
            run_stego()
        elif choice == '9':
            run_bbs()
        elif choice == '10':
            run_dh()
        elif choice == '11':
            run_lcg()
        elif choice == '12':
            run_des()
        elif choice == '13':
            run_rsa()
        elif choice == '14':
            run_ecc()
        elif choice == '0':
            break
        else:
            print("Invalid option")
            pause()


def run_caesar():
    clear()
    print("-- Caesar Cipher --")
    s = int(input("Shift (e.g., 3): ") or 3)
    c = CaesarCipher(s)
    text = input("Text: ")
    enc = c.encrypt(text)
    dec = c.decrypt(enc)
    print("Encrypted:", enc)
    print("Decrypted:", dec)
    pause()


def run_monoalphabetic():
    clear()
    print("-- Monoalphabetic Cipher --")
    key = input("Enter 26-letter key (blank to random): ")
    if not key:
        key = MonoalphabeticCipher.generate_random_key()
        print("Generated key:", key)
    c = MonoalphabeticCipher(key)
    text = input("Text: ")
    enc = c.encrypt(text)
    dec = c.decrypt(enc)
    print("Encrypted:", enc)
    print("Decrypted:", dec)
    pause()


def run_playfair():
    clear()
    print("-- Playfair Cipher --")
    key = input("Key: ") or "MONARCHY"
    c = PlayfairCipher(key)
    text = input("Text: ") or "INSTRUMENTS"
    enc = c.encrypt(text)
    dec = c.decrypt(enc)
    print("Encrypted:", enc)
    print("Decrypted:", dec)
    pause()


def run_hill():
    clear()
    print("-- Hill Cipher (2x2) --")
    print("Enter key matrix a b;c d (e.g., 3 3;2 5): ")
    s = input() or "3 3;2 5"
    try:
        row1, row2 = s.split(';')
        a, b = map(int, row1.split())
        c, d = map(int, row2.split())
        hc = HillCipher([[a, b], [c, d]])
    except Exception as e:
        print("Invalid key matrix:", e)
        pause()
        return
    text = input("Plaintext (letters only): ") or "HELLO"
    enc = hc.encrypt(text)
    dec = hc.decrypt(enc)
    print("Encrypted:", enc)
    print("Decrypted:", dec)
    pause()


def run_vigenere():
    clear()
    print("-- Vigenere Cipher --")
    key = input("Key: ") or "LEMON"
    v = VigenereCipher(key)
    text = input("Text: ") or "ATTACK AT DAWN"
    enc = v.encrypt(text)
    dec = v.decrypt(enc)
    print("Encrypted:", enc)
    print("Decrypted:", dec)
    pause()


def run_otp():
    clear()
    print("-- One-Time Pad --")
    text = input("Plaintext: ") or "Hello OTP"
    otp = OneTimePadCipher()
    ct, key = otp.encrypt(text)
    dec = otp.decrypt(ct, key)
    print("Cipher (hex):", ct.hex())
    print("Key (hex):   ", key.hex())
    print("Decrypted:", dec)
    pause()


def run_feistel():
    clear()
    print("-- Simple Feistel Block Cipher --")
    key = (input("Key (string): ") or "secretkey").encode('utf-8')
    f = FeistelBlockCipher(key)
    text = input("Plaintext: ") or "Feistel demo text"
    ct = f.encrypt(text)
    pt = f.decrypt(ct)
    print("Cipher (hex):", ct.hex())
    print("Decrypted:", pt)
    pause()


def run_des():
    clear()
    print("-- Data Encryption Standard (DES, educational) --")
    key = (input("Key (8 chars, default '8bytekey'): ") or "8bytekey").encode('utf-8')
    if len(key) != 8:
        print("Key must be 8 bytes; truncating/padding with zeros for demo")
        key = (key + b"\x00" * 8)[:8]
    des = DESEncryptor(key)
    pt = input("Plaintext: ") or "DES demo text"
    ct = des.encrypt(pt)
    dec = des.decrypt(ct)
    print("Cipher (hex):", ct.hex())
    print("Decrypted:", dec)
    pause()


def run_rsa():
    clear()
    print("-- RSA Demo --")
    bits = int(input("Key size in bits (e.g., 256): ") or 256)
    print("Generating keys... (this may take a moment)")
    rsa = RSA(bits=bits)
    print("Public key (e, n):", rsa.e, rsa.n)
    print("Private exponent d:", rsa.d)
    msg = input("Message to encrypt: ") or "Hello RSA"
    m_int = int.from_bytes(msg.encode('utf-8'), 'big')
    if m_int >= rsa.n:
        print("Message too long for modulus; try shorter message or larger key size.")
        pause()
        return
    c = rsa.encrypt(msg)
    p = rsa.decrypt(c)
    print("Cipher (int):", c)
    print("Decrypted:", p)
    pause()


def run_dh():
    clear()
    print("-- Diffie-Hellman Key Exchange --")
    try:
        bits = int(input("Safe prime size in bits (e.g., 256): ") or 256)
    except Exception:
        bits = 256
    print("Generating parameters and keys... (this may take a moment)")
    dh = DiffieHellman(bits=bits)
    # Party A (this instance)
    A_pub = dh.pub
    # Party B
    B_priv, B_pub = dh.generate_peer()
    print("p:", dh.params.p)
    print("g:", dh.params.g)
    print("A public:", A_pub)
    print("B public:", B_pub)
    A_shared = dh.derive_shared(B_pub)
    B_shared = dh.derive_shared(A_pub, B_priv)
    print("Shared (A):", A_shared)
    print("Shared (B):", B_shared)
    print("Match:", A_shared == B_shared)
    pause()


def run_lcg():
    clear()
    print("-- Linear Congruential Generator (LCG) --")
    seed_in = input("Seed (int, default 12345): ")
    try:
        seed = int(seed_in) if seed_in.strip() else 12345
    except Exception:
        seed = 12345
    lcg = LCG(seed=seed)
    n_in = input("How many values to generate? (default 10): ")
    try:
        n = int(n_in) if n_in.strip() else 10
    except Exception:
        n = 10
    seq = lcg.sequence(n)
    print("First", n, "values:")
    for i, v in enumerate(seq, 1):
        print(f"{i:2d}: {v}")
    print("First 16 bytes (hex):", lcg.random_bytes(16).hex())
    pause()


def run_bbs():
    clear()
    print("-- Blum Blum Shub (BBS) --")
    bits_in = input("Modulus size in bits (default 64 for speed): ")
    try:
        bits = int(bits_in) if bits_in.strip() else 64
    except Exception:
        bits = 64
    # Generate modulus N = p*q with p ≡ q ≡ 3 (mod 4)
    p, q, N = BBS.generate_modulus(bits=bits)
    g = BBS(N)
    print("N = p*q:", N)
    print("Generating 32 bytes...")
    data = g.next_bytes(32)
    print("Bytes (hex):", data.hex())
    print("Next 32 bits:", format(g.next_bits(32), '032b'))
    pause()


def run_ecc():
    clear()
    print("-- ECC Demo (ECDH + simple ECIES) --")
    ecc = ECC()
    # Alice & Bob keypairs
    a_priv, a_pub = ecc.generate_keypair()
    b_priv, b_pub = ecc.generate_keypair()
    # ECDH shared key check
    a_key = ecc.ecdh(a_priv, b_pub)
    b_key = ecc.ecdh(b_priv, a_pub)
    print("ECDH match:", a_key == b_key)
    msg = (input("Message to encrypt (default: Hello ECC): ") or "Hello ECC").encode("utf-8")
    R, ct = ecc.enc(b_pub, msg)
    pt = ecc.dec(b_priv, R, ct)
    print("Cipher (hex):", ct.hex())
    print("Decrypted:", pt.decode('utf-8', errors='replace'))
    pause()


def run_stego():
    clear()
    print("-- Steganography (PNG LSB) --")
    print("1. Hide text in PNG")
    print("2. Extract text from PNG")
    ch = input("Select: ")
    if ch == '1':
        in_path = input("Input PNG path: ")
        out_path = input("Output PNG path: ") or "output.png"
        msg = input("Message to hide: ") or "Secret"
        try:
            hide_text(in_path, out_path, msg)
            print("Hidden message saved to:", out_path)
        except Exception as e:
            print("Error:", e)
    elif ch == '2':
        path = input("PNG path: ")
        try:
            msg = extract_text(path)
            print("Extracted message:", msg)
        except Exception as e:
            print("Error:", e)
    else:
        print("Invalid choice")
    pause()


if __name__ == '__main__':
    menu()
