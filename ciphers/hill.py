"""
Hill cipher with 2x2 key matrix using numpy. Only uppercase letters A-Z are processed.
"""
from typing import List, Tuple
import numpy as np

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHABET_INDEX = {ch: i for i, ch in enumerate(ALPHABET)}

class HillCipher:
    def __init__(self, key_matrix: List[List[int]]):
        self.K = np.array(key_matrix) % 26
        if self.K.shape != (2, 2):
            raise ValueError("Only 2x2 key matrix is supported in this demo")
        if self._matrix_det_inv_mod26() is None:
            raise ValueError("Key matrix is not invertible modulo 26")

    def _matrix_det_inv_mod26(self):
        det = int(round(np.linalg.det(self.K)))
        det_mod = det % 26
        for x in range(26):
            if (det_mod * x) % 26 == 1:
                return x
        return None

    def _inv_key(self) -> np.ndarray:
        det = int(round(np.linalg.det(self.K)))
        det_inv = self._matrix_det_inv_mod26()
        if det_inv is None:
            raise ValueError("Key matrix not invertible mod 26")
        adj = np.array([[self.K[1,1], -self.K[0,1]], [-self.K[1,0], self.K[0,0]]])
        inv = (det_inv * adj) % 26
        return inv

    @staticmethod
    def _prepare_text(text: str) -> List[int]:
        nums = [ALPHABET_INDEX[ch] for ch in text.upper() if ch.isalpha()]
        if len(nums) % 2 == 1:
            nums.append(ALPHABET_INDEX['X'])
        return nums

    def encrypt(self, plaintext: str) -> str:
        nums = self._prepare_text(plaintext)
        res = []
        for i in range(0, len(nums), 2):
            v = np.array(nums[i:i+2])
            c = self.K.dot(v) % 26
            res.extend(int(x) for x in c)
        return ''.join(ALPHABET[x] for x in res)

    def decrypt(self, ciphertext: str) -> str:
        nums = [ALPHABET_INDEX[ch] for ch in ciphertext.upper() if ch.isalpha()]
        if len(nums) % 2 == 1:
            nums.append(ALPHABET_INDEX['X'])
        Kinv = self._inv_key()
        res = []
        for i in range(0, len(nums), 2):
            v = np.array(nums[i:i+2])
            p = Kinv.dot(v) % 26
            res.extend(int(x) for x in p)
        return ''.join(ALPHABET[x] for x in res)


def demo() -> Tuple[str, str]:
    # Example key matrix [[3,3],[2,5]] (det=9 mod 26 invertible)
    hc = HillCipher([[3,3],[2,5]])
    text = "HELLO"
    enc = hc.encrypt(text)
    dec = hc.decrypt(enc)
    return enc, dec

if __name__ == "__main__":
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
        raise SystemExit(1)
    text = input("Plaintext (letters only): ") or "HELLO"
    enc = hc.encrypt(text)
    dec = hc.decrypt(enc)
    print("[Hill] Encrypted:", enc)
    print("[Hill] Decrypted:", dec)
