"""
Playfair cipher implementation (I/J merged).
Encrypts/decrypts text using digraph rules.
"""
from typing import List, Tuple
import string

class PlayfairCipher:
    def __init__(self, key: str):
        self.key_square = self._create_key_square(key)
        self.pos = {self.key_square[r][c]: (r, c) for r in range(5) for c in range(5)}

    @staticmethod
    def _create_key_square(key: str) -> List[List[str]]:
        key = ''.join(ch.upper() for ch in key if ch.isalpha()).replace('J', 'I')
        seen = set()
        result = []
        for ch in key + string.ascii_uppercase:
            if ch == 'J':
                continue
            if ch not in seen:
                seen.add(ch)
                result.append(ch)
            if len(result) == 25:
                break
        return [result[i:i+5] for i in range(0, 25, 5)]

    @staticmethod
    def _prepare_text(text: str, for_encrypt: bool = True) -> List[str]:
        filtered = [ch.upper() for ch in text if ch.isalpha()]
        filtered = [ch.replace('J', 'I') for ch in filtered]
        digraphs = []
        i = 0
        while i < len(filtered):
            a = filtered[i]
            b = 'X'
            if i + 1 < len(filtered):
                b = filtered[i+1]
                if a == b:
                    b = 'X'
                    i += 1
                else:
                    i += 2
            else:
                i += 1
            digraphs.append(a + b)
        if len(digraphs) > 0 and len(digraphs[-1]) == 1:
            digraphs[-1] += 'X'
        return digraphs

    def _process_pair(self, a: str, b: str, encrypt: bool = True) -> str:
        ra, ca = self.pos[a]
        rb, cb = self.pos[b]
        if ra == rb:  # same row
            if encrypt:
                return self.key_square[ra][(ca+1)%5] + self.key_square[rb][(cb+1)%5]
            else:
                return self.key_square[ra][(ca-1)%5] + self.key_square[rb][(cb-1)%5]
        elif ca == cb:  # same column
            if encrypt:
                return self.key_square[(ra+1)%5][ca] + self.key_square[(rb+1)%5][cb]
            else:
                return self.key_square[(ra-1)%5][ca] + self.key_square[(rb-1)%5][cb]
        else:  # rectangle
            return self.key_square[ra][cb] + self.key_square[rb][ca]

    def encrypt(self, plaintext: str) -> str:
        digraphs = self._prepare_text(plaintext, for_encrypt=True)
        return ' '.join(self._process_pair(d[0], d[1], True) for d in digraphs)

    def decrypt(self, ciphertext: str) -> str:
        letters = [ch for ch in ciphertext if ch.isalpha()]
        digraphs = ["".join(letters[i:i+2]) for i in range(0, len(letters), 2)]
        plain = ''.join(self._process_pair(d[0], d[1], False) for d in digraphs)
        return plain


def demo() -> Tuple[str, str]:
    pf = PlayfairCipher("MONARCHY")
    text = "INSTRUMENTS"
    enc = pf.encrypt(text)
    dec = pf.decrypt(enc)
    return enc, dec

if __name__ == "__main__":
    print("-- Playfair Cipher --")
    key = input("Key: ") or "MONARCHY"
    pf = PlayfairCipher(key)
    text = input("Text: ") or "INSTRUMENTS"
    enc = pf.encrypt(text)
    dec = pf.decrypt(enc)
    print("[Playfair] Encrypted:", enc)
    print("[Playfair] Decrypted:", dec)
