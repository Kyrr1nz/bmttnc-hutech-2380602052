"""Five educational ciphers. Never use these to protect vault files."""
from abc import ABC, abstractmethod
from collections import Counter
import string

ABC26 = string.ascii_uppercase


class ClassicalCipher(ABC):
    @abstractmethod
    def encrypt(self, text: str) -> str: ...

    @abstractmethod
    def decrypt(self, text: str) -> str: ...


class Caesar(ClassicalCipher):
    def __init__(self, key):
        self.key = int(key) % 26

    def _run(self, text, shift):
        return "".join(chr((ord(c) - (65 if c.isupper() else 97) + shift) % 26
                           + (65 if c.isupper() else 97)) if c in string.ascii_letters else c
                       for c in text)

    def encrypt(self, text): return self._run(text, self.key)
    def decrypt(self, text): return self._run(text, -self.key)


class Vigenere(ClassicalCipher):
    def __init__(self, key):
        if not key or any(c not in string.ascii_letters for c in str(key)):
            raise ValueError("Khóa Vigenère chỉ gồm A-Z, không được rỗng.")
        self.key = [ord(c) - 65 for c in str(key).upper()]

    def _run(self, text, direction):
        result, i = [], 0
        for c in text:
            if c in string.ascii_letters:
                base = 65 if c.isupper() else 97
                result.append(chr((ord(c) - base + direction * self.key[i % len(self.key)]) % 26 + base))
                i += 1
            else:
                result.append(c)
        return "".join(result)

    def encrypt(self, text): return self._run(text, 1)
    def decrypt(self, text): return self._run(text, -1)


class RailFence(ClassicalCipher):
    def __init__(self, key):
        self.rails = int(key)
        if not 2 <= self.rails <= 100: raise ValueError("Số hàng phải từ 2 đến 100.")

    def _positions(self, n):
        cycle = 2 * self.rails - 2
        return [min(i % cycle, cycle - i % cycle) for i in range(n)]

    def encrypt(self, text):
        pos = self._positions(len(text))
        return "".join(c for r in range(self.rails) for c, p in zip(text, pos) if p == r)

    def decrypt(self, text):
        pos = self._positions(len(text))
        rows, offset = {}, 0
        for r in range(self.rails):
            count = pos.count(r)
            rows[r] = iter(text[offset:offset + count])
            offset += count
        return "".join(next(rows[r]) for r in pos)


class Playfair(ClassicalCipher):
    def __init__(self, key):
        if not key or any(c not in string.ascii_letters + " " for c in str(key)):
            raise ValueError("Khóa Playfair chỉ gồm A-Z và dấu cách.")
        self.square = "".join(dict.fromkeys(self.normalize(str(key)) + ABC26.replace("J", "")))
        self.pos = {c: divmod(i, 5) for i, c in enumerate(self.square)}

    @staticmethod
    def normalize(text):
        return "".join(c for c in text.upper().replace("J", "I") if c in ABC26)

    def _pairs(self, text):
        text, result, i = self.normalize(text), [], 0
        while i < len(text):
            a = text[i]
            filler = "Q" if a == "X" else "X"
            if i + 1 == len(text) or text[i + 1] == a:
                result.append(a + filler)
                i += 1
            else:
                result.append(text[i:i + 2])
                i += 2
        return result

    def _run(self, pairs, direction):
        result = []
        for a, b in pairs:
            ar, ac = self.pos[a]; br, bc = self.pos[b]
            if ar == br: ac, bc = (ac + direction) % 5, (bc + direction) % 5
            elif ac == bc: ar, br = (ar + direction) % 5, (br + direction) % 5
            else: ac, bc = bc, ac
            result.extend((self.square[ar * 5 + ac], self.square[br * 5 + bc]))
        return "".join(result)

    def encrypt(self, text): return self._run(self._pairs(text), 1)

    def decrypt(self, text):
        text = self.normalize(text)
        if len(text) % 2: raise ValueError("Bản mã Playfair phải có số ký tự chẵn.")
        # Padding is ambiguous; preserve it rather than delete legitimate X/Q.
        return self._run([text[i:i + 2] for i in range(0, len(text), 2)], -1)


class Transposition(ClassicalCipher):
    def __init__(self, key):
        self.key = str(key)
        if not 1 <= len(self.key) <= 100: raise ValueError("Khóa dài từ 1 đến 100 ký tự.")
        self.order = sorted(range(len(self.key)), key=lambda i: (self.key[i], i))

    def encrypt(self, text): return "".join(text[i::len(self.key)] for i in self.order)

    def decrypt(self, text):
        width, cols, offset = len(self.key), {}, 0
        for i in self.order:
            count = len(text) // width + (i < len(text) % width)
            cols[i] = text[offset:offset + count]
            offset += count
        return "".join(cols[i][r] for r in range((len(text) + width - 1) // width)
                       for i in range(width) if r < len(cols[i]))


CIPHERS = {c.__name__: c for c in (Caesar, Vigenere, RailFence, Playfair, Transposition)}


def frequency(text):
    counts = Counter(c for c in text.upper() if c in ABC26)
    total = sum(counts.values())
    return [{"letter": c, "count": counts[c], "percent": 100 * counts[c] / total if total else 0}
            for c in ABC26]


def break_caesar(text):
    return [{"key": k, "plaintext": Caesar(k).decrypt(text)} for k in range(26)]
