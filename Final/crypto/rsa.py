"""Self-implemented RSA, Miller-Rabin, OAEP-SHA256 and PSS-SHA256 (RFC 8017).

Python integers are not constant-time. This implementation is for the assignment;
use a reviewed cryptographic provider for a production system.
"""
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
from math import gcd
import secrets


def is_probable_prime(n, rounds=64):
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)
    if n in small: return True
    if n < 2 or any(n % p == 0 for p in small): return False
    d, s = n - 1, 0
    while d % 2 == 0: s, d = s + 1, d // 2
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else: return False
    return True


def prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if gcd(p - 1, 65537) == 1 and is_probable_prime(p): return p


def mgf1(seed, size):
    return b"".join(sha256(seed + i.to_bytes(4, "big")).digest()
                    for i in range((size + 31) // 32))[:size]


def xor(a, b):
    if len(a) != len(b): raise ValueError("Length mismatch")
    return bytes(x ^ y for x, y in zip(a, b))


@dataclass
class RSAKey:
    n: int
    e: int = 65537
    d: int | None = None
    p: int | None = None
    q: int | None = None

    @classmethod
    def generate(cls, bits=3072):
        if bits not in (2048, 3072, 4096): raise ValueError("RSA hỗ trợ 2048/3072/4096 bit.")
        while True:
            p, q = prime(bits // 2), prime(bits // 2)
            n = p * q
            if p != q and n.bit_length() == bits:
                lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)
                return cls(n, 65537, pow(65537, -1, lam), p, q)

    @property
    def size(self): return (self.n.bit_length() + 7) // 8

    def public(self): return RSAKey(self.n, self.e)

    def to_dict(self, private=False):
        names = ("n", "e", "d", "p", "q") if private else ("n", "e")
        return {k: hex(getattr(self, k)) for k in names if getattr(self, k) is not None}

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or not {"n", "e"} <= data.keys():
            raise ValueError("Khóa RSA không hợp lệ.")
        if any(len(str(v)) > 2050 for v in data.values()): raise ValueError("Khóa quá dài.")
        key = cls(**{k: int(data[k], 16) for k in ("n", "e", "d", "p", "q") if k in data})
        if key.n <= 0 or key.n.bit_length() not in (2048, 3072, 4096) or key.e != 65537 or key.n % 2 == 0:
            raise ValueError("Tham số RSA không được hỗ trợ.")
        if key.d is not None:
            if (not key.p or not key.q or key.p * key.q != key.n or key.p == key.q
                or not 1 < key.d < key.n or abs(key.p.bit_length() - key.q.bit_length()) > 1):
                raise ValueError("Khóa riêng RSA sai.")
            if not is_probable_prime(key.p) or not is_probable_prime(key.q):
                raise ValueError("p, q không nguyên tố.")
            if key.e * key.d % ((key.p - 1) * (key.q - 1) // gcd(key.p - 1, key.q - 1)) != 1:
                raise ValueError("Số mũ RSA sai.")
        return key

    def _private(self, value):
        if self.d is None: raise ValueError("Cần khóa riêng.")
        if not 0 <= value < self.n: raise ValueError("RSA representative out of range")
        # Blinding reduces timing correlation, but does not make Python constant-time.
        while True:
            r = secrets.randbelow(self.n - 2) + 2
            if gcd(r, self.n) == 1: break
        blinded = value * pow(r, self.e, self.n) % self.n
        return pow(blinded, self.d, self.n) * pow(r, -1, self.n) % self.n

    def encrypt(self, message, label=b""):
        k = self.size
        if len(message) > k - 66: raise ValueError("Dữ liệu quá dài cho RSA-OAEP.")
        db = sha256(label).digest() + b"\0" * (k - len(message) - 66) + b"\1" + message
        seed = secrets.token_bytes(32)
        masked_db = xor(db, mgf1(seed, k - 33))
        em = b"\0" + xor(seed, mgf1(masked_db, 32)) + masked_db
        return pow(int.from_bytes(em, "big"), self.e, self.n).to_bytes(k, "big")

    def decrypt(self, ciphertext, label=b""):
        if len(ciphertext) != self.size: raise ValueError("RSA-OAEP không hợp lệ.")
        em = self._private(int.from_bytes(ciphertext, "big")).to_bytes(self.size, "big")
        seed = xor(em[1:33], mgf1(em[33:], 32))
        db = xor(em[33:], mgf1(seed, self.size - 33))
        padding = db[32:]
        sep = padding.find(b"\1")
        if em[0] or not compare_digest(db[:32], sha256(label).digest()) or sep < 0 or any(padding[:sep]):
            raise ValueError("RSA-OAEP không hợp lệ.")
        return padding[sep + 1:]

    def sign(self, message):
        bits, size = self.n.bit_length() - 1, self.size
        salt = secrets.token_bytes(32)
        h = sha256(b"\0" * 8 + sha256(message).digest() + salt).digest()
        db = b"\0" * (size - 66) + b"\1" + salt
        masked = bytearray(xor(db, mgf1(h, size - 33)))
        masked[0] &= 0xFF >> (8 * size - bits)
        em = bytes(masked) + h + b"\xbc"
        return self._private(int.from_bytes(em, "big")).to_bytes(size, "big")

    def verify(self, message, signature):
        size, bits = self.size, self.n.bit_length() - 1
        if len(signature) != size or int.from_bytes(signature, "big") >= self.n: return False
        em = pow(int.from_bytes(signature, "big"), self.e, self.n).to_bytes(size, "big")
        masked, h = em[:size - 33], em[size - 33:-1]
        if em[-1] != 0xBC or masked[0] >> (8 - (8 * size - bits)): return False
        db = bytearray(xor(masked, mgf1(h, size - 33)))
        db[0] &= 0xFF >> (8 * size - bits)
        if any(db[:size - 66]) or db[size - 66] != 1: return False
        expected = sha256(b"\0" * 8 + sha256(message).digest() + bytes(db[-32:])).digest()
        return compare_digest(h, expected)
