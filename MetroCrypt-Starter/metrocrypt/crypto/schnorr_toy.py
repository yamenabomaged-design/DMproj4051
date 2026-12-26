"""Small-integer exercises for the proposal's teaching examples."""
import hashlib
import secrets



P, Q, G = 23, 11, 2


def _challenge(r: int, message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(bytes([r]) + message).digest(), "big") % Q


def diffie_hellman(p: int, g: int, alpha: int, beta: int) -> tuple[int, int, int]:
    a, b = pow(g, alpha, p), pow(g, beta, p)
    return a, b, pow(b, alpha, p)


def verify_equation(p: int, q: int, g: int, y: int, r: int, e: int, s: int) -> bool:
    if not (0 < y < p and 0 < r < p and 0 <= e < q and 0 <= s < q):
        return False
    if pow(y, q, p) != 1 or pow(r, q, p) != 1:
        return False
    return pow(g, s, p) == r * pow(y, e, p) % p


class ToySigner:
    def __init__(self, x: int):
        if type(x) is not int or not 0 < x < Q:
            raise ValueError("private scalar must be in 1..q-1")
        self._x = x
        self.y = pow(G, x, P)
        self._unused = list(range(1, Q))

    def sign(self, message: bytes) -> tuple[int, int]:
        if not self._unused:
            raise RuntimeError("no unused nonce left")
        k = self._unused.pop(secrets.randbelow(len(self._unused)))
        r = pow(G, k, P)
        return r, (k + self._x * _challenge(r, message)) % Q


def verify(y: int, message: bytes, signature: tuple[int, int]) -> bool:
    r, s = signature
    return verify_equation(P, Q, G, y, r, _challenge(r, message), s)
