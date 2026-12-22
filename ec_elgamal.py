"""
Elliptic-Curve ElGamal (EC-ElGamal)
Curve: y^2 = x^3 + a*x + b  (mod p)

Run this file for the worked examples.
Run test_ec_elgamal.py for the test cases.
"""
import random


class Curve:
    def __init__(self, a, b, p, G, n):
        self.a, self.b, self.p, self.G, self.n = a, b, p, G, n

    def is_on_curve(self, P):
        if P is None:            # point at infinity O
            return True
        x, y = P
        return (y * y - (x ** 3 + self.a * x + self.b)) % self.p == 0

    def neg(self, P):
        if P is None:
            return None
        x, y = P
        return (x, (-y) % self.p)

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None                                  # P + (-P) = O
        if P == Q:                                       # point doubling
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)
        else:                                            # point addition
            lam = (y2 - y1) * pow(x2 - x1, -1, self.p)
        lam %= self.p
        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def mul(self, k, P):
        """Double-and-add: k*P"""
        R = None
        while k > 0:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


def keygen(c):
    d = random.randint(1, c.n - 1)        # private key
    Q = c.mul(d, c.G)                     # public key Q = d*G
    return d, Q


def encrypt(c, Q, M, k=None):
    if not c.is_on_curve(M):
        raise ValueError("Message point is not on the curve")
    if k is None:
        k = random.randint(1, c.n - 1)    # fresh random k every time!
    C1 = c.mul(k, c.G)                    # C1 = k*G
    C2 = c.add(M, c.mul(k, Q))            # C2 = M + k*Q
    return C1, C2


def decrypt(c, d, C1, C2):
    if not (c.is_on_curve(C1) and c.is_on_curve(C2)):
        raise ValueError("Invalid ciphertext: point not on curve")
    S = c.mul(d, C1)                      # S = d*C1 = d*k*G = k*Q
    return c.add(C2, c.neg(S))            # M = C2 - S


# encode a small number m as the point m*G, decode by brute force
def encode(c, m):
    return c.mul(m, c.G)


def decode(c, M):
    for m in range(c.n):
        if c.mul(m, c.G) == M:
            return m
    return None


# Toy curve from the slides: y^2 = x^3 + 2x + 2 mod 17, G=(5,1), n=19
toy = Curve(a=2, b=2, p=17, G=(5, 1), n=19)

# Bigger curve for text: y^2 = x^3 + 2x + 2 mod 151, it has 157 elements,
# so every ASCII code (0 - 127) gets its own point m*G
text_curve = Curve(a=2, b=2, p=151, G=(0, 46), n=157)


def encrypt_text(c, Q, text):
    """Encrypt each letter: letter -> ASCII code m -> point m*G -> (C1, C2)."""
    ciphertext = []
    for ch in text:
        m = ord(ch)
        if m >= c.n:
            raise ValueError(f"letter {ch!r} is not ASCII")
        ciphertext.append(encrypt(c, Q, encode(c, m)))
    return ciphertext


def decrypt_text(c, d, ciphertext):
    """Decrypt each pair: (C1, C2) -> point M -> ASCII code m -> letter."""
    text = ""
    for C1, C2 in ciphertext:
        m = decode(c, decrypt(c, d, C1, C2))
        text += chr(m)
    return text


if __name__ == "__main__":
    # Worked example on the small curve (same numbers as the slides)
    c = toy
    d = 7
    Q = c.mul(d, c.G)
    C1, C2 = encrypt(c, Q, (13, 7), 3)
    print("Encrypt:", (C1, C2))
    print("Decrypt:", decrypt(c, d, C1, C2))

    # Text example on the bigger curve
    t = text_curve
    d, Q = keygen(t)
    ciphertext = encrypt_text(t, Q, "Hi Bob")
    print("Encrypt:", ciphertext)
    print("Decrypt:", decrypt_text(t, d, ciphertext))
