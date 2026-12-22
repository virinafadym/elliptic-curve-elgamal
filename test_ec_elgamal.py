"""
Test cases for ec_elgamal.py
Run:  python test_ec_elgamal.py
"""
from ec_elgamal import toy, text_curve, keygen, encrypt, decrypt, encode, decode, encrypt_text, decrypt_text

c = toy
results = []


def check(name, passed, detail=""):
    results.append(passed)
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}")
    if detail:
        print(f"       {detail}")


def show(x):
    """Print the point at infinity as O instead of None."""
    if x is None:
        return "O"
    if isinstance(x, tuple) and any(isinstance(v, tuple) or v is None for v in x):
        return "(" + ", ".join(show(v) for v in x) + ")"
    return str(x)


def all_points():
    return [(x, y) for x in range(c.p) for y in range(c.p) if c.is_on_curve((x, y))]


# Test 1: encrypt then decrypt every point on the curve
def test_all_points():
    d, Q = keygen(c)
    pts = all_points()
    ok = all(decrypt(c, d, *encrypt(c, Q, P)) == P for P in pts)
    check("Test 1: encrypt + decrypt all points", ok, f"{len(pts)} points checked")


# Test 2: decrypting with the wrong private key gives a wrong message
def test_wrong_key():
    d, Q = keygen(c)
    M = (13, 7)
    C1, C2 = encrypt(c, Q, M)
    wrong_d = d % (c.n - 1) + 1
    out = decrypt(c, wrong_d, C1, C2)
    check("Test 2: wrong private key", out != M, f"original M = {M}, got {show(out)}")


# Test 3: a point that is not on the curve is rejected
def test_invalid_point():
    d, Q = keygen(c)
    bad = (1, 1)
    try:
        encrypt(c, Q, bad)
        check("Test 3: invalid point rejected", False, f"{bad} was accepted")
    except ValueError as e:
        check("Test 3: invalid point rejected", True, f"{bad} -> {e}")


# Test 4: adding two ciphertexts decrypts to the sum (homomorphic property)
def test_homomorphic():
    d, Q = keygen(c)
    m1, m2 = 4, 9
    A = encrypt(c, Q, encode(c, m1))
    B = encrypt(c, Q, encode(c, m2))
    S = (c.add(A[0], B[0]), c.add(A[1], B[1]))
    got = decode(c, decrypt(c, d, *S))
    check("Test 4: Enc(4) + Enc(9) decrypts to 13", got == (m1 + m2) % c.n, f"got {got}")


# Test 5 (failure case): an attacker edits C2 and Bob does not notice
def test_tampering():
    d, Q = keygen(c)
    M = (13, 7)
    C1, C2 = encrypt(c, Q, M)
    C2_tampered = c.add(C2, c.G)
    out = decrypt(c, d, C1, C2_tampered)
    check("Test 5: tampered C2 gives M + G (no error)", out == c.add(M, c.G),
          f"decrypted {show(out)} instead of {M}: confidentiality only, no integrity")


# Test 6 (failure case): reusing k lets an attacker recover the second message
def test_reused_k():
    d, Q = keygen(c)
    k = 5
    M1, M2 = (13, 7), (3, 1)
    a1, a2 = encrypt(c, Q, M1, k)
    b1, b2 = encrypt(c, Q, M2, k)
    recovered = c.add(b2, c.add(c.neg(a2), M1))   # M2 = C2' - C2 + M1
    check("Test 6: reused k leaks the second message", a1 == b1 and recovered == M2,
          f"same C1 = {a1}; attacker knowing M1 recovers M2 = {recovered}")


# Test 7: encrypt a word letter by letter (ASCII) and get it back
def test_text():
    d, Q = keygen(text_curve)
    message = "Hello, Bob! 123"
    ciphertext = encrypt_text(text_curve, Q, message)
    out = decrypt_text(text_curve, d, ciphertext)
    check("Test 7: encrypt + decrypt text", out == message,
          f"{message!r} -> {len(ciphertext)} pairs -> {out!r}")


# Test 8: the same letter with two different k values gives two different ciphertexts,
# and both decrypt to the same letter
def test_same_letter():
    d, Q = keygen(text_curve)
    M = encode(text_curve, ord("a"))
    a = encrypt(text_curve, Q, M, k=3)
    b = encrypt(text_curve, Q, M, k=10)
    same_back = chr(decode(text_curve, decrypt(text_curve, d, *a))) == chr(decode(text_curve, decrypt(text_curve, d, *b))) == "a"
    check("Test 8: same letter, different ciphertext", a != b and same_back,
          f"'a' with k=3 -> {show(a)},  with k=10 -> {show(b)},  both decrypt to 'a'")


if __name__ == "__main__":
    test_all_points()
    test_wrong_key()
    test_invalid_point()
    test_homomorphic()
    test_tampering()
    test_reused_k()
    test_text()
    test_same_letter()
    print(f"\n{sum(results)}/{len(results)} tests passed")
