#!/usr/bin/env python3
"""Numerical checks of the curve laws, with Python's integers, apart from AnTT.

These are the checks behind the evidence that docs/SPEC-REVIEW.md describes for `RcbLaws` and
`GroupLaws`, rewritten for this repository: the earlier independent review's own scripts are not
in it. RcbLaws is now proved (p384/lemmas/Laws.antt) and GroupLaws' closure too
(p384spec/lemmas/Curve.antt); associativity is not, and for it these checks remain the only
evidence beyond the reading. Each function below is a transliteration, written apart from the
AnTT text: the twin's affine law (p384spec/specs/P384.antt: `add`, `double`, `window_mul`,
`mul`), the RCB chains (p384/specs/Rcb.antt) and the twin's representation (`good` in
p384/lemmas/Twin.antt).

    python3 -I tools/curve_laws_check.py [rounds] [seed]

It checks, on seeded random points of the curve (and on G, −G, the two points with x = 0, and
the point at infinity written as (0 : Y : 0) for random Y):
- add-good: for each pair of points, each written with random Z, rcb_add of the two gives
  coordinates below p standing for the twin's sum, a point of the curve; the pairs include
  P + P, P + (−P), P + O, O + P and O + O;
- double-good: the same for rcb_double and the twin's double;
- closure and associativity of the twin's add on points of the curve;
- that the twin's window_mul k P equals double-and-add's kP (which equals P added to itself k
  times by associativity) for random k below 2^384, and nG = O, (n − 1)G = −G;
- that x^3 − 3x + b has no root modulo p (gcd with x^p − x is 1), so no point has y = 0.
It prints its counts and exits 0 when every check passes.
"""

import random
import sys

p = 2**384 - 2**128 - 2**96 + 2**32 - 1
n = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
a = p - 3
b = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
Gx = 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
Gy = 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
O = None  # the point at infinity


def inv(x):
    return pow(x, p - 2, p)


def on_curve(x, y):
    return (y * y - (x * x * x + a * x + b)) % p == 0


# The twin's group law (P384.antt), by its cases.
def add(P, Q):
    if P is O:
        return Q
    if Q is O:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if y1 == y2 and y1 != 0:
            l = (3 * x1 * x1 + a) * inv(2 * y1) % p
            x = (l * l - 2 * x1) % p
            return (x, (l * (x1 - x) - y1) % p)
        return O
    l = (y2 - y1) * inv(x2 - x1) % p
    x = (l * l - x1 - x2) % p
    return (x, (l * (x1 - x) - y1) % p)


def neg(P):
    return O if P is O else (P[0], (-P[1]) % p)


# The RCB chains (Rcb.antt), each step reduced modulo p as the twin's fadd, fsub and fmul are.
def rcb_add(P, Q):
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    t0 = X1 * X2 % p; t1 = Y1 * Y2 % p; t2 = Z1 * Z2 % p
    t3f = ((X1 + Y1) * (X2 + Y2) - t0 - t1) % p
    t4m = ((Y1 + Z1) * (Y2 + Z2) - t1 - t2) % p
    xz = ((X1 + Z1) * (X2 + Z2) - t0 - t2) % p
    u0 = (xz - b * t2) % p; wv = 3 * u0 % p
    uu = (t1 - wv) % p; vv = (t1 + wv) % p
    s3 = 3 * (b * xz - 3 * t2 - t0) % p
    dd = (3 * t0 - 3 * t2) % p
    return ((t3f * vv - t4m * s3) % p, (vv * uu + dd * s3) % p, (t4m * uu + t3f * dd) % p)


def rcb_double(P):
    X1, Y1, Z1 = P
    t0 = X1 * X1 % p; t1 = Y1 * Y1 % p; t2 = Z1 * Z1 % p
    t3 = 2 * X1 * Y1 % p; zxz = 2 * X1 * Z1 % p
    y2 = 3 * (b * t2 - zxz) % p
    x0 = (t1 - y2) % p; y4 = x0 * (t1 + y2) % p; x1v = x0 * t3 % p
    z3b = 3 * t2 % p; w3 = 3 * (b * zxz - z3b - t0) % p; dd = (3 * t0 - z3b) % p
    yz2 = 2 * Y1 * Z1 % p
    return ((x1v - yz2 * w3) % p, (y4 + dd * w3) % p, 4 * yz2 * t1 % p)


# Twin.antt's `good`: coordinates below p that stand for A, a point of the curve.
def good(R, A):
    X, Y, Z = R
    if not (0 <= X < p and 0 <= Y < p and 0 <= Z < p):
        return False
    if A is O:
        return X == 0 and Z == 0 and Y != 0
    x, y = A
    return Z != 0 and X * inv(Z) % p == x and Y * inv(Z) % p == y and 0 <= x < p and 0 <= y < p and on_curve(x, y)


def rep(A, rng):
    """A written as projective coordinates with a random scale."""
    if A is O:
        return (0, rng.randrange(1, p), 0)
    z = rng.randrange(1, p)
    return (A[0] * z % p, A[1] * z % p, z)


def sqrt(v):
    r = pow(v, (p + 1) // 4, p)  # p ≡ 3 (mod 4)
    return r if r * r % p == v % p else None


def random_point(rng):
    while True:
        x = rng.randrange(p)
        y = sqrt(x * x * x + a * x + b)
        if y is not None:
            return (x, y if rng.randrange(2) else (-y) % p)


def special_points():
    pts = [(Gx, Gy), (Gx, (-Gy) % p)]
    y0 = sqrt(b)
    if y0 is not None:
        pts += [(0, y0), (0, (-y0) % p)]
    return pts


def window_mul(k, P):
    """The twin's window_mul: a table of 0P..15P, then four doublings and an addition per digit."""
    T = [O, P]
    for m in range(2, 16):
        T.append(add(T[m // 2], T[m // 2]) if m % 2 == 0 else add(T[m - 1], P))
    acc = T[k >> 380 & 15]
    for i in range(94, -1, -1):
        for _ in range(4):
            acc = add(acc, acc)
        acc = add(acc, T[k >> (4 * i) & 15])
    return acc


def double_and_add(k, P):
    acc = O
    for bit in bin(k)[2:]:
        acc = add(acc, acc)
        if bit == '1':
            acc = add(acc, P)
    return acc


def no_root():
    """gcd(x^3 + a x + b, x^p − x) = 1, by x^p modulo the cubic and Euclid's algorithm."""
    def mulmod(u, v):
        r = [0] * 5
        for i in range(3):
            for j in range(3):
                r[i + j] = (r[i + j] + u[i] * v[j]) % p
        # x^3 = −a x − b, x^4 = −a x^2 − b x
        return [(r[0] - b * r[3]) % p, (r[1] - a * r[3] - b * r[4]) % p, (r[2] - a * r[4]) % p]
    acc, base, e = [1, 0, 0], [0, 1, 0], p
    while e:
        if e & 1:
            acc = mulmod(acc, base)
        base = mulmod(base, base)
        e >>= 1
    g = [acc[0], (acc[1] - 1) % p, acc[2]]
    f = [b, a, 0, 1]

    def strip(u):
        u = list(u)
        while u and u[-1] == 0:
            u.pop()
        return u

    def pmod(u, v):
        u = strip(u)
        while len(u) >= len(v):
            c = u[-1] * inv(v[-1]) % p
            k = len(u) - len(v)
            for i, y in enumerate(v):
                u[k + i] = (u[k + i] - c * y) % p
            u = strip(u)
        return u
    u, v = strip(f), strip(g)
    while v:
        u, v = v, pmod(u, v)
    return len(u) == 1


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    rng = random.Random(seed)
    counts = dict(add=0, double=0, closure=0, assoc=0, smul=0)
    failures = []
    pts = special_points() + [random_point(rng) for _ in range(rounds)]
    pts_o = pts + [O]

    def check(cond, what):
        if not cond:
            failures.append(what)

    for i, A in enumerate(pts_o):
        others = [rng.choice(pts_o) for _ in range(4)] + [A, neg(A), O]
        for B in others:
            S = add(A, B)
            check(good(rcb_add(rep(A, rng), rep(B, rng)), S), ('add', A, B))
            check(S is O or on_curve(*S), ('closure', A, B))
            counts['add'] += 1
            counts['closure'] += 1
        check(good(rcb_double(rep(A, rng)), add(A, A)), ('double', A))
        counts['double'] += 1
    for _ in range(rounds):
        A, B, C = (rng.choice(pts_o) for _ in range(3))
        for (U, V, W) in ((A, B, C), (A, A, B), (A, neg(A), B), (A, B, neg(B)), (A, B, neg(add(A, B)))):
            check(add(add(U, V), W) == add(U, add(V, W)), ('assoc', U, V, W))
            counts['assoc'] += 1
    G = (Gx, Gy)
    for _ in range(max(1, rounds // 20)):
        k = rng.randrange(2**384)
        P = rng.choice(pts)
        check(window_mul(k, P) == double_and_add(k, P), ('smul', k, P))
        counts['smul'] += 1
    check(window_mul(n, G) is O, 'nG')
    check(window_mul(n - 1, G) == neg(G), '(n-1)G')
    check(no_root(), 'no root')
    total = sum(counts.values()) + 3
    print('%d of %d checks passed: %d additions and %d doublings by the RCB formulas against the twin\'s law '
          '(with closure), %d associativity checks, %d scalar multiplications by the window against double-and-add, '
          'nG = O, (n - 1)G = -G, and no root of x^3 - 3x + b (seed %d)'
          % (total - len(failures), total, counts['add'], counts['double'], counts['assoc'], counts['smul'], seed))
    for f in failures[:10]:
        print('FAILED:', f)
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
