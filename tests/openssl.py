"""Interoperability with OpenSSL's P-384, through pyca/cryptography (which calls OpenSSL), and
the p384cli driver.

    python3 -I tests/openssl.py bazel-bin/cli/p384cli [COUNT] [SEED]

For COUNT rounds (Python's `random`, seeded; not keys for use), with private keys a and b
drawn from [1, n − 1]:

- the driver's public keys of a and b are OpenSSL's (`public`);
- the shared secret both ways: the driver's ecdh(a, B) and ecdh(b, A) are OpenSSL's exchange
  of a with B, where A and B are the public keys that OpenSSL made;
- and the other way round: OpenSSL accepts the driver's public keys as points, and its
  exchange with them gives the driver's shared secrets.

Each round also sends a point that is not on the curve (a random x and y below p, and the
curve's y² = x³ − 3x + b checked to fail), and one with x = p + a random offset; the driver
and OpenSSL must both reject them. Edge scalars: 1, 2, n − 1 must be accepted and agree with
OpenSSL; 0, n, n + 1 and 2^384 − 1 must be rejected by `public` and `ecdh`. Edge points: the
points (0, y) and (0, p − y) on the curve, with x = 0, must be accepted and agree with
OpenSSL, and (p, y), the same point with x written as p, must be rejected by both: SEC 1
§2.3.6 rejects a coordinate that is not below p.
"""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
CURVE = ec.SECP384R1()


def hex48(value):
    return value.to_bytes(48, "big").hex()


def public_of(d):
    key = ec.derive_private_key(d, CURVE)
    return key, key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def openssl_accepts(point):
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(CURVE, point)
        return True
    except ValueError:
        return False


def off_curve(rng):
    while True:
        x, y = rng.randrange(P), rng.randrange(P)
        if (y * y - (x ** 3 - 3 * x + B)) % P != 0:
            return b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    rng = random.Random(seed)
    lines, wanted, names = [], [], []

    def check(line, want, name):
        lines.append(line)
        wanted.append(want)
        names.append(name)

    rounds = []
    for i in range(count):
        a, b = rng.randrange(1, N), rng.randrange(1, N)
        key_a, pub_a = public_of(a)
        key_b, pub_b = public_of(b)
        shared = key_a.exchange(ec.ECDH(), key_b.public_key())
        if shared != key_b.exchange(ec.ECDH(), key_a.public_key()):
            sys.exit(f"FAIL: OpenSSL disagrees with itself on round {i}")
        bad = off_curve(rng)
        big_x = b"\x04" + (P + rng.randrange(2 ** 384 - P)).to_bytes(48, "big") + pub_b[49:]
        if openssl_accepts(bad) or openssl_accepts(big_x):
            sys.exit(f"FAIL: OpenSSL accepted an invalid point on round {i}")
        rounds.append((a, b, key_a, key_b))
        check(f"public {hex48(a)}", pub_a.hex(), f"round {i}: public key of a")
        check(f"public {hex48(b)}", pub_b.hex(), f"round {i}: public key of b")
        check(f"ecdh {hex48(a)} {pub_b.hex()}", shared.hex(), f"round {i}: ecdh(a, B)")
        check(f"ecdh {hex48(b)} {pub_a.hex()}", shared.hex(), f"round {i}: ecdh(b, A)")
        check(f"ecdh {hex48(a)} {bad.hex()}", "invalid", f"round {i}: ecdh(a, a point not on the curve)")
        check(f"ecdh {hex48(a)} {big_x.hex()}", "invalid", f"round {i}: ecdh(a, a point with x ≥ p)")
    for d in (1, 2, N - 1):
        key, pub = public_of(d)
        peer_key, peer = public_of(rng.randrange(1, N))
        check(f"public {hex48(d)}", pub.hex(), f"edge scalar {d:#x}: public key")
        check(f"ecdh {hex48(d)} {peer.hex()}", key.exchange(ec.ECDH(), peer_key.public_key()).hex(),
              f"edge scalar {d:#x}: shared secret")
    y0 = pow(B, (P + 1) // 4, P)            # p ≡ 3 (mod 4), and b is a square: (0, y0) is on the curve
    assert y0 * y0 % P == B
    for y in (y0, P - y0):
        point = b"\x04" + bytes(48) + y.to_bytes(48, "big")
        if not openssl_accepts(point):
            sys.exit("FAIL: OpenSSL rejected a point with x = 0")
        d = rng.randrange(1, N)
        key, _ = public_of(d)
        theirs = key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVE, point))
        check(f"ecdh {hex48(d)} {point.hex()}", theirs.hex(), f"edge point (0, {'y' if y == y0 else 'p - y'})")
    non_canonical = b"\x04" + P.to_bytes(48, "big") + y0.to_bytes(48, "big")
    if openssl_accepts(non_canonical):
        sys.exit("FAIL: OpenSSL accepted x = p")
    check(f"ecdh {hex48(rng.randrange(1, N))} {non_canonical.hex()}", "invalid", "edge point (p, y): x not below p")
    _, some_peer = public_of(7)
    for d in (0, N, N + 1, 2 ** 384 - 1):
        check(f"public {hex48(d)}", "invalid", f"invalid scalar {d:#x}: public key")
        check(f"ecdh {hex48(d)} {some_peer.hex()}", "invalid", f"invalid scalar {d:#x}: shared secret")

    got = driver.answers(binary, lines)
    failures = [(n, w, g) for n, w, g in zip(names, wanted, got) if w != g]

    # The other way round: OpenSSL takes the driver's public keys, and its exchange with them
    # gives the driver's shared secrets.
    back = 0
    for i, (a, b, key_a, key_b) in enumerate(rounds):
        back += 2
        try:
            pub_a_ours = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, bytes.fromhex(got[6 * i]))
            pub_b_ours = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, bytes.fromhex(got[6 * i + 1]))
        except ValueError:
            failures.append((f"round {i}: OpenSSL takes our public keys", "two points", f"{got[6 * i]}, {got[6 * i + 1]}"))
            continue
        theirs = key_a.exchange(ec.ECDH(), pub_b_ours)
        if theirs.hex() != got[6 * i + 2]:
            failures.append((f"round {i}: OpenSSL's exchange of a with our B", got[6 * i + 2], theirs.hex()))
        theirs = key_b.exchange(ec.ECDH(), pub_a_ours)
        if theirs.hex() != got[6 * i + 3]:
            failures.append((f"round {i}: OpenSSL's exchange of b with our A", got[6 * i + 3], theirs.hex()))

    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    from cryptography.hazmat.backends.openssl.backend import backend
    total = len(lines) + back
    print(f"{total - len(failures)} of {total} checks agree with {backend.openssl_version_text()} "
          f"through pyca/cryptography ({count} rounds, seed {seed})")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
