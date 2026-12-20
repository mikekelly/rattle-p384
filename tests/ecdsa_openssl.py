"""Interoperability of the p384cli driver's ECDSA with OpenSSL's, through pyca/cryptography
(which calls OpenSSL): P-384 with SHA-384, deterministic signatures as RFC 6979 makes them.

    python3 -I tests/ecdsa_openssl.py bazel-bin/cli/p384cli [COUNT] [SEED]

For COUNT rounds (Python's `random`, seeded; not keys for use), with a private key d drawn
from [1, n − 1] and a message whose length is the next of 0, 1, 55, 56, 111, 112, 127, 128,
129, 1000 and 4096 octets in turn (SHA-384's blocks are 128 octets, and a message of 112 or
more needs a second block for its padding; 4096 octets is the driver's limit for M):

- `public d` is OpenSSL's public key;
- `sign d m` is OpenSSL's deterministic signature (`ec.ECDSA(hashes.SHA384(),
  deterministic_signing=True)`, RFC 6979), the same DER octets, and the same r ‖ s;
- OpenSSL verifies the driver's signature, as DER and as r ‖ s re-encoded by pyca;
- the driver verifies a randomized signature that OpenSSL made, as DER (`verifyder`) and as
  r ‖ s (`verify`);
- and rejects, with `verifyder` and, when r and s fit in 48 octets, with `verify`, the
  signature with r replaced by 0, n, n + 1, 2^384 − 1 or r + n, and with s replaced by the
  same values or s + n (r + n and s + n go as DER only, unless r or s is below 2^384 − n, a
  number of 190 bits); the signature with a message one bit of which is flipped (for the
  empty message, the message 00); and the signature with another key.
- It accepts the signature with s replaced by n − s, as r ‖ s and as DER. ECDSA is malleable:
  (r, n − s) is valid whenever (r, s) is, since k and n − k give points with the same x, and
  neither this library nor OpenSSL asks for the smaller s.

OpenSSL's own verdict on each altered signature is checked to be the one wanted, so the two
agree on all of them. Edge keys: d = 1, 2 and n − 1 sign as OpenSSL does; d = 0, n, n + 1 and
2^384 − 1 make `sign` answer `invalid`.

Public-key validation, `checkkey`, agrees with OpenSSL's (`from_encoded_point`): each round's
public key is accepted, and a random point not on the curve (x and y below p) is rejected; the
points (0, y) and (0, p − y) of the curve are accepted, and (0, y) with x written as p is
rejected; Wycheproof's ECDH tcId 585, the point with y = 1, is accepted, and with y written as
p + 1 rejected (the y of a random point is too big to be written as y + p in 48 octets). A
public key of 97 octets whose first octet is 00, 02, 03, 05, 06, 07 or ff is rejected, by
OpenSSL too.

The default is 22 rounds, each length twice: with seed 1, 726 checks.
"""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
CURVE = ec.SECP384R1()
DETERMINISTIC = ec.ECDSA(hashes.SHA384(), deterministic_signing=True)
RANDOMIZED = ec.ECDSA(hashes.SHA384())
LENGTHS = [0, 1, 55, 56, 111, 112, 127, 128, 129, 1000, 4096]


def hex48(value):
    return value.to_bytes(48, "big").hex()


def key_of(d):
    key = ec.derive_private_key(d, CURVE)
    return key, key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def openssl_accepts(point):
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(CURVE, point)
        return True
    except ValueError:
        return False


def encode(x, y):
    return b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")


def openssl_verifies(public, message, der):
    try:
        public.verify(der, message, RANDOMIZED)
        return True
    except InvalidSignature:
        return False


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 22
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    rng = random.Random(seed)
    lines, wanted, names = [], [], []
    failures = []

    def check(line, want, name):
        lines.append(line)
        wanted.append(want)
        names.append(name)

    def altered(public, pub_hex, message, r, s, want, name):
        """`verify` (if r and s fit in 48 octets) and `verifyder` of (r, s), after checking that
        OpenSSL's verdict on it is the one wanted."""
        der = encode_dss_signature(r, s)
        if openssl_verifies(public, message, der) != (want == "valid"):
            sys.exit(f"FAIL: OpenSSL's verdict on {name} is not {want}")
        if r < 2 ** 384 and s < 2 ** 384:
            check(f"verify {pub_hex} {message.hex()} {hex48(r)}{hex48(s)}", want, f"{name}, as r ‖ s")
        check(f"verifyder {pub_hex} {message.hex()} {der.hex()}", want, f"{name}, as DER")

    rounds, points = [], []
    for i in range(count):
        d = rng.randrange(1, N)
        message = rng.randbytes(LENGTHS[i % len(LENGTHS)])
        key, pub = key_of(d)
        public = key.public_key()
        ours = key.sign(message, DETERMINISTIC)
        if ours != key.sign(message, DETERMINISTIC):
            sys.exit(f"FAIL: OpenSSL's deterministic signature changed on round {i}")
        r, s = decode_dss_signature(ours)
        theirs = key.sign(message, RANDOMIZED)
        tr, ts = decode_dss_signature(theirs)
        rounds.append((public, message, len(lines) + 1))
        tag = f"round {i} ({len(message)} octets)"
        check(f"public {hex48(d)}", pub.hex(), f"{tag}: public key")
        check(f"sign {hex48(d)} {message.hex()}", f"{hex48(r)}{hex48(s)} {ours.hex()}", f"{tag}: sign")
        check(f"verifyder {pub.hex()} {message.hex()} {theirs.hex()}", "valid", f"{tag}: OpenSSL's randomized DER")
        check(f"verify {pub.hex()} {message.hex()} {hex48(tr)}{hex48(ts)}", "valid",
              f"{tag}: OpenSSL's randomized r ‖ s")
        for bad_r in (0, N, N + 1, 2 ** 384 - 1, r + N):
            altered(public, pub.hex(), message, bad_r, s, "invalid", f"{tag}: r replaced by {bad_r:#x}")
        for bad_s in (0, N, N + 1, 2 ** 384 - 1, s + N):
            altered(public, pub.hex(), message, r, bad_s, "invalid", f"{tag}: s replaced by {bad_s:#x}")
        altered(public, pub.hex(), message, r, N - s, "valid", f"{tag}: s replaced by n - s")
        if message:
            bit = rng.randrange(8 * len(message))
            flipped = bytearray(message)
            flipped[bit // 8] ^= 0x80 >> (bit % 8)
            flipped = bytes(flipped)
        else:
            flipped = b"\x00"
        altered(public, pub.hex(), flipped, r, s, "invalid", f"{tag}: a message with a bit flipped")
        other_key, other_pub = key_of(rng.randrange(1, N))
        altered(other_key.public_key(), other_pub.hex(), message, r, s, "invalid", f"{tag}: another key")
        while True:
            x, y = rng.randrange(P), rng.randrange(P)
            if (y * y - (x ** 3 - 3 * x + B)) % P != 0:
                break
        points.append((pub, "valid", f"{tag}: checkkey of the public key"))
        points.append((encode(x, y), "invalid", f"{tag}: checkkey of a point not on the curve"))
    message = b"edge keys"
    for d in (1, 2, N - 1):
        key, pub = key_of(d)
        der = key.sign(message, DETERMINISTIC)
        r, s = decode_dss_signature(der)
        check(f"public {hex48(d)}", pub.hex(), f"edge key {d:#x}: public key")
        check(f"sign {hex48(d)} {message.hex()}", f"{hex48(r)}{hex48(s)} {der.hex()}", f"edge key {d:#x}: sign")
    for d in (0, N, N + 1, 2 ** 384 - 1):
        check(f"sign {hex48(d)} {message.hex()}", "invalid", f"invalid key {d:#x}: sign")
    y0 = pow(B, (P + 1) // 4, P)            # p ≡ 3 (mod 4), and b is a square: (0, y0) is on the curve
    assert y0 * y0 % P == B
    t = next(t for t in vectors.wycheproof() if t["tcId"] == 585)
    x585 = int(t["public"][2:98], 16)
    assert t["result"] == "valid" and t["public"] == encode(x585, 1).hex()
    points += [(encode(0, y0), "valid", "checkkey (0, y)"), (encode(0, P - y0), "valid", "checkkey (0, p - y)"),
               (encode(P, y0), "invalid", "checkkey (0, y) with x written as p"),
               (encode(x585, 1), "valid", "checkkey Wycheproof ECDH tcId 585, y = 1"),
               (encode(x585, P + 1), "invalid", "checkkey Wycheproof ECDH tcId 585 with y written as p + 1")]
    for point, want, name in points:
        if openssl_accepts(point) != (want == "valid"):
            sys.exit(f"FAIL: OpenSSL's verdict on {name} is not {want}")
        check(f"checkkey {point.hex()}", want, name)
    _, some_pub = key_of(7)
    for first in (0x00, 0x02, 0x03, 0x05, 0x06, 0x07, 0xff):
        point = bytes([first]) + some_pub[1:]
        if openssl_accepts(point):
            sys.exit(f"FAIL: OpenSSL accepts the public key with first octet {first:02x}")
        check(f"checkkey {point.hex()}", "invalid", f"checkkey with first octet {first:02x}")

    got = driver.answers(binary, lines)
    failures += [(n, w, g) for n, w, g in zip(names, wanted, got) if w != g]

    # The other way round: OpenSSL verifies the driver's signatures, as DER and as r ‖ s.
    back = 0
    for i, (public, message, at) in enumerate(rounds):
        back += 2
        try:
            rs, der = got[at].split(" ")
            raw = encode_dss_signature(int(rs[:96], 16), int(rs[96:], 16))
            forms = (("DER", bytes.fromhex(der)), ("r ‖ s", raw))
            assert len(rs) == 192
        except (ValueError, AssertionError):
            failures.append((f"round {i}: OpenSSL verifies our signature", "r ‖ s and DER", got[at]))
            continue
        for form, signature in forms:
            if not openssl_verifies(public, message, signature):
                failures.append((f"round {i}: OpenSSL verifies our {form}", "valid", "invalid"))

    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    from cryptography.hazmat.backends.openssl.backend import backend
    total = len(lines) + back
    print(f"{total - len(failures)} of {total} ECDSA checks agree with {backend.openssl_version_text()} "
          f"through pyca/cryptography ({count} rounds, seed {seed})")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
