"""A test oracle, not an implementation: a small, slow, pure-Python model of the p384cli
driver's protocol, written from the specifications so that the tests can be run, and checked,
without the driver. It is not constant time, it has no proof, and it is not for keys in use.

    python3 -I tests/ecdsa_reference.py < requests

Like the driver, it reads one request per line from standard input and answers each with one
line; an empty line is skipped, and the last line needs no newline. Fields are separated by
single spaces; hex may be upper or lower case in, and is lower case out. A request that is
malformed stops it with exit status 2, and a line that is not valid UTF-8 with exit status 1,
after the answers to the requests before it.

- `public D`: the public key dG, 04 ‖ x ‖ y (97 octets), or `invalid` if d is not in [1, n − 1].
- `ecdh D Q`: the x-coordinate of dQ (48 octets), or `invalid`.
- `sign D M`: `RS DER`, the signature of M, with k from RFC 6979 §3.2 (HMAC-SHA-384), as r ‖ s
  (96 octets) and as a DER Ecdsa-Sig-Value; or `invalid` if d is not in [1, n − 1], or if four
  candidates for k all fail, as the library and its twin say (each fails with probability
  below 2^−194).
- `verify Q M S`: `valid` or `invalid`, S being r ‖ s.
- `verifyder Q M S`: `valid` or `invalid`, S being DER, parsed strictly (below).
- `checkkey Q`: `valid` if Q is a public key that `verify` takes, else `invalid`.

D must be exactly 96 hex digits. M may be any even number of hex digits up to 8192, Q and
`verify`'s S up to 1024, and `verifyder`'s S up to 16384, as the driver takes them (commit
f55d2cc); more, an odd number, or a digit that is not hex is malformed. A Q that is not 97
octets, or for `verify` an S that is not 96 octets, is answered `invalid`. A public key is
valid when it is 04 ‖ x ‖ y with x and y below p and y² = x³ − 3x + b (mod p); the curve has
cofactor 1, so such a point has order n.

The hash is SHA-384, whose 384 bits are qlen, so e = SHA-384(M) as a big-endian integer, with
no truncation. Signing takes the next k of RFC 6979 §3.2 step h.3 if r is 0, as §3.4 says, or
if s is 0. The DER that `verifyder` accepts is 30 L 02 Lr r 02 Ls s, with nothing after it:
L, Lr and Ls are single octets below 0x80, L is the number of octets after it, and Lr and Ls
are those of r and s; and each INTEGER is not empty, not negative (its first octet is below
0x80), and minimal (it starts with 00 only if it is one octet long or the next octet is 0x80
or more). The content of a valid signature's SEQUENCE is at most 102 octets, so a long-form
length is never needed, and DER forbids one for a length below 128. Then r and s must be in
[1, n − 1], as for `verify`.
"""

import hashlib
import hmac
import sys

P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
G = (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
     0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f)
HEX = set("0123456789abcdefABCDEF")
LIMITS = {"D": 96, "M": 8192, "Q": 1024, "S": 1024, "T": 16384}     # T: verifyder's DER signature
FIELDS = {"public": "D", "ecdh": "DQ", "sign": "DM", "verify": "QMS", "verifyder": "QMT", "checkkey": "Q"}


class Malformed(Exception):
    pass


# Affine points, None for the point at infinity.
def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if a == b:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def mul(k, point):
    result = None
    for bit in bin(k)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, point)
    return result


def on_curve(x, y):
    return (y * y - (x ** 3 - 3 * x + B)) % P == 0


def decode_point(q):
    """The point of a 97-octet public key, or None if it is not a valid one."""
    if len(q) != 97 or q[0] != 4:
        return None
    x, y = int.from_bytes(q[1:49], "big"), int.from_bytes(q[49:], "big")
    return (x, y) if x < P and y < P and on_curve(x, y) else None


def encode_point(point):
    return b"\x04" + point[0].to_bytes(48, "big") + point[1].to_bytes(48, "big")


def hmac384(key, data):
    return hmac.new(key, data, hashlib.sha384).digest()


def nonces(d, h1):
    """The candidates for k of RFC 6979 §3.2, with qlen = hlen = 384: bits2int is the integer
    of 48 octets, and bits2octets(h1) is int2octets(h1 mod q)."""
    x = d.to_bytes(48, "big")
    h = (int.from_bytes(h1, "big") % N).to_bytes(48, "big")
    v, key = b"\x01" * 48, b"\x00" * 48
    key = hmac384(key, v + b"\x00" + x + h)
    v = hmac384(key, v)
    key = hmac384(key, v + b"\x01" + x + h)
    v = hmac384(key, v)
    for _ in range(4):               # at most four candidates, as the library and its twin
        v = hmac384(key, v)          # one HMAC-SHA-384 output is qlen bits
        yield int.from_bytes(v, "big")
        key = hmac384(key, v + b"\x00")
        v = hmac384(key, v)


def der_integer(value):
    body = value.to_bytes((value.bit_length() + 8) // 8, "big")   # room for a sign bit
    return b"\x02" + bytes([len(body)]) + body


def sign(d, message):
    h1 = hashlib.sha384(message).digest()
    e = int.from_bytes(h1, "big")
    for k in nonces(d, h1):
        if not 1 <= k < N:
            continue
        r = mul(k, G)[0] % N
        s = pow(k, -1, N) * (e + r * d) % N
        if r != 0 and s != 0:
            body = der_integer(r) + der_integer(s)
            return r.to_bytes(48, "big") + s.to_bytes(48, "big"), b"\x30" + bytes([len(body)]) + body
    return None


def verify(point, message, r, s):
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(hashlib.sha384(message).digest(), "big")
    w = pow(s, -1, N)
    total = add(mul(e * w % N, G), mul(r * w % N, point))
    return total is not None and total[0] % N == r


def parse_der(sig):
    """(r, s) from a strict DER Ecdsa-Sig-Value, or None."""
    if len(sig) < 2 or sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:
        return None
    rest, values = sig[2:], []
    for _ in range(2):
        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 or rest[1] > len(rest) - 2:
            return None
        body, rest = rest[2:2 + rest[1]], rest[2 + rest[1]:]
        if body[0] >= 0x80 or (body[0] == 0 and len(body) > 1 and body[1] < 0x80):
            return None
        values.append(int.from_bytes(body, "big"))
    return None if rest else tuple(values)


def field(kind, text):
    if len(text) % 2 or not set(text) <= HEX or len(text) > LIMITS[kind] or (kind == "D" and len(text) != 96):
        raise Malformed
    return bytes.fromhex(text)


def scalar(d):
    value = int.from_bytes(d, "big")
    return value if 1 <= value < N else None


def answer(line):
    command, *args = line.split(" ")
    if command not in FIELDS or len(args) != len(FIELDS[command]):
        raise Malformed
    a = [field(kind, text) for kind, text in zip(FIELDS[command], args)]
    if command == "public":
        d = scalar(a[0])
        return "invalid" if d is None else encode_point(mul(d, G)).hex()
    if command == "ecdh":
        d, point = scalar(a[0]), decode_point(a[1])
        return "invalid" if d is None or point is None else mul(d, point)[0].to_bytes(48, "big").hex()
    if command == "sign":
        d = scalar(a[0])
        signature = None if d is None else sign(d, a[1])
        return "invalid" if signature is None else " ".join(x.hex() for x in signature)
    if command == "checkkey":
        return "valid" if decode_point(a[0]) else "invalid"
    point, message, sig = decode_point(a[0]), a[1], a[2]
    if command == "verify":
        rs = (int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big")) if len(sig) == 96 else None
    else:
        rs = parse_der(sig)
    return "valid" if point and rs and verify(point, message, *rs) else "invalid"


def main():
    data = sys.stdin.buffer.read()
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    for raw in lines:
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            print("error: a line is not valid UTF-8", file=sys.stderr)
            sys.exit(1)
        if line == "":
            continue
        try:
            print(answer(line), flush=True)
        except Malformed:
            print("error: malformed request", file=sys.stderr)
            sys.exit(2)


if __name__ == "__main__":
    main()
