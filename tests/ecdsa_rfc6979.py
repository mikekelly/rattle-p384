"""RFC 6979's P-384 example with SHA-384 (Appendix A.2.6; tests/vectors.py types it in) through
the p384cli driver.

    python3 -I tests/ecdsa_rfc6979.py bazel-bin/cli/p384cli

- `public x` is U, written 04 ‖ Ux ‖ Uy, and `checkkey` accepts U.
- For each of the messages "sample" and "test": `sign x m` gives the RFC's r and s exactly, as
  r ‖ s, and the DER field is what the small encoder below makes of r and s. All four values
  have the top bit set, so each INTEGER takes a leading 00, and each DER signature is 104
  octets. `verify` accepts r ‖ s and `verifyder` the DER with U and m, and `verify` rejects
  r ‖ s with the other message. The RFC's k is checked too: the x-coordinate of `public k`,
  reduced modulo n, is r.

12 requests.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402

N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973


def der(r, s):
    """An Ecdsa-Sig-Value, SEQUENCE { r INTEGER, s INTEGER }, in DER, written apart from the
    driver: each INTEGER is the integer's big-endian octets without leading zeros, with one 00
    in front if the first octet is 0x80 or more."""
    def integer(value):
        octets = value.to_bytes(48, "big").lstrip(b"\x00") or b"\x00"
        if octets[0] & 0x80:
            octets = b"\x00" + octets
        return bytes([0x02, len(octets)]) + octets
    body = integer(r) + integer(s)
    assert len(body) < 0x80
    return bytes([0x30, len(body)]) + body


def main():
    binary = sys.argv[1]
    key, signatures = vectors.ecdsa_rfc6979()
    x = key["x"].lower()
    u = "04" + key["Ux"].lower() + key["Uy"].lower()
    cases = [("public key of x", f"public {x}", u), ("checkkey U", f"checkkey {u}", "valid")]
    for sig, other in zip(signatures, reversed(signatures)):
        m, wrong = sig["message"].encode().hex(), other["message"].encode().hex()
        r, s = int(sig["r"], 16), int(sig["s"], 16)
        rs = sig["r"].lower() + sig["s"].lower()
        encoded = der(r, s).hex()
        assert len(encoded) == 208
        name = f'"{sig["message"]}"'
        cases += [
            (f"{name}: sign", f"sign {x} {m}", f"{rs} {encoded}"),
            (f"{name}: verify", f"verify {u} {m} {rs}", "valid"),
            (f"{name}: verifyder", f"verifyder {u} {m} {encoded}", "valid"),
            (f'{name}: verify with the message "{other["message"]}"', f"verify {u} {wrong} {rs}", "invalid"),
        ]
        k = sig["k"].lower()
        cases.append((f"{name}: k", f"public {k}", ("x mod n is r", r)))
    got = driver.answers(binary, [line for _, line, _ in cases])
    failures = []
    for (name, _, want), g in zip(cases, got):
        if isinstance(want, tuple):
            ok = len(g) == 194 and g[:2] == "04" and int(g[2:98], 16) % N == want[1]
            want = f"{want[0]}, r = {want[1]:096x}"
        else:
            ok = g == want
        if not ok:
            failures.append((name, want, g))
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    print(f"{len(cases) - len(failures)} of {len(cases)} RFC 6979 A.2.6 checks passed: the public key, and "
          f'for "sample" and "test" with SHA-384 the signature as r ‖ s and DER, both verified, '
          f"a wrong message rejected, and k")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
