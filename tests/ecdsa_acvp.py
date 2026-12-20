"""NIST ACVP's ECDSA tests for P-384 with SHA2-384 (testdata/acvp; tests/vectors.py reads them)
through the p384cli driver.

    python3 -I tests/ecdsa_acvp.py bazel-bin/cli/p384cli

- DetECDSA-SigGen-FIPS186-5, deterministic signatures (11 tests): `public d` is the group's
  key 04 ‖ qx ‖ qy, and `sign d message` gives ACVP's r and s exactly; the DER field is not
  compared here (tests/ecdsa_rfc6979.py and tests/ecdsa_openssl.py check it). One group's d
  has 94 bits, and is sent as 48 octets, with leading zeros.
- ECDSA-SigVer-1.0 (7 tests: ECDSA-SigVer-FIPS186-5 has no SHA2-384): `verify` with
  04 ‖ qx ‖ qy and r ‖ s must give `valid` exactly when ACVP's testPassed is true (1 test);
  the other 6 have r or s modified or zero, or the key or the message modified.
- ECDSA-KeyVer-FIPS186-5 (3 tests): `checkkey` with 04 ‖ qx ‖ qy must give `valid` exactly
  when testPassed is true (1 test). Of the other two, one is not on the curve, and in the
  other (tcId 7) y, of 385 bits, is p plus the y of a point of the curve: its key is sent as
  ACVP writes it, 98 octets, and the driver answers `invalid` for its length.
- ECDSA-KeyGen-FIPS186-5 (6 tests): `public d` is 04 ‖ qx ‖ qy.

Coordinates and scalars below 2^384 are written as 48 octets; r and s are each 48 octets.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402

P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef


def octets48(value):
    """An ACVP integer in hex as 48 octets, or as written if it does not fit."""
    v = int(value, 16)
    return v.to_bytes(48, "big").hex() if v < 2 ** 384 else value.lower()


def point(qx, qy):
    return "04" + octets48(qx) + octets48(qy)


def main():
    binary = sys.argv[1]
    sets = {}

    def check(set_name, name, line, want):
        sets.setdefault(set_name, []).append((f"{set_name} {name}", line, want))

    for t in vectors.acvp_detsiggen():
        d = octets48(t["d"])
        check("DetECDSA-SigGen", f"tgId {t['tgId']} public key", f"public {d}", point(t["qx"], t["qy"]))
        check("DetECDSA-SigGen", f"tcId {t['tcId']} signature", f"sign {d} {t['message'].lower()}",
              ("r ‖ s", octets48(t["r"]) + octets48(t["s"])))
    for t in vectors.acvp_sigver():
        rs = octets48(t["r"]) + octets48(t["s"])
        check("SigVer", f"tcId {t['tcId']} ({t['reason']})",
              f"verify {point(t['qx'], t['qy'])} {t['message'].lower()} {rs}",
              "valid" if t["testPassed"] else "invalid")
    keyver = vectors.acvp_keyver()
    assert [(t["tcId"], len(point(t["qx"], t["qy"]))) for t in keyver] == [(7, 196), (8, 194), (9, 194)]
    x, y = int(keyver[0]["qx"], 16), int(keyver[0]["qy"], 16)
    assert y.bit_length() == 385 and y - P < P and ((y - P) ** 2 - (x ** 3 - 3 * x + B)) % P == 0
    for t in keyver:
        check("KeyVer", f"tcId {t['tcId']} ({t['reason']})", f"checkkey {point(t['qx'], t['qy'])}",
              "valid" if t["testPassed"] else "invalid")
    for t in vectors.acvp_keygen():
        check("KeyGen", f"tcId {t['tcId']} ({t['mode']})", f"public {octets48(t['d'])}", point(t["qx"], t["qy"]))

    cases = [c for set_cases in sets.values() for c in set_cases]
    got = driver.answers(binary, [line for _, line, _ in cases])
    failures, passed = [], {}
    for (name, _, want), g in zip(cases, got):
        if isinstance(want, tuple):
            fields = g.split(" ")
            ok = len(fields) == 2 and fields[0] == want[1]
            want = f"{want[0]} {want[1]}, and a DER field"
        else:
            ok = g == want
        if ok:
            set_name = name.split(" ")[0]
            passed[set_name] = passed.get(set_name, 0) + 1
        else:
            failures.append((name, want, g))
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    counts = {name: len(c) for name, c in sets.items()}
    assert counts == {"DetECDSA-SigGen": 22, "SigVer": 7, "KeyVer": 3, "KeyGen": 6}
    print(f"{len(cases) - len(failures)} of {len(cases)} ACVP checks passed: "
          + ", ".join(f"{name} {passed.get(name, 0)} of {n}" for name, n in counts.items())
          + " (DetECDSA-SigGen: 11 signatures and the public key of each test's group)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
