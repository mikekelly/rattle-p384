"""Regressions for the validation of a peer's 97-octet point, through the p384cli driver: the
cases that the CAVP and Wycheproof suites leave out.

    python3 -I tests/validation.py bazel-bin/cli/p384cli

- The first octet. Every Wycheproof point of 97 octets starts with 04, so no other suite gives
  `ecdh` a point of the right length with another first octet. Here CAVP's first P-384 vector
  (COUNT = 0) is sent with each of the 256 first octets: 04 gives ZIUT, and each of the other
  255 gives `invalid`.
- A y-coordinate of p or more that stands for a point of the curve. Every Wycheproof point
  with a coordinate of p or more is off the curve even when its coordinates are reduced
  modulo p, so those tests would pass without the check y < p. Wycheproof tcId 585 is the
  point with y = 1; sent as it is, it gives Wycheproof's shared secret, and with y written as
  p + 1, which is 1 modulo p, it gives `invalid`. (tests/openssl.py checks the same for x, with
  a point whose x = 0 is written as p.)
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402

P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1


def main():
    binary = sys.argv[1]
    cases = []
    v = vectors.cavp()[0]
    for first in range(256):
        want = v["ZIUT"].lower() if first == 4 else "invalid"
        cases.append((f"CAVP COUNT = 0 with first octet {first:02x}",
                      f"ecdh {v['dIUT']} {first:02x}{v['QCAVSx']}{v['QCAVSy']}", want))
    t = next(t for t in vectors.wycheproof() if t["tcId"] == 585)
    x, y = int(t["public"][2:98], 16), int(t["public"][98:], 16)
    assert t["result"] == "valid" and t["public"][:2] == "04" and y == 1
    point = lambda x, y: "04" + x.to_bytes(48, "big").hex() + y.to_bytes(48, "big").hex()  # noqa: E731
    cases += [
        ("Wycheproof tcId 585, y = 1", f"ecdh {t['private48']} {point(x, y)}", t["shared"]),
        ("Wycheproof tcId 585 with y written as p + 1", f"ecdh {t['private48']} {point(x, y + P)}", "invalid"),
    ]
    got = driver.answers(binary, [line for _, line, _ in cases])
    failures = [(name, want, g) for (name, _, want), g in zip(cases, got) if g != want]
    for name, want, g in failures[:10]:
        print(f"FAIL {name}\n  want {want}\n  got  {g}")
    print(f"{len(cases) - len(failures)} of {len(cases)} validation checks passed: the 256 first octets of a "
          f"97-octet point, and Wycheproof tcId 585 with y = 1 and with y written as p + 1")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
