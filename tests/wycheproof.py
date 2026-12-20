"""Every test of Wycheproof's ecdh_secp384r1_ecpoint_test.json (testdata/wycheproof, 790 tests)
through the p384cli driver.

    python3 -I tests/wycheproof.py bazel-bin/cli/p384cli

The public keys of this file are raw points, as TLS sends them. Each test's private key, a
big-endian integer of up to 49 octets, is given to the driver as 48 octets (every one is
below 2^384). Expected outcomes:

- "valid" (771 tests): the driver prints Wycheproof's shared secret.
- "invalid" (18 tests): the driver prints `invalid`. 16 points not on the curve, among them
  7 with a coordinate of p or more; an empty public key; and a compressed point that is not
  on the curve.
- "acceptable" (1 test): a compressed point, which a library may accept or reject. TLS 1.3
  sends uncompressed points only (RFC 9846 §4.3.8.2), and `ecdh` takes 97 octets, so the
  driver prints `invalid`; that is the outcome checked.

Public keys that are not 97 octets (the compressed points and the empty one) never reach
`ecdh`: the driver answers `invalid` for them, as its protocol says. The rest are rejected
or accepted by `ecdh` itself.
"""

import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402


def main():
    binary = sys.argv[1]
    tests = vectors.wycheproof()
    lines, wanted, names = [], [], []
    for t in tests:
        lines.append(f"ecdh {t['private48']} {t['public']}")
        wanted.append(t["shared"] if t["result"] == "valid" else "invalid")
        names.append(f"tcId {t['tcId']} ({t['result']}, {', '.join(t['flags'])}): {t['comment']}")
    got = driver.answers(binary, lines)
    failures = [(n, w, g) for n, w, g in zip(names, wanted, got) if w != g]
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    results = collections.Counter(t["result"] for t in tests)
    by_library = sum(1 for t in tests if t["result"] != "valid" and len(t["public"]) == 194)
    print(f"{len(lines) - len(failures)} of {len(lines)} Wycheproof tests passed: {results['valid']} valid, "
          f"{results['invalid']} invalid, {results['acceptable']} acceptable; of those rejected, "
          f"{by_library} by ecdh and {len(tests) - results['valid'] - by_library} by the driver for their length")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
