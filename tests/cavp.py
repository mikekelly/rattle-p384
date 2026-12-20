"""Every P-384 vector of NIST CAVP's ECC CDH primitive tests (testdata/cavp, 25 vectors) through
the p384cli driver.

    python3 -I tests/cavp.py bazel-bin/cli/p384cli

For each, the public key of dIUT must be QIUT, encoded as TLS sends it (04 ‖ x ‖ y), and the
shared secret of dIUT with QCAVS must be ZIUT. SP 800-56A §5.7.1.2 is the primitive that
these vectors test.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402


def main():
    binary = sys.argv[1]
    lines, wanted, names = [], [], []
    for v in vectors.cavp():
        lines.append(f"public {v['dIUT']}")
        wanted.append("04" + v["QIUTx"] + v["QIUTy"])
        names.append(f"COUNT = {v['COUNT']}: public key of dIUT")
        lines.append(f"ecdh {v['dIUT']} 04{v['QCAVSx']}{v['QCAVSy']}")
        wanted.append(v["ZIUT"])
        names.append(f"COUNT = {v['COUNT']}: shared secret of dIUT and QCAVS")
    got = driver.answers(binary, lines)
    failures = [(n, w, g) for n, w, g in zip(names, wanted, got) if w != g]
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    print(f"{len(lines) - len(failures)} of {len(lines)} CAVP requests passed: 25 vectors, "
          f"each a public key and a shared secret")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
