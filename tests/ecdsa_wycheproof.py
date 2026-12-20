"""Every test of Wycheproof's ECDSA files for secp384r1 with SHA-384 (testdata/wycheproof)
through the p384cli driver.

    python3 -I tests/ecdsa_wycheproof.py bazel-bin/cli/p384cli

- ecdsa_secp384r1_sha384_test.json, 504 tests whose signatures are ASN.1: `verifyder`, with the
  group's public key (97 octets, uncompressed) and the test's message. "valid" (194 tests)
  must give `valid`, and "invalid" (310 tests) `invalid`. Three invalid tests (tcId 47, 106
  and 148: a SEQUENCE, an r and an s of over 4,000 octets, to check for overflows) have
  signatures of more than the driver's 1024 hex digits; such a request is malformed, so each
  is sent alone after a well-formed request, and must stop the driver with exit status 2
  after one answer.
- ecdsa_secp384r1_sha384_p1363_test.json, 280 tests whose signatures are r ‖ s: `verify`.
  "valid" (193 tests) must give `valid`, and "invalid" (87 tests) `invalid`; 19 of the invalid
  ones have signatures that are not 96 octets, which the driver answers `invalid` without a
  call, as its protocol says.

Neither file, at the pinned commit, has a test whose result is "acceptable" (vectors.py asserts
so). The cases that older Wycheproof files called acceptable are invalid here, and the strict
DER parser rejects them: the BER encodings (flag BerEncodedSignature, 7 tests: long-form
lengths, lengths with a leading zero, and an indefinite length), which give the same r and s
as the DER, but which a strict parser rejects so that a signature has one encoding; and an s
without its leading zero (MissingZero, 1 test), which is a negative INTEGER in DER.
"""

import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402

LIMIT = 1024    # hex digits of S that the driver takes


def main():
    binary = sys.argv[1]
    der, p1363 = vectors.ecdsa_wycheproof_der(), vectors.ecdsa_wycheproof_p1363()
    lines, wanted, names, over = [], [], [], []
    for file, command, tests in (("DER", "verifyder", der), ("P1363", "verify", p1363)):
        for t in tests:
            line = f"{command} {t['public']} {t['msg']} {t['sig']}"
            name = f"{file} tcId {t['tcId']} ({t['result']}, {', '.join(t['flags'])}): {t['comment']}"
            if len(t["sig"]) > LIMIT:
                over.append((name, line, t))
                continue
            lines.append(line)
            wanted.append(t["result"])
            names.append(name)
    assert [t["tcId"] for _, _, t in over] == [47, 106, 148]
    assert all(t["result"] == "invalid" for _, _, t in over)
    got = driver.answers(binary, lines)
    failures = [(n, w, g) for n, w, g in zip(names, wanted, got) if w != g]
    # A well-formed request first, so that exit status 2 is seen to come after one answer.
    first = lines[0]
    for name, line, _ in over:
        status, out = driver.run(binary, [first, line])
        if status != 2 or out != [got[0]]:
            failures.append((name, "exit status 2 after one answer", f"exit {status}, answers {out}"))
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    total = len(der) + len(p1363)
    d, p = collections.Counter(t["result"] for t in der), collections.Counter(t["result"] for t in p1363)
    short = sum(1 for t in p1363 if len(t["sig"]) != 192)
    assert short == 19 and all(t["result"] == "invalid" for t in p1363 if len(t["sig"]) != 192)
    print(f"{total - len(failures)} of {total} Wycheproof ECDSA tests passed: DER {d['valid']} valid and "
          f"{d['invalid']} invalid ({len(over)} of them over the driver's limit, malformed), "
          f"P1363 {p['valid']} valid and {p['invalid']} invalid ({short} of them not 96 octets, "
          f"answered by the driver for their length); none acceptable")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
