"""The ECDSA P-384 component of the composite signatures id-MLDSA65-ECDSA-P384-SHA512 (OID
1.3.6.1.5.5.7.6.46) and id-MLDSA87-ECDSA-P384-SHA512 (1.3.6.1.5.5.7.6.49) of RFC 10073, on the
two signatures of each one's test vector (Appendix E).

    python3 -I tests/composite.py bazel-bin/cli/p384cli

RFC 10073 §3.2 signs the message representative

    M' = Prefix || Label || len(ctx) || ctx || PH(M)

with Prefix the ASCII string "CompositeAlgorithmSignatures2025", Label the ASCII string
"COMPSIG-MLDSA65-ECDSA-P384-SHA512" or "COMPSIG-MLDSA87-ECDSA-P384-SHA512" (§6), ctx the
application's context (at most 255 octets) and PH(M) = SHA-512(M) (§6). The traditional
component is ECDSA on secp384r1 with SHA-384 over M' ("ecdsa-with-SHA384", §6), its signature
an Ecdsa-Sig-Value in DER (§4). Its public key is the uncompressed point, 04 ‖ x ‖ y, and its
private key an ECPrivateKey (RFC 5915), from which the 48 octets of d are taken here.

The test vector's message m is "The quick brown fox jumps over the lazy dog." and its signatures
s and sWithContext are over m with an empty ctx and with ctx "The lethargic, colorless dog sat
beneath the energetic, stationary fox." (71 octets), so M' is 130 and 201 octets. Below are only
the ECDSA parts of its two P-384 cases: the last 97 octets of pk, d from the ECPrivateKey after
the 32-octet ML-DSA seed of sk, and the ECDSA signature after the ML-DSA signature in s and in
sWithContext (3,309 octets for ML-DSA-65, 4,627 for ML-DSA-87). They are from RFC 10073
Appendix E, Copyright (c) 2026 IETF Trust and the persons identified as the document authors
(BCP 78; see NOTICE); the copy at lamps-wg/draft-composite-sigs commit
f0627ab34acfe1aee0abce4bee91ed2b577eab76, src/testvectors.json, is the one read (SOURCES.md).

For each case: the driver's public key of d is the vector's, and `checkkey` accepts it; each of
the vector's two signatures (made with a random k, so not reproducible) verifies over its M',
in DER and as r ‖ s, and not over the other M'; and the driver's own signature of each M' (RFC
6979's k) verifies, in DER. This checks the ECDSA component only, not ML-DSA or the composite.
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402

PREFIX = b"CompositeAlgorithmSignatures2025"
M = b"The quick brown fox jumps over the lazy dog."
CTX = b"The lethargic, colorless dog sat beneath the energetic, stationary fox."

# RFC 10073 Appendix E, the ECDSA P-384 components of its two P-384 cases.
CASES = {
    "COMPSIG-MLDSA65-ECDSA-P384-SHA512": {
        "pk": "043b99628699473ab2da34a38e3761f514ce695c10feabcd82443f6b326d7b92019cdd70393d86a12f1b8d97bc4fa936835c"
              "9ef3e43c864a9167ffaa9324ed0a0898bf31d4567aac36f8ec1c62f577aefe4969b2ce56daeeb5e8de5b8f31c1244a",
        "d": "1e08a044df2eb208a3670651abd5e8d30bb969e6ae6207e44d328698f15fa289b3e05241a709a4e684551c1f1ecabb47",
        "s": "30640230092532392aea33a6d3d0ee856cd28173cf742e3b8135bb8be99b0d25e64371ca9594f6a5946ec839bb94821c2cc8f3"
             "af02307e8f802f604e737e2b9983e0cb6e287aad0924a479316d41ba66c6c2104af5f495775ce3146a42809a9b61732fc05ab1",
        "sWithContext": "306502302041af0ea33161bc9e2ec08216c67e5bc093e1af73ea797d5871c9548309d8164848147e59226ebe88e8"
                        "97331c5fb4af0231008462891ea962810f819b40555d0ed6e689d9c342bc04c2af7a2eb65be4c64afb26949a85acd"
                        "9165b50bb3e7e3d84c5eb",
    },
    "COMPSIG-MLDSA87-ECDSA-P384-SHA512": {
        "pk": "04f2cf94fb86cf326b32ba08096b20e49c4224e5407a6a3eedc326c4a1caf80a830b183aa86fa6fa0a4351210a470ea013950d"
              "89061ef6b235e21320ac266dd348a4131f80cce502f756c3fea40b7b4da118544fa98509793fd3f14e40adc6a9eb",
        "d": "482985a168faf19aff28218f87f5bdc90c22bf4fd26b41c8a8a858740d12e4db782a0f858dc6468d424d2b7692c6d18f",
        "s": "3065023069ca292b1eab5f7c5a851fb22af923980f3cb8f6a19066f2776d4d7ee346f0963140bb0669d97624d4f9674667"
             "39da38023100c9c81b728a27b7341d9355d9c6b03d88b395afc736488e9a73dc963b8ca882258de45ef74adbc44958676a5189a14f8e",
        "sWithContext": "3065023046606ffd5d5197bb3957972e4b40af217c0af825b41c4aa35a83aa3a9a4052ac628171cb36dae6465db7f6"
                        "aa934a0cf4023100eb7bb51b5b1169a39daadb337cc5e41c114a076cf3b60fac16b79abaf23c364c8d7f06cd58d1a0"
                        "b342ed780fbbdecb62",
    },
}


def representative(label, ctx):
    """M' of RFC 10073 §3.2 for the message M, the Label and the application context ctx."""
    assert len(ctx) <= 255
    return PREFIX + label.encode() + bytes([len(ctx)]) + ctx + hashlib.sha512(M).digest()


def raw(der):
    """r ‖ s, 48 octets each, of a DER Ecdsa-Sig-Value with short-form lengths."""
    assert der[0] == 0x30 and der[1] == len(der) - 2 and der[2] == 0x02
    lr = der[3]
    r, rest = der[4:4 + lr], der[4 + lr:]
    assert rest[0] == 0x02 and rest[1] == len(rest) - 2
    s = rest[2:]
    return int.from_bytes(r, "big").to_bytes(48, "big") + int.from_bytes(s, "big").to_bytes(48, "big")


def main():
    binary = sys.argv[1]
    checks = []          # (name, request, wanted answer or None for a signature)
    for label, case in CASES.items():
        pk, d = case["pk"], case["d"]
        reps = {"s": representative(label, b""), "sWithContext": representative(label, CTX)}
        assert [len(m) for m in reps.values()] == [130, 201]
        checks.append((f"{label}: public key of d", f"public {d}", pk))
        checks.append((f"{label}: checkkey", f"checkkey {pk}", "valid"))
        for which, message in reps.items():
            other = reps["sWithContext" if which == "s" else "s"]
            der = bytes.fromhex(case[which])
            checks.append((f"{label} {which}: verifyder over M'", f"verifyder {pk} {message.hex()} {der.hex()}", "valid"))
            checks.append((f"{label} {which}: verify of r ‖ s over M'", f"verify {pk} {message.hex()} {raw(der).hex()}", "valid"))
            checks.append((f"{label} {which}: verifyder over the other M'", f"verifyder {pk} {other.hex()} {der.hex()}", "invalid"))
            checks.append((f"{label} {which}: the driver's signature of M'", f"sign {d} {message.hex()}", None))
    assert len(checks) == 2 * (2 + 2 * 4)
    got = driver.answers(binary, [request for _, request, _ in checks])
    failures = []
    follow = []
    for (name, request, want), answer in zip(checks, got):
        if want is None:
            fields = answer.split(" ")
            if len(fields) != 2:
                failures.append((name, "a signature", answer))
                continue
            _, d, message = request.split(" ")
            case = next(c for c in CASES.values() if c["d"] == d)
            follow.append((name + ", verified", f"verifyder {case['pk']} {message} {fields[1]}"))
        elif answer != want:
            failures.append((name, want, answer))
    for (name, request), answer in zip(follow, driver.answers(binary, [r for _, r in follow])):
        if answer != "valid":
            failures.append((name, "valid", answer))
    total = len(checks) + len(follow)
    for name, want, answer in failures[:10]:
        print(f"FAIL {name}\n  want {want}\n  got  {answer}")
    print(f"{total - len(failures)} of {total} checks of RFC 10073's two ECDSA P-384 components passed: public "
          f"keys, the vectors' four signatures over M' of 130 and 201 octets (DER and r ‖ s) and over the other M', "
          f"and the driver's own four signatures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
