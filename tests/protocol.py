"""The p384cli driver's protocol: malformed requests stop it with exit status 2, after
answering every request before them, and nothing else does. Its input is UTF-8 text, and a
line that is not valid UTF-8 is an input error, with exit status 1.

    python3 -I tests/protocol.py bazel-bin/cli/p384cli

Each malformed line is sent between two well-formed ones. Among them: every private key of
the wrong length (0 to 98 hex digits but 96, and 192), a digit that is not hex, a public key
of an odd number of digits or of more than 1024, a field missing or extra, two spaces, a
trailing space, a carriage return, and unknown commands. Lines that are not valid UTF-8 are
sent the same way, and must stop the driver with exit status 1 after one answer; valid UTF-8
that is not ASCII is merely malformed, exit status 2. It also checks that empty lines are
skipped, that the last line needs no newline, that hex digits may be upper case, and that a
public key of 0, 49 or 98 octets is answered `invalid`.

The ECDSA commands `sign D M`, `verify Q M S`, `verifyder Q M S` and `checkkey Q` are sent the
same way. Malformed: every private key of the wrong length for `sign` (as above), each field of
an odd number of digits, with a digit that is not hex, or over its limit (M of 8194 digits, Q
and `verify`'s S of 1026, `verifyder`'s S of 16386), a field missing or extra, two spaces, a trailing space, a leading space, a
carriage return, and unknown commands. Well-formed, with RFC 6979's A.2.6 key: an empty M and
an M of 4096 octets, the limit, each signed as OpenSSL signs it and the signature accepted; an
empty S, an empty Q, an S of 95, 97 or 512 octets for `verify` and of 512 for `verifyder`, and a
Q of 96, 98 or 512 octets for `verify`, `verifyder` and `checkkey`, all answered `invalid`; and
upper-case hex in each command.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
import vectors  # noqa: E402

V = vectors.cavp()[0]
D = V["dIUT"]
Q = "04" + V["QCAVSx"] + V["QCAVSy"]
Z = V["ZIUT"]
GOOD = f"ecdh {D} {Q}"

# RFC 6979's A.2.6 key, x and U, and its SHA-384 signature of "sample", as r ‖ s and as DER
# (r and s both have the top bit set, so each INTEGER is 00 and 48 octets).
_KEY, _SIGNATURES = vectors.ecdsa_rfc6979()
X = _KEY["x"].lower()
U = "04" + _KEY["Ux"].lower() + _KEY["Uy"].lower()
M = b"sample".hex()
RS = _SIGNATURES[0]["r"].lower() + _SIGNATURES[0]["s"].lower()
DER = "3066" + "023100" + RS[:96] + "023100" + RS[96:]
# OpenSSL 3.5.5's deterministic signatures (pyca/cryptography 46.0.5, ec.ECDSA(hashes.SHA384(),
# deterministic_signing=True)) with the key x, of the empty message and of 4096 zero octets,
# as `sign` prints them: r ‖ s, then DER.
SIGN_EMPTY = ("35533bf285d9f75c246b89680ba0cb6681aa491fedd71d90ca46670477cac6967399571259ccf0858d6fd051820f7109"
              "b5bc3402dd257b8fffd2599cf966d4a9bc4d947a030a52b193a9347f3ba6bae8fc2fa1e168e5e7d698d91a927df6baa2 "
              "3065023035533bf285d9f75c246b89680ba0cb6681aa491fedd71d90ca46670477cac6967399571259ccf0858d6fd051"
              "820f7109023100b5bc3402dd257b8fffd2599cf966d4a9bc4d947a030a52b193a9347f3ba6bae8fc2fa1e168e5e7d698"
              "d91a927df6baa2")
SIGN_ZEROS = ("4eed7db40334ff21f82db27358b6f068480277ecbd44e37a1c6a1e4008ad2518852090f40d6e699c3c8533940c39831f"
              "49491234a71b11b226cd5b8139679548a2c3868914ba3284a573e6b063faa279fa5bc8ec0b5a8799bdfda39f91de401a "
              "306402304eed7db40334ff21f82db27358b6f068480277ecbd44e37a1c6a1e4008ad2518852090f40d6e699c3c853394"
              "0c39831f023049491234a71b11b226cd5b8139679548a2c3868914ba3284a573e6b063faa279fa5bc8ec0b5a8799bdfd"
              "a39f91de401a")


def malformed_lines():
    lines = []
    for n in list(range(0, 96)) + [97, 98, 192]:
        bad = (D * 3)[:n]
        lines += [f"public {bad}", f"ecdh {bad} {Q}"]
    not_hex = D[:10] + "g" + D[11:]
    lines += [f"public {not_hex}", f"ecdh {not_hex} {Q}", f"ecdh {D} {Q[:10]}x{Q[11:]}", f"public 0x{D[2:]}"]
    lines += [f"ecdh {D} {Q[:-1]}", f"ecdh {D} {Q}0", f"ecdh {D} {'00' * 512}0", f"ecdh {D} {'00' * 513}"]
    lines += [f"ecdh {D}", f"ecdh {D} {Q} {Q}", "public", f"public {D} {D}", "ecdh"]
    lines += [f"ecdh  {D} {Q}", f"ecdh {D}  {Q}", f"ecdh {D} {Q} ", f" ecdh {D} {Q}", f"public {D}\r",
              f"ECDH {D} {Q}", f"Public {D}", f"x25519 {D} {Q}", "x", " "]
    return lines + ecdsa_malformed_lines()


def ecdsa_malformed_lines():
    lines = [f"sign {(X * 3)[:n]} {M}" for n in list(range(0, 96)) + [97, 98, 192]]
    good = {"sign": [X, M], "verify": [U, M, RS], "verifyder": [U, M, DER], "checkkey": [U]}
    limits = {X: None, M: 8194, U: 1026, RS: 1026, DER: 16386}
    for command, fields in good.items():
        for i, value in enumerate(fields):
            spoiled = [value[:-1], value[:10] + "g" + value[11:], value[:10] + "x" + value[11:]]
            if limits[value]:
                spoiled.append("0" * limits[value])
            for bad in spoiled:
                lines.append(" ".join([command] + fields[:i] + [bad] + fields[i + 1:]))
        line = " ".join([command] + fields)
        lines += [line + " " + fields[-1], " ".join([command] + fields[:-1]), command, line + " ", " " + line,
                  line.replace(" ", "  ", 1), line + "\r", line.upper(), line[0].upper() + line[1:]]
    lines += [f"verify {U}  {M} {RS}", f"ecdsa {X} {M}", f"verify-der {U} {M} {DER}", f"checkKey {U}"]
    return list(dict.fromkeys(lines))      # without the two made twice: `checkkey` alone, and D of 95 digits


def ecdsa_edge_cases():
    """Well-formed ECDSA requests at the edges, with the answers wanted."""
    return [
        (f"sign {X} ", SIGN_EMPTY),
        (f"verify {U}  {SIGN_EMPTY[:192]}", "valid"),
        (f"verifyder {U}  {SIGN_EMPTY[193:]}", "valid"),
        (f"sign {X} {'00' * 4096}", SIGN_ZEROS),
        (f"verify {U} {'00' * 4096} {SIGN_ZEROS[:192]}", "valid"),
        (f"verify {U} {M} ", "invalid"),
        (f"verifyder {U} {M} ", "invalid"),
        (f"verify  {M} {RS}", "invalid"),
        (f"verifyder  {M} {DER}", "invalid"),
        ("checkkey ", "invalid"),
        (f"verify {U} {M} {RS[:-2]}", "invalid"),
        (f"verify {U} {M} {RS}00", "invalid"),
        (f"verify {U} {M} {'00' * 512}", "invalid"),
        (f"verifyder {U} {M} {'00' * 512}", "invalid"),
        (f"verify {U[:-2]} {M} {RS}", "invalid"),
        (f"verify {U}00 {M} {RS}", "invalid"),
        (f"verify {'00' * 512} {M} {RS}", "invalid"),
        (f"verifyder {U[:-2]} {M} {DER}", "invalid"),
        (f"verifyder {U}00 {M} {DER}", "invalid"),
        (f"verifyder {'00' * 512} {M} {DER}", "invalid"),
        (f"checkkey {U[:-2]}", "invalid"),
        (f"checkkey {U}00", "invalid"),
        (f"checkkey {'00' * 512}", "invalid"),
        (f"sign {X.upper()} {M.upper()}", f"{RS} {DER}"),
        (f"verify {U.upper()} {M.upper()} {RS.upper()}", "valid"),
        (f"verifyder {U.upper()} {M.upper()} {DER.upper()}", "valid"),
        (f"checkkey {U.upper()}", "valid"),
    ]


def not_utf8_lines():
    """Lines that are not valid UTF-8: a stray continuation byte, 0xff, a truncated sequence,
    an overlong encoding, and a surrogate."""
    good = GOOD.encode()
    return [good[:20] + b"\xff" + good[21:], good[:20] + b"\x80" + good[21:], b"public \xc3",
            b"\xc0\xaf", b"ecdh \xed\xa0\x80"]


def main():
    binary = sys.argv[1]
    failures = []
    bad = malformed_lines()
    for line in bad:
        status, out = driver.run(binary, [GOOD, line, GOOD])
        if status != 2 or out != [Z]:
            failures.append((repr(line[:80]), "exit 2 after one answer", f"exit {status}, answers {out}"))
    for line in not_utf8_lines():
        status, out = driver.run_bytes(binary, GOOD.encode() + b"\n" + line + b"\n" + GOOD.encode() + b"\n")
        if status != 1 or out != [Z]:
            failures.append((repr(line), "exit 1 after one answer", f"exit {status}, answers {out}"))
    # 94 hex digits and an é: 96 bytes, but not 96 hex digits.
    status, out = driver.run_bytes(binary, f"{GOOD}\npublic {D[:94]}é\n{GOOD}\n".encode("utf-8"))
    if status != 2 or out != [Z]:
        failures.append(("UTF-8 that is not ASCII", "exit 2 after one answer", f"exit {status}, {out}"))
    # Well-formed edge cases.
    status, out = driver.run(binary, ["", GOOD, "", "", f"ecdh {D.upper()} {Q.upper()}"])
    if status != 0 or out != [Z, Z]:
        failures.append(("empty lines and upper-case hex", "exit 0, two answers", f"exit {status}, {out}"))
    proc = subprocess.run([binary], input=GOOD, capture_output=True, text=True)
    if proc.returncode != 0 or proc.stdout != Z + "\n":
        failures.append(("no final newline", "exit 0 and one answer", f"exit {proc.returncode}, {proc.stdout!r}"))
    lengths = [f"ecdh {D} ", f"ecdh {D} {Q[:98]}", f"ecdh {D} {Q}00", f"ecdh {D} {'00' * 512}"]
    status, out = driver.run(binary, lengths)
    if status != 0 or out != ["invalid"] * len(lengths):
        failures.append(("public keys of 0, 49, 98 and 512 octets", "exit 0, invalid each", f"exit {status}, {out}"))
    status, out = driver.run(binary, [])
    if status != 0 or out != []:
        failures.append(("empty input", "exit 0", f"exit {status}, {out}"))
    edges = ecdsa_edge_cases()
    assert len(ecdsa_malformed_lines()) == 172 and len(edges) == 27
    status, out = driver.run(binary, [line for line, _ in edges])
    if status != 0 or len(out) != len(edges):
        failures.append(("well-formed ECDSA requests", f"exit 0, {len(edges)} answers", f"exit {status}, {out}"))
    else:
        failures += [(repr(line[:80]), want, g) for (line, want), g in zip(edges, out) if g != want]
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    print(f"{len(bad) + 1} malformed requests each stopped the driver with exit status 2; "
          f"{len(not_utf8_lines())} lines that are not UTF-8 each stopped it with exit status 1; "
          f"4 well-formed edge cases; {len(ecdsa_edge_cases())} well-formed ECDSA requests at the edges; "
          f"{len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
