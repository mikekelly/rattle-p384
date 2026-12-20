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
    return lines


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
    for n, w, g in failures[:10]:
        print(f"FAIL {n}\n  want {w}\n  got  {g}")
    print(f"{len(bad) + 1} malformed requests each stopped the driver with exit status 2; "
          f"{len(not_utf8_lines())} lines that are not UTF-8 each stopped it with exit status 1; "
          f"4 well-formed edge cases; {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
