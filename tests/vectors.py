"""Readers for the pinned test vectors (SOURCES.md): NIST CAVP's ECC CDH primitive tests for
P-384, and Wycheproof's ECDH tests on secp384r1 with raw points."""

import io
import json
import os
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CAVP = os.path.join(ROOT, "testdata", "cavp", "ecccdhtestvectors.zip")
WYCHEPROOF = os.path.join(ROOT, "testdata", "wycheproof", "ecdh_secp384r1_ecpoint_test.json")


def cavp():
    """The [P-384] section of KAS_ECC_CDH_PrimitiveTest.txt: a list of dicts with the keys
    COUNT, QCAVSx, QCAVSy, dIUT, QIUTx, QIUTy and ZIUT, values as the file gives them (hex)."""
    with zipfile.ZipFile(CAVP) as z:
        text = z.read("KAS_ECC_CDH_PrimitiveTest.txt").decode("ascii")
    section = text[text.index("[P-384]"):]
    section = section[:section.index("[P-521]")]
    vectors, current = [], None
    for line in io.StringIO(section):
        line = line.strip()
        if " = " not in line:
            continue
        key, value = line.split(" = ")
        if key == "COUNT":
            current = {"COUNT": int(value)}
            vectors.append(current)
        else:
            current[key] = value
    assert len(vectors) == 25 and all(len(v) == 7 for v in vectors)
    for v in vectors:
        assert all(len(v[k]) == 96 for k in ("QCAVSx", "QCAVSy", "dIUT", "QIUTx", "QIUTy", "ZIUT"))
    return vectors


def scalar48(hex_integer):
    """A Wycheproof private key, a big-endian integer in hex of any length, as 48 octets."""
    value = int(hex_integer, 16)
    assert value < 2 ** 384
    return value.to_bytes(48, "big").hex()


def wycheproof():
    """Every test of ecdh_secp384r1_ecpoint_test.json, with its private key as 48 octets."""
    with open(WYCHEPROOF) as f:
        suite = json.load(f)
    tests = [dict(t, private48=scalar48(t["private"])) for g in suite["testGroups"] for t in g["tests"]]
    assert len(tests) == suite["numberOfTests"] == 790
    return tests
