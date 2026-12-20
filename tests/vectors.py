"""Readers for the pinned test vectors (SOURCES.md): NIST CAVP's ECC CDH primitive tests for
P-384, Wycheproof's ECDH tests on secp384r1 with raw points and its ECDSA tests on secp384r1
with SHA-384, NIST ACVP's ECDSA tests for P-384 with SHA2-384, and RFC 6979's P-384 example
with SHA-384. Each reader asserts the size of what it returns."""

import collections
import io
import json
import os
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CAVP = os.path.join(ROOT, "testdata", "cavp", "ecccdhtestvectors.zip")
WYCHEPROOF = os.path.join(ROOT, "testdata", "wycheproof", "ecdh_secp384r1_ecpoint_test.json")
WYCHEPROOF_DER = os.path.join(ROOT, "testdata", "wycheproof", "ecdsa_secp384r1_sha384_test.json")
WYCHEPROOF_P1363 = os.path.join(ROOT, "testdata", "wycheproof", "ecdsa_secp384r1_sha384_p1363_test.json")
ACVP = os.path.join(ROOT, "testdata", "acvp")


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


def ecdsa_rfc6979():
    """RFC 6979 (T. Pornin, "Deterministic Usage of the Digital Signature Algorithm (DSA) and
    Elliptic Curve Digital Signature Algorithm (ECDSA)", August 2013), Appendix A.2.6, "ECDSA,
    384 Bits (Prime Field)": the private key x, the public key (Ux, Uy), and, with SHA-384, the
    k, r and s of the messages "sample" and "test". Typed in from the RFC, in its upper-case
    hex; each value is 96 digits."""
    key = {
        "x": "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8"
             "96D5724E4C70A825F872C9EA60D2EDF5",
        "Ux": "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64"
              "DEF8F0EA9055866064A254515480BC13",
        "Uy": "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1"
              "288B231C3AE0D4FE7344FD2533264720",
    }
    signatures = [
        {"message": "sample",
         "k": "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA"
              "2907E3E83BA95368623B8C4686915CF9",
         "r": "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
              "81A648152E44ACF96E36DD1E80FABE46",
         "s": "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F"
              "A329C145786E679E7B82C71A38628AC8"},
        {"message": "test",
         "k": "015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092AD"
              "A71F4A459BC0DA98ADB95837DB8312EA",
         "r": "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB"
              "0542A7F0812998DA8F1DD3CA3CF023DB",
         "s": "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0"
              "6A739F040649A667BF3B828246BAA5A5"},
    ]
    assert len(key) == 3 and len(signatures) == 2
    assert all(len(v) == 96 for v in key.values())
    assert all(len(sig[f]) == 96 for sig in signatures for f in "krs")
    return key, signatures


def _wycheproof_ecdsa(path, kind):
    """Every test of a Wycheproof ECDSA file on secp384r1 with SHA-384, with its group's public
    key as a 97-octet uncompressed point ("public")."""
    with open(path) as f:
        suite = json.load(f)
    assert suite["algorithm"] == "ECDSA"
    tests = []
    for g in suite["testGroups"]:
        assert g["type"] == kind and g["sha"] == "SHA-384" and g["publicKey"]["curve"] == "secp384r1"
        assert len(g["publicKey"]["uncompressed"]) == 194 and g["publicKey"]["uncompressed"][:2] == "04"
        tests += [dict(t, public=g["publicKey"]["uncompressed"]) for t in g["tests"]]
    assert len(tests) == suite["numberOfTests"]
    return tests


def ecdsa_wycheproof_der():
    """Every test of ecdsa_secp384r1_sha384_test.json, whose signatures are ASN.1 encoded: 504
    tests, 194 valid and 310 invalid, none acceptable."""
    tests = _wycheproof_ecdsa(WYCHEPROOF_DER, "EcdsaVerify")
    results = collections.Counter(t["result"] for t in tests)
    assert len(tests) == 504 and results == {"valid": 194, "invalid": 310}
    return tests


def ecdsa_wycheproof_p1363():
    """Every test of ecdsa_secp384r1_sha384_p1363_test.json, whose signatures are r ‖ s
    (IEEE P1363): 280 tests, 193 valid and 87 invalid, none acceptable."""
    tests = _wycheproof_ecdsa(WYCHEPROOF_P1363, "EcdsaP1363Verify")
    results = collections.Counter(t["result"] for t in tests)
    assert len(tests) == 280 and results == {"valid": 193, "invalid": 87}
    return tests


def _acvp(name):
    """The groups of an ACVP vector set, as (prompt, expectedResults, internalProjection), with
    the same groups and tests in the three files, in the same order."""
    files = []
    for part in ("prompt", "expectedResults", "internalProjection"):
        with open(os.path.join(ACVP, f"{name}-{part}.json")) as f:
            files.append(json.load(f)["testGroups"])
    prompt, expected, internal = files
    for groups in (expected, internal):
        assert [g["tgId"] for g in groups] == [g["tgId"] for g in prompt]
        for a, b in zip(groups, prompt):
            assert [t["tcId"] for t in a["tests"]] == [t["tcId"] for t in b["tests"]]
    return list(zip(prompt, expected, internal))


def _p384_sha384(group):
    """A group for P-384 with SHA2-384, and not of SP 800-106's randomized hashing, which
    signs a message randomized by the signer (the groups with "conformance": "SP800-106")."""
    return group["curve"] == "P-384" and group["hashAlg"] == "SHA2-384" and "conformance" not in group


def acvp_detsiggen():
    """DetECDSA-SigGen-FIPS186-5, deterministic signature generation, the tests for P-384 with
    SHA2-384: 11 tests, in two groups (10 tests, and 1 whose d has only 94 bits). Each is a dict
    with tgId, tcId, the group's key d (from internalProjection; the prompt leaves it out) and
    qx, qy (from expectedResults), message (from the prompt), k (from internalProjection), and
    r and s (from expectedResults), all hex as the files give them."""
    tests = []
    for prompt, expected, internal in _acvp("DetECDSA-SigGen-FIPS186-5"):
        assert prompt["testType"] == "AFT" and prompt["componentTest"] is False
        if not _p384_sha384(prompt):
            continue
        assert internal["qx"] == expected["qx"] and internal["qy"] == expected["qy"]
        for p, e, i in zip(prompt["tests"], expected["tests"], internal["tests"]):
            assert p["message"] == i["message"] and (e["r"], e["s"]) == (i["r"], i["s"]) and not i["deferred"]
            tests.append({"tgId": prompt["tgId"], "tcId": p["tcId"], "d": internal["d"], "qx": expected["qx"],
                          "qy": expected["qy"], "message": p["message"], "k": i["k"], "r": e["r"], "s": e["s"]})
    assert len(tests) == 11 and collections.Counter(t["tgId"] for t in tests) == {23: 10, 143: 1}
    assert int(next(t["d"] for t in tests if t["tgId"] == 143), 16).bit_length() == 94
    return tests


def acvp_sigver():
    """ECDSA-SigVer-1.0, the tests for P-384 with SHA2-384 (ECDSA-SigVer-FIPS186-5 has none
    with SHA2-384): 7 tests, 1 passed and 6 failed. Each is a dict with tcId, message, qx, qy,
    r and s (from the prompt), testPassed (from expectedResults) and reason (from
    internalProjection: "none", or how the signature was spoiled)."""
    tests = []
    for prompt, expected, internal in _acvp("ECDSA-SigVer-1.0"):
        if not _p384_sha384(prompt):
            continue
        assert prompt["testType"] == "AFT"
        for p, e, i in zip(prompt["tests"], expected["tests"], internal["tests"]):
            assert all(p[f] == i[f] for f in ("message", "qx", "qy", "r", "s"))
            assert e["testPassed"] == i["testPassed"] and e["testPassed"] == (i["reason"] == "none")
            tests.append(dict(p, testPassed=e["testPassed"], reason=i["reason"]))
    assert len(tests) == 7 and collections.Counter(t["testPassed"] for t in tests) == {True: 1, False: 6}
    assert sorted(t["reason"] for t in tests) == ["modify key", "modify message", "modify r", "modify s",
                                                  "none", "zero r", "zero s"]
    return tests


def acvp_keyver():
    """ECDSA-KeyVer-FIPS186-5, the tests for P-384: 3 tests, 1 passed and 2 failed. Each is a
    dict with tcId, qx and qy (from the prompt), testPassed (from expectedResults) and reason
    (from internalProjection)."""
    tests = []
    for prompt, expected, internal in _acvp("ECDSA-KeyVer-FIPS186-5"):
        if prompt["curve"] != "P-384":
            continue
        assert prompt["testType"] == "AFT"
        for p, e, i in zip(prompt["tests"], expected["tests"], internal["tests"]):
            assert (p["qx"], p["qy"]) == (i["qx"], i["qy"]) and e["testPassed"] == i["testPassed"]
            tests.append(dict(p, testPassed=e["testPassed"], reason=i["reason"]))
    assert len(tests) == 3 and collections.Counter(t["testPassed"] for t in tests) == {True: 1, False: 2}
    assert sorted(t["reason"] for t in tests) == ["none", "point not on curve", "x or y out of range"]
    return tests


def acvp_keygen():
    """ECDSA-KeyGen-FIPS186-5, the tests for P-384: 6 tests, 3 for each of its two ways of
    making d ("testing candidates" and "extra bits"). Each is a dict with tcId, d, qx and qy,
    from expectedResults."""
    tests = []
    for prompt, expected, internal in _acvp("ECDSA-KeyGen-FIPS186-5"):
        if prompt["curve"] != "P-384":
            continue
        assert prompt["testType"] == "AFT"
        for e, i in zip(expected["tests"], internal["tests"]):
            assert all(e[f] == i[f] for f in ("d", "qx", "qy"))
            tests.append({"tcId": e["tcId"], "mode": prompt["secretGenerationMode"],
                          "d": e["d"], "qx": e["qx"], "qy": e["qy"]})
    assert len(tests) == 6
    assert collections.Counter(t["mode"] for t in tests) == {"testing candidates": 3, "extra bits": 3}
    return tests
