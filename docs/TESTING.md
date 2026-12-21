# The tests, the driver and the planted bugs

How to run the tests is in [REPRODUCING.md](REPRODUCING.md). What they are evidence for, and
what is proved instead, is in [CLAIMS.md](CLAIMS.md).

## The tests

All run on the verified driver, `bazel-bin/cli/p384cli`, and all pass.

- `tests/cavp.py`: NIST CAVP's ECC CDH primitive tests, all 25 P-384 vectors: the public key of
  dIUT is QIUT, and the shared secret of dIUT and QCAVS is ZIUT. 50 requests.
- `tests/wycheproof.py`: every test of Wycheproof's `ecdh_secp384r1_ecpoint_test.json` (790:
  771 valid, 18 invalid, 1 acceptable), each with the outcome that Wycheproof expects. The 16
  points off the curve (7 with a coordinate of p or more) are rejected by `ecdh`; the empty
  public key, the compressed point off the curve and the compressed point that Wycheproof marks
  acceptable are answered `invalid` by the driver, since they are not 97 octets (see "The
  driver" below). Private keys, Wycheproof's big-endian integers of up to 49 octets, are given
  as 48 octets; all are below 2^384.
- `tests/validation.py`: what those two leave out. CAVP's first vector with each of the 256
  first octets: 04 gives the shared secret, and the other 255 are rejected (every Wycheproof
  point of 97 octets starts with 04). Wycheproof tcId 585, the point with y = 1, is accepted,
  and rejected with y written as p + 1, which is 1 modulo p (every Wycheproof point with a
  coordinate of p or more is off the curve even reduced modulo p). 258 requests.
- `tests/openssl.py`: interoperability with OpenSSL 3.5.5 through pyca/cryptography 46, on
  random keys from Python's `random` (seeded): both public keys and the shared secret both ways,
  and OpenSSL's exchange with the driver's public keys; per round also a random point off the
  curve and one with x ≥ p, both rejected by both; the scalars 1, 2 and n − 1 accepted and 0, n,
  n + 1 and 2^384 − 1 rejected; the two points with x = 0 accepted, and the same point with x
  written as p rejected. 50 rounds: 417 checks, all agree (and 1,617 with 200 rounds).
- `tests/protocol.py`: the driver's protocol. 394 malformed requests (every private key of the
  wrong length, 0 to 98 hex digits and 192, digits that are not hex, public keys of an odd
  number of digits or more than 1024, missing and extra fields, two spaces, a trailing space, a
  carriage return, unknown commands; and 172 for the ECDSA commands: wrong field counts, odd or
  non-hex digits, messages over 8192 digits, keys and raw signatures over 1024, DER signatures
  over 16384) each stop the
  driver with exit status 2 after it has answered the request before; 5 lines that are not
  valid UTF-8 each stop it with status 1; empty lines, upper-case hex and a missing final
  newline are accepted; public keys of 0, 49, 98 and 512 octets are answered `invalid`; and
  27 well-formed ECDSA requests at the edges (the empty message and one of 4,096 octets,
  signed as OpenSSL signs them; empty and short signatures, keys of the wrong length) are
  answered as the protocol says.

### ECDSA

- `tests/ecdsa_rfc6979.py`: RFC 6979 A.2.6's P-384 key and its SHA-384 signatures of "sample"
  and "test": the public key; each signature as r ‖ s and as DER (against an independent DER
  encoder); both verified; each rejected for the other message; and the RFC's k, whose kG has
  x mod n = r. 12 checks.
- `tests/ecdsa_wycheproof.py`: every test of Wycheproof's `ecdsa_secp384r1_sha384_test.json`
  (504: 194 valid, 310 invalid) through `verifyder`, and of its `_p1363` variant (280: 193
  valid, 87 invalid) through `verify`, each with Wycheproof's outcome. Neither file has an
  "acceptable" test at the pinned commit; the 7 BER encodings and the INTEGER without its
  leading zero are invalid there, and rejected by the strict decoder, as are three DER
  signatures of over 4,000 octets; 19 P1363 signatures that are not 96 octets are answered
  `invalid` by the driver for their length. 784 checks.
- `tests/ecdsa_acvp.py`: NIST ACVP's DetECDSA-SigGen-FIPS186-5 for P-384 with SHA2-384 (11
  signatures, r and s exact, and each group's public key), ECDSA-SigVer-1.0 (7: 1 passed, 6
  failed; FIPS 186-5's SigVer set has no SHA2-384), ECDSA-KeyVer-FIPS186-5 (3) and
  ECDSA-KeyGen-FIPS186-5 (6, the public key of each d). Test groups that use SP 800-106's
  randomized hashing (`conformance: SP800-106`) are excluded; the counts are of ordinary
  hashing. 38 checks.
- `tests/composite.py`: the ECDSA P-384 components of RFC 10073 Appendix E's vectors for
  MLDSA65- and MLDSA87-ECDSA-P384-SHA512 (quoted with attribution, not vendored): each public
  key is `public` of its d and passes `checkkey`; each of the four signatures, over M′ of 130
  octets (empty context) and 201 (the vector's context), verifies in DER and as r ‖ s and is
  rejected over the other M′; and the driver's own signature of each M′ verifies. 24 checks.
- `tests/ecdsa_openssl.py`: interoperability with OpenSSL 3.5.5 through pyca/cryptography 46,
  on seeded random keys and messages of 0 to 4,096 octets: the signature equals OpenSSL's
  deterministic ECDSA (`deterministic_signing=True`, RFC 6979) as DER and as r ‖ s, and
  OpenSSL verifies it; the driver verifies OpenSSL's randomized signatures, as DER and r ‖ s;
  r or s replaced by 0, n, n + 1, 2^384 − 1, r + n or s + n, a flipped message bit and a wrong
  key are rejected by both; (r, n − s) is accepted by both; the keys 1, 2 and n − 1 sign as
  OpenSSL signs, and 0, n, n + 1 and 2^384 − 1 are refused; `checkkey` agrees with OpenSSL on
  points off the curve, the points with x = 0, x written as p, y written as p + 1, and the
  seven bad first octets (which OpenSSL rejects too). 726 checks with 22 rounds (seed 1), 1,622 with 50 (seed 7).

## The driver

The driver, `cli/p384cli`, reads one request per line and answers each with one line: `public D` prints
the public key or `invalid`; `ecdh D Q` prints the shared secret or `invalid`; `sign D M`
prints r ‖ s, a space and the DER encoding, or `invalid`; `verify Q M S` (S as r ‖ s),
`verifyder Q M S` (S in DER) and `checkkey Q` print `valid` or `invalid`. D must be exactly
96 hex digits, or the request is malformed (exit status 2). Q may be any even number of hex
digits up to 1024: a Q that is not 97 octets is answered `invalid` without a call, because a
TLS implementation rejects a share of the wrong length and the Wycheproof tests need such
points as inputs. M may be any even number of hex digits up to 8192; `verify`'s S up to 1024,
an S that is not 96 octets being answered `invalid` without a call; and `verifyder`'s S up to
16384. A field of an odd number of digits, or over its limit, is malformed.

## Planted bugs

`tools/plant.py` holds the planted bugs as patches and reruns them, each in a disposable copy:
`python3 -I tools/plant.py list` lists them, `code DIR` builds each bug in the code (and in the
code's specification) with proofs by Bazel in a copy of HEAD (`bazel build //p384 //p384/kats
//p384spec/kats`), and `lemmas DIR` checks each bug that the curve laws' lemmas must refuse by
AnTT, the checker of Rattle's build, in a copy of the twin, the code's specification and the
lemma files laid out under the build's module names (with `RattleGenerated.Prelude` replaced by
a stub that defines its `⊤` as `Unit`, as the Prelude does). It prints one JSON line per bug,
with the declarations that the refusal names.

The bugs in the code, first planted by hand at fb8bf19 and built with proofs and then, by a
temporary `proved = False` target, without them and tested (the third column is from then;
`tools/plant.py` does not rebuild without proofs). The last column is the rerun on the code of
6e61b7e, each refused, the build exiting 1:

| Bug (`tools/plant.py` name) | Proof build | Tests without proofs | Rerun: refused by |
|---|---|---|---|
| Montgomery constant −p⁻¹ mod 2^64 as `0x100000003` in a round of `fiat::mul` (`mont-constant`) | fails (`mul_round`: the low word no longer clears) | fail: 0 of 50 CAVP, 19 of 790 Wycheproof | `fiat-mul_round0-returns` (`p384/proofs/Fiat.antt`) |
| A wrong curve constant: one word of b (`B_MONT`) changed by 1 (`b-word`) | fails (`curve::add`) | fail: 0 of 50 CAVP | `curve-add`, `curve-double`, `ecdh-on_curve` |
| A dropped reduction: `fiat::add` without its conditional subtraction of p (`add-no-reduce`) | fails (`fiat::add`) | fail: 0 of 50 CAVP | `fiat-add` |
| A swapped formula term: X3 = p1 − p4 for p4 − p1 in `curve::add` (`add-swap`) | fails (`curve::add`) | fail: 0 of 50 CAVP | `curve-add` |
| The on-curve check skipped in `decode_point` (`no-on-curve`) | fails (`decode_point`) | CAVP passes; fail: 784 of 790 Wycheproof, 364 of 414 OpenSSL checks | `ecdh-decode_point` |
| The check x < p dropped in `decode_point` (`no-x-range`) | fails (`decode_point`) | fail only the OpenSSL test's x = p point (416 of 417), added for this bug | `ecdh-decode_point` |
| An off-by-one in the window: the digit read one bit too high (`digit-shift`) | fails (`var_digit`) | fail: 0 of 50 CAVP | `scalar-var_digit-returns` (`p384/proofs/Scalar.antt`) |
| One squaring too few in the inversion chain (93 for 94) (`invert-chain`) | fails (`invert`) | fail: 0 of 50 CAVP | `field-invert-prove-13` (`p384/proofs/Field.antt`) |
| The table's odd entry from t[j − 1] for t[j − 2] (`table-entry`) | fails (`scalar_mul`) | fail: 0 of 50 CAVP | `scalar-scalar_mul-loop-j-preserved` (`p384/proofs/Window.antt`) |

`tools/plant.py` also reruns, in the same copy: RFC 6979 step f's separator 0x00 for 0x01 in
`signing.rt` (`drbg-separator`), refused by `signing-drbg`; s's range unchecked in `verify`, r
checked twice in its place (`no-s-range`), refused by `verifying-verify` and three of its
answers in `p384/proofs/Verifying.antt`; and the code's specification's `rcb_add` with
X3 = p1 − p4, the code unchanged (`rcb-spec-swap`), refused by six identities of
`p384/lemmas/RcbIds.antt` (`chord-x`, `twice-x`, `opposite-x`, `inf-inf-x`, `inf-add-x`,
`add-inf-x`), so neither the code's proof nor `RcbLaws` lets the specification drift.

The bugs that the curve laws' lemmas refuse (`tools/plant.py lemmas`, on the lemmas of fb9f48c;
AnTT exits 1 for each and names these declarations):

| Bug (`tools/plant.py` name) | Refused by |
|---|---|
| p's certificate with a wrong prime factor of p − 1 (`p-cert-factor`) | `p-prime` |
| n's certificate with a wrong prime factor of n − 1 (`n-cert-factor`) | `n-prime` |
| Pocklington's check without F² > N (`pocklington-size`) | `pocklington` |
| The twin's b with its last digit changed (`twin-b`) | over 40 declarations: `xp-coprime` (no-root's certificate), `tangent-closed`, `base-good`, `base-point`, 19 of RcbIds.antt's identities and AssocIds.antt's |
| The twin's chord without its − x2 (`twin-chord`) | `chord-is`, `window-nG` |
| The twin's tangent with 3 x1 for 2 x1 (`twin-tangent`) | `tangent-is`, `window-nG` |
| The twin's inverse as x^(p − 3) (`twin-finv`) | `finv-inv`, `window-nG` |
| The twin's n with its last digit changed (`twin-n`) | `n-prime`, `window-nG` |
| `rcb_add` with X3 = p1 − p4 (`rcb-add`) | `chord-x`, `twice-x`, `opposite-x`, `inf-inf-x`, `inf-add-x`, `add-inf-x`, and associativity's `L-split-0` to `R-split-2` |
| `rcb_double` with Z3 = p4 + p3 (`rcb-double`) | `double-x`, `double-y`, `double-z`, `double-inf-z` |
| The product modulo the cubic with x⁴ ≡ 2x² − b x (`qmul`) | `qmul-root`, `xp-coprime` |
| The normaliser reading x − y as x + y (`ring-sub`) | `norm-sound` |
| The reducing normaliser lowering y's exponent by 1 for y² → x³ + a x + b (`ringcurve-lower`) | `mev-low` |
| One coefficient of associativity's identity off by one (`assoc-coefficient`) | `L-split-0` and the bilinear forms that use it (`dx-0-0-zero` and the others) |

Four bugs planted in the twin (b, the chord, the tangent, the table) each failed its KATs
([docs/SPEC-REVIEW.md](SPEC-REVIEW.md)).

For ECDSA, each of these was planted, built with proofs, refused, and undone:

| Where | Bugs | Refused by |
|---|---|---|
| `signing.rt` | step f's separator 0x00 for 0x01; r·d dropped; r·d replaced by d; the retry's V from V for V1; s written into r's half; bits2octets without reduction mod n; r from y for x; the retry's V under the old K | the proofs of `signing.rt` (each) |
| `verifying.rt` | u2 = e·w; s's range unchecked; x compared with r unreduced; `verify_der` true when decoding fails; `public_key_valid` negated; e unreduced | the proofs of `verifying.rt` (each) |
| `der.rt` | trailing octets accepted; the tag unchecked; a leading 00 where none is needed; 0x80's test as `>`; a 49-octet INTEGER's first octet unchecked | the proofs of `der.rt` (each) |
| `fiatn.rt` | a wrong −n⁻¹ mod 2^64; a wrong word of n − 2, of a mask in `sub`, of R² mod n; a seventh word of 1 in `reduce_once`; `ONE_MONT` in `from_montgomery`; the accumulator for x in `invert`; 383 turns for 384 | the proofs of `fiatn.rt` (each) |
| the ECDSA twin | step f with 0x00; s = k⁻¹ (e − r d); acceptance when x_R mod n ≠ r; DER without the leading 00 | its KATs, and the code's specification's |
| the code's specification | kG from (Gy, Gx); u1 and u2 swapped in u1 G + u2 Q | its KATs |

Three were also built without proofs, by a temporary `proved = False` on the driver, and
tested: step f's separator 0x00 for 0x01 in `signing.rt` failed 2 of 12 RFC 6979 checks, 11
of 22 ACVP DetECDSA-SigGen checks and 25 of 726 OpenSSL checks; s's range unchecked in
`verifying.rt` failed 2 of 784 Wycheproof tests; the SEQUENCE's tag
unchecked in `der.rt`'s comparison failed 5 of 784 Wycheproof tests. The proofs refuse all
three.
