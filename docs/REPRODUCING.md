# Building, testing and reproducing

## Rattle's compiler

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
(an x86-64 Linux host with AVX2, rustup, GCC and GNU tools). In `../rattle/rattle`:

```sh
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
```

It takes hours. Its build is reproducible, so `../rattle/rattle/build/rattle` should have SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

## Build and test

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //...      # exit 0: every proof and KAT checks, and the driver has its verdict
python3 -I tests/cavp.py bazel-bin/cli/p384cli
python3 -I tests/wycheproof.py bazel-bin/cli/p384cli
python3 -I tests/openssl.py bazel-bin/cli/p384cli 50 1     # rounds, seed; needs pyca/cryptography
python3 -I tests/protocol.py bazel-bin/cli/p384cli
python3 -I tests/validation.py bazel-bin/cli/p384cli
python3 -I tests/ecdsa_rfc6979.py bazel-bin/cli/p384cli
python3 -I tests/ecdsa_wycheproof.py bazel-bin/cli/p384cli
python3 -I tests/ecdsa_acvp.py bazel-bin/cli/p384cli
python3 -I tests/composite.py bazel-bin/cli/p384cli
python3 -I tests/ecdsa_openssl.py bazel-bin/cli/p384cli 22 1   # rounds, seed
python3 -I tools/check_port.py                              # the port's statements against its sources
python3 -I tools/primality.py --check                       # Primality.antt is the certificates it writes
python3 -I tools/curve_identities.py --check                # CurveIds.antt and RcbIds.antt likewise
python3 -I tools/curve_laws_check.py 2000 7                 # rounds, seed: the curve laws, numerically
python3 -I tools/assoc_identities.py --check                # AssocIds.antt likewise
python3 -I tools/assoc_identity.py                          # associativity's whole identity, and its size
python3 -I tools/plant.py list                              # the planted bugs (TESTING.md)
```

`bazel build //...` exits 0 when every proof and KAT checks and the driver has its verdict;
a proof that fails stops the build. Each test prints its counts and exits 0 when all its
checks pass. The tests, and what each counts, are in [TESTING.md](TESTING.md).

## Times and hashes

From a clean output tree, in a new checkout, `bazel build //...` took 3 min 58 s on 8 cores
(`--jobs=8`), most of it checking the proofs of
Rattle's standard library; it checks rattle-sha2's proofs and every proof and KAT here. The
driver it built, `bazel-bin/cli/p384cli`, has SHA-256
`971d4db1c4269218b78804135615796f74a0fdd01d6e6f2e409b302d1354974f`, the same as in the
checkout where the tests ran. That was with rattle-sha2 at c8a2f372bf1d; with it pinned at
917a2f28aa20, as now, the driver has SHA-256
`81b1d4de1bee882624a36a363bf3305bdede30486f291858cd49a5693811a4ce`, and every test above
passes with the same counts. Before ECDSA, after an edit to the twin, which
rechecks every crate here, it took 38 s: 35 s for the twin's 843 KATs, and, beside them, 17 s
for `p384`'s contracts and theorem, 6 s for the 842 KATs of the code's specification (7 s for
the 859 there are now), 8 s for the driver's theorem and verdict, and 2 s for the twin itself.

Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`, which
`.bazelrc` imports if it exists. To regenerate the KATs, run `python3 -I tools/antt_kats.py`;
the primality certificates, `python3 -I tools/primality.py`; the curve identities,
`python3 -I tools/curve_identities.py`. The scripts check what they write with Python's
integers, and AnTT checks it again in the build; none of them is trusted.

With the curve laws (rattle-sha2 at 917a2f28aa20), `bazel build //...` after an edit to the
twin's lemmas rechecks every crate here; the new lemma files themselves check in seconds (the
whole of `p384spec/lemmas` and `p384/lemmas` but SignTwin, VerifyTwin and Affine, about 570
declarations, in about 5 s of AnTT's time from an empty cache, most of it AssocIds.antt's 36
bilinear forms, the largest 33.5 million kernel steps). The driver's SHA-256 is still
`81b1d4de1bee882624a36a363bf3305bdede30486f291858cd49a5693811a4ce`: the lemmas and the new
`affine` clauses change no code.

## Layout

| Path | Contents |
|---|---|
| `p384spec/specs/P384.antt` | The twin, which the contracts cite: P-384 and ECDH from SP 800-186, SP 800-56A and SEC 1 |
| `p384spec/specs/Ecdsa.antt`, `ModN.antt` | The ECDSA twin, from FIPS 186-5, RFC 6979 and RFC 3279, on rattle-sha2's SHA-384 and HMAC twin; and arithmetic modulo n |
| `p384spec/lemmas/` | `Pow.antt`: `fpow` is x^e mod p, and the laws of exponents; `PowN.antt`, the same modulo n. `Window.antt`: the window method is kP, given the group laws. `Primes.antt` (Euclid's lemma, the binomial theorem, Fermat's little theorem), `Pocklington.antt` (Pocklington's theorem, trial division), `Primality.antt` (p and n prime: certificates, generated), `Fermat.antt` (Fermat for p and n; `finv` and `ninv` are inverses). `Ring.antt`: a normaliser by reflection for identities modulo m, proved sound; `RingCurve.antt`, the same reducing y² to x³ + a x + b. `Order.antt`: G has order n, given the group laws. `Modp.antt` (helpers, the chord and tangent formulas), `CurveIds.antt` (their identities, generated), `Curve.antt` (no root of x³ − 3x + b; closure of the affine law) |
| `p384spec/kats/` | 906 known answers as theorems about the twin (generated by `tools/antt_kats.py`): 843 for ECDH and the group, 42 for ECDSA, 21 for DER |
| `p384/src/` | The library: `fiat.rt` (fiat-crypto's field), `fiatn.rt` (fiat-crypto's arithmetic modulo n, with its inversion and reduction), `field.rt` (constants, inversion, bytes, comparisons), `curve.rt` (AUCurves' RCB formulas), `scalar.rt` (AUCurves' 4-bit window), `ecdh.rt` (ECDH and the checks), `signing.rt`, `verifying.rt` and `der.rt` (ECDSA), all private; `lib.rt` exports `public_key` and `ecdh`, and the module `ecdsa.rt` |
| `p384/specs/` | What the contracts name: `Field.antt` (`eval`, `feval`, `neval`, R⁻¹ modulo p and n), `Rcb.antt` (the formulas and the window, in the twin's terms), `Ecdh.antt` (`public_key_rcb`, `ecdh_rcb`), `Ecdsa.antt` (`sign_rcb`, `verify_rcb`, `verify_der_rcb`) |
| `p384/lemmas/` | `Twin.antt`, `SignTwin.antt`, `VerifyTwin.antt`: the code's specification is the twin's, given `RcbLaws`. `RcbIds.antt` (the RCB formulas' identities, generated) and `Laws.antt`: `RcbLaws` proved, `rcb-laws`. `Affine.antt`: the code's specification is the twin's, with no hypothesis. `AssocIds.antt` (associativity's identity, generated) and `Assoc.antt`: `GroupLaws` proved, `group-laws` |
| `p384/proofs/` | The proofs: answers to goals in `Fiat.antt`, `Field.antt`, `Scalar.antt`, `Window.antt` and `Ecdh.antt`; loop invariants in `Invariants.antt`; the other files are lemmas about numbers and lists that cite no goal |
| `p384/kats/` | The same vectors as theorems about the code's specification, 17 about its formulas on given points (`Group.antt`), and 37 about its ECDSA (`Ecdsa.antt`): 896 |
| `cli/` | The test driver: a proved whole program with `p384`, whose executable is the one that the tests run |
| `tests/` | The tests above, and `vectors.py`, which reads the pinned vectors |
| `testdata/` | CAVP's, Wycheproof's and ACVP's vectors, pinned ([SOURCES.md](../SOURCES.md)) |
| `third_party/` | The sources: fiat-crypto's and AUCurves' Rust, the licences, and NIST's notices |
| `tools/` | The generator of the KATs; `check_port.py`, which compares the port's statements with its sources', as text ([docs/PORTING.md](PORTING.md)); `primality.py` and `curve_identities.py`, which write the certificates and identities of the lemmas above; `curve_laws_check.py`, the numerical checks of the curve laws; `assoc_identities.py`, which writes AssocIds.antt; `assoc_identity.py`, the identity that associativity comes to, whole, and its size; `plant.py`, the planted bugs ([TESTING.md](TESTING.md#planted-bugs)) |
| `docs/` | The review of the twin against the standards, and the changes from the sources |
