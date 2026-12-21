# rattle-p384

The NIST P-384 curve (secp384r1) in [Rattle](https://github.com/anthropics/rattle), a Rust
dialect whose programs carry machine-checked proofs, checked by its proof assistant AnTT. Two
things are implemented:

- **ECDH** as TLS 1.3 uses it (SP 800-56A, SEC 1, SP 800-186), as in the SecP384r1MLKEM1024
  hybrid of RFC 10024;
- **ECDSA with SHA-384** (FIPS 186-5) with RFC 6979's deterministic k and strict DER
  (RFC 3279), the traditional half of the composite signatures MLDSA65-ECDSA-P384-SHA512 and
  MLDSA87-ECDSA-P384-SHA512 of RFC 10073.

The field arithmetic and the arithmetic modulo n are ported from fiat-crypto's Coq-generated
Rust, the point arithmetic from AUCurves' Rocq-extracted complete formulas of Renes, Costello
and Batina (EUROCRYPT 2016) and its constant-time 4-bit window; ECDSA is written here from the
standards. SHA-384 and HMAC-SHA-384 are
[rattle-sha2](https://github.com/mikekelly/rattle-sha2)'s, proved in the same way. The
contracts are proved in AnTT against a specification (the "twin") written from SP 800-186,
SP 800-56A, SEC 1, FIPS 186-5, RFC 6979 and RFC 3279; reading its scalar multiplication as
SEC 1's takes one hypothesis, the associativity of the affine addition.

**Status.** Research code. It has not been audited. Constant-time execution is not proved,
and neither is the destruction of intermediate values that SP 800-56A and FIPS 186-5 ask
for. Read [the claims](docs/CLAIMS.md) before relying on it.

## At a glance

- **Proved**, for every input: the implementation, ECDH and ECDSA alike, computes the
  specified projective formulas, validation checks, hashes, RFC 6979 nonces, arithmetic modulo
  n and encodings (`p384/specs/`). All of `p384` is `#[total]`: no panic, every index in
  bounds, every loop terminates, no arithmetic overflows.
- **Proved**, with no hypothesis: that code-level specification equals the affine P-384
  specification, the twin (`p384spec/specs/P384.antt` and `Ecdsa.antt`), for every input; each
  public function's `affine` clause states the twin's answer. This is `RcbLaws`, that the RCB
  formulas on coordinates below p compute the affine group law, proved
  (`p384/lemmas/Laws.antt`), with p and n proved prime by Pocklington certificates that AnTT's
  kernel checks, and x³ − 3x + b proved to have no root modulo p.
- **Proved, given `GroupLaws`**: the twin's 4-bit window is scalar multiplication as SEC 1
  defines it, Q added to itself d times. `GroupLaws` is closure and associativity of the
  affine addition; closure is proved.
- **Not proved**: the associativity of the affine addition. Seeded numerical checks
  (`tools/curve_laws_check.py`) and an earlier independent review found it true; that is
  evidence, not proof ([docs/CLAIMS.md](docs/CLAIMS.md#the-two-hypotheses)).
- **Proved**, by `refl`: the twin and the code's specification give the published answers of
  CAVP, Wycheproof's raw-point file and RFC 6979 A.2.6, as theorems that AnTT's kernel runs
  in the build.
- **Reviewed** line by line: the twin says what the standards say
  ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md)). Where it departs from the texts is listed
  there: 6 departures for the curve and ECDH, 8 for ECDSA.
- **Tested only**: the test driver's parsing and printing, and agreement with OpenSSL 3.5.5,
  NIST ACVP and Wycheproof. That is evidence, not proof.
- **Not claimed**: that the code runs in constant time.

The full table, with each claim's status and files, is in [docs/CLAIMS.md](docs/CLAIMS.md#the-claims).

## Quick start

You need an x86-64 Linux host with AVX2, rustup, GCC and GNU tools,
[Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`, and Python 3 (with
pyca/cryptography for the two OpenSSL tests).

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md).
In `../rattle/rattle`:

```sh
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
```

It takes hours. Its build is reproducible, so `../rattle/rattle/build/rattle` should have
SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

Then, in this repository:

```sh
bazel build //...      # exit 0: every proof and KAT checks, and the driver has its verdict
python3 -I tests/cavp.py bazel-bin/cli/p384cli
python3 -I tests/ecdsa_rfc6979.py bazel-bin/cli/p384cli
```

A proof that fails stops the build. Each test prints a line of counts, such as
`50 of 50 CAVP requests passed: 25 vectors, each a public key and a shared secret`, and exits
0 when all its checks pass. The other nine test commands, the build's times and the driver's
hash are in [docs/REPRODUCING.md](docs/REPRODUCING.md).

## Using it

```rust
pub fn public_key(secret: &[u8; 48], public: &mut [u8; 97]) -> bool
pub fn ecdh(secret: &[u8; 48], peer: &[u8; 97], shared: &mut [u8; 48]) -> bool

pub fn ecdsa::sign(secret: &[u8; 48], message: &[u8], signature: &mut [u8; 96]) -> bool
pub fn ecdsa::signature_to_der(signature: &[u8; 96], out: &mut [u8; 104]) -> usize
pub fn ecdsa::verify(public: &[u8; 97], message: &[u8], signature: &[u8; 96]) -> bool
pub fn ecdsa::verify_der(public: &[u8; 97], message: &[u8], signature: &[u8]) -> bool
pub fn ecdsa::public_key_valid(public: &[u8; 97]) -> bool
```

Private keys are 48 big-endian octets, public keys the 97 octets 04 ‖ x ‖ y, shared secrets 48
octets, signatures r ‖ s in 96 octets or DER. Every function is deterministic: the caller
supplies d, and `sign`'s k is RFC 6979's. A few things to know before calling them:

- Check the Boolean, not the output: a valid shared secret can be 48 zero octets, the same
  as the output on failure.
- `ecdh` validates the peer's key (SP 800-186 D.1.1.1); `verify` validates the public key
  the same way.
- `verify_der` accepts only DER; non-DER BER encodings are rejected.
- ECDSA's signatures are malleable, as the standard has them: if (r, s) is valid, so is
  (r, n − s), and `verify` accepts both.
- `sign` tries at most four candidates for k and then returns false, which has probability
  below 2^−776 modelling HMAC's output as uniform.
- This library claims nothing about TLS, the hybrid or the composite construction around it.

[docs/API.md](docs/API.md) describes each function in full, with what to do in TLS and in a
composite signature.

The test driver, `bazel-bin/cli/p384cli`, reads one request per line, in hex, and answers
each with one line ([its protocol](docs/TESTING.md#the-driver)):

```sh
printf 'public %096x\n' 1 | bazel-bin/cli/p384cli    # the public key of d = 1: 04 ‖ Gx ‖ Gy
```

## Documentation

| Document | Contents |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | The contracts as built, [the two hypotheses](docs/CLAIMS.md#the-two-hypotheses), [the table of claims](docs/CLAIMS.md#the-claims), [constant time and what is left in memory](docs/CLAIMS.md#constant-time-and-what-is-left-in-memory), and [what to trust](docs/CLAIMS.md#what-to-trust) |
| [docs/API.md](docs/API.md) | Each function: inputs, outputs, failures, and its use in TLS and in composite signatures |
| [docs/TESTING.md](docs/TESTING.md) | [The tests](docs/TESTING.md#the-tests) and their counts, [the driver's protocol](docs/TESTING.md#the-driver), and [the planted bugs](docs/TESTING.md#planted-bugs) that the proofs and tests refused |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | Building Rattle's compiler, every build and test command, [times and hashes](docs/REPRODUCING.md#times-and-hashes), and [the layout of the repository](docs/REPRODUCING.md#layout) |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | The review of the twin against the standards: [where it departs from the texts](docs/SPEC-REVIEW.md#where-it-departs-from-the-texts) ([for ECDSA](docs/SPEC-REVIEW.md#ecdsa-where-it-departs-from-the-texts)), [where FIPS 186-5 and RFC 6979 differ](docs/SPEC-REVIEW.md#ecdsa-where-fips-186-5s-text-and-rfc-6979-differ), and [the evidence beyond the reading](docs/SPEC-REVIEW.md#evidence-beyond-the-reading) |
| [docs/PORTING.md](docs/PORTING.md) | The changes from fiat-crypto's and AUCurves' sources, what the sources claim, and [what was checked about constant time](docs/PORTING.md#constant-time) |
| [SOURCES.md](SOURCES.md) | URLs, commits and SHA-256 hashes of the sources, vectors and standards |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of these
  repositories, verified Rattle implementations of the building blocks of hybrid TLS key
  exchange (RFC 10024) and composite ML-DSA signatures (RFC 10073).
- [rattle-sha2](https://github.com/mikekelly/rattle-sha2): SHA-384 and HMAC-SHA-384, which
  ECDSA here depends on, at the commit that `MODULE.bazel` pins.
- [rattle-secp384r1mlkem1024](https://github.com/mikekelly/rattle-secp384r1mlkem1024): the
  SecP384r1MLKEM1024 hybrid, which uses this repository's ECDH.
- [rattle-composite-mldsa](https://github.com/mikekelly/rattle-composite-mldsa): composite
  ML-DSA signatures, which use this repository's ECDSA.
- [Rattle](https://github.com/anthropics/rattle): the language, its compiler and AnTT.

## License

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- `p384/src/fiat.rt` and `p384/src/fiatn.rt` are ported from fiat-crypto (`p384_64.rs` and
  `p384_scalar_64.rs`), which is MIT OR Apache-2.0 OR BSD-1-Clause and used here under MIT ([third_party/fiat-crypto/LICENSE-MIT](third_party/fiat-crypto/LICENSE-MIT)).
- `p384/src/curve.rt` and `p384/src/scalar.rt` are ported from AUCurves, `p384/src/field.rt`
  holds AUCurves' constants, and `ecdh::on_curve` follows AUCurves' on-curve check. AUCurves'
  repository is under the MIT License
  ([third_party/aucurves/LICENSE](third_party/aucurves/LICENSE)), and the `p384-safe-rust`
  crate's own manifest says `license = "Apache-2.0"`. Not knowing which AUCurves intends for
  the crate, this repository follows both for that material: it keeps the MIT notice and the
  Apache License 2.0 ([third_party/aucurves/LICENSE-APACHE](third_party/aucurves/LICENSE-APACHE)),
  and each ported file says so and carries a dated notice of its changes (§4(b) of the Apache
  License).
- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)).
- The Wycheproof vectors are under the Apache License 2.0
  ([testdata/wycheproof/LICENSE](testdata/wycheproof/LICENSE)); the CAVP vectors are from NIST,
  whose distribution statement for such data is in
  [third_party/nist/NOTICE.txt](third_party/nist/NOTICE.txt); the ACVP vectors are NIST's ACVP-Server's,
  with its notice in [third_party/acvp/NOTICE.txt](third_party/acvp/NOTICE.txt).
- rattle-sha2 (MIT; it contains code ported from HACL* under the Apache License 2.0) is a
  dependency, fetched by Bazel at a pinned commit, and not included here.
