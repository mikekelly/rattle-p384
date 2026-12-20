# rattle-p384

The NIST P-384 curve (secp384r1) in [Rattle](https://github.com/anthropics/rattle): ECDH as
TLS 1.3 uses it, as in the SecP384r1MLKEM1024 hybrid of RFC 10024; and ECDSA with SHA-384 and
RFC 6979's deterministic k, the traditional half of the composite signatures
MLDSA65-ECDSA-P384-SHA512 and MLDSA87-ECDSA-P384-SHA512 of RFC 10073. The field arithmetic and
the arithmetic modulo n are ported from fiat-crypto's Coq-generated Rust, the point arithmetic
from AUCurves' Rocq-extracted complete formulas of Renes, Costello and Batina (EUROCRYPT 2016)
and its constant-time 4-bit window; SHA-384 and HMAC-SHA-384 are
[rattle-sha2](https://github.com/mikekelly/rattle-sha2)'s, proved in the same way. The
contracts are proved in AnTT, Rattle's proof assistant, against a specification written from
SP 800-186, SP 800-56A, SEC 1, FIPS 186-5, RFC 6979 and RFC 3279, up to the two hypotheses
below.

**Verification status.** The implementation, ECDH and ECDSA alike, is proved in AnTT to
compute the specified projective formulas, validation checks, hashes, RFC 6979 nonces, arithmetic
modulo n and encodings (`p384/specs/`), for every input: that is unconditional. Its
equivalence to the affine P-384 specification (the twin, `p384spec/specs/P384.antt` and
`Ecdsa.antt`) is proved assuming `RcbLaws`: that the RCB formulas, on coordinates below p,
compute the affine group law. The twin computes its scalar multiples (ECDH's dQ, ECDSA's kG,
u1 G and u2 Q) by a 4-bit window, and that window's equivalence to scalar multiplication as
SEC 1 defines it, Q added to itself d times, is proved assuming `GroupLaws`:
closure and associativity of the affine addition. Neither hypothesis is proved in this
repository. An independent review found both true by symbolic and numerical checks outside
AnTT ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md#evidence-beyond-the-reading)); that is evidence,
not proof. Reading the twin as the standards also takes p and n to be prime: the twin
divides modulo p, and inverts modulo n, by Fermat's little theorem (x^(p − 2), k^(n − 2)), as
the reviews of the twin say. Constant-time execution is not proved, and neither is the
destruction of intermediate values that SP 800-56A and FIPS 186-5 ask for: the code leaves
them on the stack. What only the tests check (the driver's parsing and printing, and
agreement with OpenSSL, ACVP and Wycheproof) is evidence, not proof.

```rust
pub fn public_key(secret: &[u8; 48], public: &mut [u8; 97]) -> bool
pub fn ecdh(secret: &[u8; 48], peer: &[u8; 97], shared: &mut [u8; 48]) -> bool
```

`public_key` gives the public key Q = dG of the private key d (48 octets, big-endian) as TLS
sends it, 04 ‖ x ‖ y, each coordinate in 48 big-endian octets. It returns false, and writes 97
zeros, if d is 0 or not below n (and would if dG were the point at infinity, which no such d
gives, since G has prime order n). `ecdh` gives the shared secret Z, the x-coordinate of dQ in 48
octets, leading zeros kept, for the peer's public key Q in the same 97-octet form. It returns
false, and writes 48 zeros, if d is 0 or not below n, if Q fails validation (the first octet is
not 04, x or y is not below p, or (x, y) is not on the curve), or if dQ is the point at
infinity. Both are deterministic: the caller supplies d. Check the Boolean, not the output:
a valid shared secret can be 48 zero octets (Wycheproof tcId 3 is one), the same as the
output on failure. These two, and the module `ecdsa` below, are the library's whole
interface; the modules that implement them, whose field and point functions have
preconditions, are private.

**In TLS** (RFC 9846 §4.3.8.2 and §7.4.2), make your share with `public_key` from a secret drawn
uniformly from [1, n − 1] by an approved generator, and take the peer's share with `ecdh`. A
share that is not 97 octets is not a secp384r1 share and cannot be passed to `ecdh`: reject it
before. When `ecdh` returns false, abort the handshake (RFC 10024 §4.3 asks for an
`illegal_parameter` alert); do not use its output. `ecdh` performs the validation that RFC 9846
§4.3.8.2 requires (SP 800-186 D.1.1.1: not the point at infinity, coordinates in [0, p − 1], on
the curve); with cofactor 1 no subgroup check is needed. This library claims nothing about TLS
or the hybrid around it.

### ECDSA

```rust
pub fn ecdsa::sign(secret: &[u8; 48], message: &[u8], signature: &mut [u8; 96]) -> bool
pub fn ecdsa::signature_to_der(signature: &[u8; 96], out: &mut [u8; 104]) -> usize
pub fn ecdsa::verify(public: &[u8; 97], message: &[u8], signature: &[u8; 96]) -> bool
pub fn ecdsa::verify_der(public: &[u8; 97], message: &[u8], signature: &[u8]) -> bool
pub fn ecdsa::public_key_valid(public: &[u8; 97]) -> bool
```

`sign` signs the message M with the private key d (48 octets, big-endian), by FIPS 186-5
§6.4.1 with e the integer of SHA-384(M), and gives r ‖ s, 48 big-endian octets each. Its k is
RFC 6979's (§3.2, HMAC-SHA-384): deterministic, so the same d and M always give the same
signature and no random number generator is needed. RFC 10073 does not fix how ECDSA's k is
made; this choice gives exact known answers. RFC 6979 tries candidates for k until one is
suitable; `sign`, and its twin, try at most four, and then return false with 96 zeros. A
candidate fails when k = 0 or k ≥ n, r = 0 or s = 0, which, modelling HMAC's output as
uniform, has probability below 2^−194 (2^384 − n is about 2^189.8), so four fail with
probability below 2^−776. On r = 0 or s = 0 it takes the next candidate, as RFC 6979 does for
r = 0, where FIPS 186-5 §6.4.1 step 11 would output an error; this, the bound and the other
departures are in [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md). It also returns false if d is 0
or not below n. `signature_to_der` writes the DER `Ecdsa-Sig-Value` (RFC 3279 §2.2.3) of r ‖ s,
at most 104 octets, and returns its length: the form that RFC 10073 asks of the ECDSA
component. A signing key's public key is `public_key`'s, above.

`verify` checks r ‖ s against M and the public key 04 ‖ x ‖ y (FIPS 186-5 §6.4.2): the key is
validated as `ecdh` validates a peer's, r and s must be in [1, n − 1], and R = u1 G + u2 Q must
not be the point at infinity and have x mod n = r. `verify_der` takes the signature in DER and
accepts only DER: the decoding is the inverse of `signature_to_der`'s encoding, so the
non-DER BER encodings (long-form or indefinite lengths) are rejected, and so is what is not an
encoding of two nonnegative INTEGERs at all (redundant leading octets, negative INTEGERs,
trailing octets). ECDSA's signatures are malleable, as the standard has them: if (r, s) is valid, so
is (r, n − s), and `verify` accepts both. `public_key_valid` is the key check alone (SP 800-186
D.1.1.1); the composite layer handles the ECPrivateKey and SubjectPublicKeyInfo wrappings
itself and passes raw keys. This library claims nothing about the composite construction.
RFC 10073 §9.3 forbids key reuse: generate a fresh P-384 key for each composite key, and do
not use a composite's ECDSA component key on its own, nor an existing ECDSA key as a
component.

Their contracts, as built (`p384/src/ecdsa.rt`):

```
pub fn sign(secret: &[u8; 48], message: &[u8], signature: &mut [u8; 96]) -> bool
    ensures { elim (specs.sign_rcb secret.now message.now) [
                None ↦ (result ≡ false) × (signature.new ≡ replicate 96 0)
              | Some v ↦ (result ≡ true) × (signature.new ≡ v) ] }
    ensures twin { RcbLaws → elim (ecdsa.sign secret.now message.now) [ the same two cases ] }

pub fn signature_to_der(signature: &[u8; 96], out: &mut [u8; 104]) -> usize
    ensures length { result ≡ length (ecdsa.der_of_raw signature.now) }
    ensures bytes { out.new ≡ ecdsa.der_of_raw signature.now ++ replicate (104 - result) 0 }
    ensures bound { result ≤ 104 }

pub fn verify(public: &[u8; 97], message: &[u8], signature: &[u8; 96]) -> bool
    ensures { result ≡ specs.verify_rcb public.now message.now signature.now }
    ensures twin { RcbLaws → result ≡ ecdsa.verify public.now message.now signature.now }

pub fn verify_der(public: &[u8; 97], message: &[u8], signature: &[u8]) -> bool
    ensures { result ≡ specs.verify_der_rcb public.now message.now signature.now }
    ensures twin { RcbLaws → result ≡ ecdsa.verify_der public.now message.now signature.now }

pub fn public_key_valid(public: &[u8; 97]) -> bool
    ensures { result ≡ ecdsa.public_key_valid public.now }
```

`ecdsa.*` is the ECDSA twin (`p384spec/specs/Ecdsa.antt`): FIPS 186-5's signing and
verification, RFC 6979's HMAC_DRBG, the DER encoding and its strict decoding, on rattle-sha2's
SHA-384 and HMAC twin and on P384.antt's curve. `specs.sign_rcb`, `specs.verify_rcb` and
`specs.verify_der_rcb` (`p384/specs/Ecdsa.antt`) are the same with the code's scalar
multiplications (the RCB window, and u1 G + u2 Q as one RCB addition). The `twin` clauses
follow from the first ones by `sign-is-twin`, `verify-is-twin` and `verify_der-is-twin`
(`p384/lemmas/SignTwin.antt`, `VerifyTwin.antt`), proved for every input given `RcbLaws`;
reading the twin's window as SEC 1's kP needs `GroupLaws`, as for ECDH. No other hypothesis
is assumed. `signature_to_der` and `public_key_valid` involve no curve arithmetic and are
proved against the twin directly.

## What is proved, and what is only tested

Each library below passes Rattle's proof check and declares no axioms. In Rattle, contracts are
proved of MIR: the library's MIR satisfies its contracts. Some checks run only on a whole
program, so a library's contracts count once a proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/p384cli`, is such a program. It calls every public function, and its verdict
links the library into a whole program whose MIR has no undefined behavior for any input, and
whose executable refines that MIR, by Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md),
under Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md):
every fair run of the executable corresponds to a fair run of its MIR, unless the process is
killed, each thread making the same system calls apart from the runtime's own for memory,
threads and waiting, which the theorem leaves out. The theorem also allows an abort for lack
of a resource at any call (stack, for one). That executable is the one that the tests run. The driver's own behavior, from
request to response, has no functional contract; the tests check it.

The contracts of the two functions, as built (`p384/src/ecdh.rt`):

```
pub fn public_key(secret: &[u8; 48], public: &mut [u8; 97]) -> bool
    ensures { elim (specs.public_key_rcb secret.now) [
                None ↦ (result ≡ false) × (public.new ≡ replicate 97 0)
              | Some v ↦ (result ≡ true) × (public.new ≡ v) ] }
    ensures twin { RcbLaws → elim (twin.public_key secret.now) [ the same two cases ] }

pub fn ecdh(secret: &[u8; 48], peer: &[u8; 97], shared: &mut [u8; 48]) -> bool
    ensures { elim (specs.ecdh_rcb secret.now peer.now) [
                None ↦ (result ≡ false) × (shared.new ≡ replicate 48 0)
              | Some z ↦ (result ≡ true) × (shared.new ≡ z) ] }
    ensures twin { RcbLaws → elim (twin.ecdh secret.now peer.now) [ the same two cases ] }
```

`twin.public_key` and `twin.ecdh` are the twin's (`p384spec/specs/P384.antt`): SP 800-56A's key
pair and CDH primitive with SEC 1's encodings and SP 800-186's validation, the scalar multiple
computed by a 4-bit window over the affine group law. `specs.public_key_rcb` and
`specs.ecdh_rcb` (`p384/specs/Ecdh.antt`) are the same functions with the scalar multiple
computed as the code computes it: the same 4-bit window, over the RCB formulas in projective
coordinates (`p384/specs/Rcb.antt`), then one division by Z. So the first clause is
unconditional. Two hypotheses stand between it and SEC 1's dQ, and **neither is proved** here:

- `RcbLaws` (`p384/lemmas/Twin.antt`), which the `twin` clause assumes: one RCB addition or
  doubling of coordinates below p standing for points of the curve gives coordinates below p
  standing for their sum, or double, under the twin's group law. Renes, Costello and Batina
  (EUROCRYPT 2016, ePrint 2015/1060) argue in §3, from Bosma and Lenstra's Theorem 2, that
  their addition law is complete on curves with no point of order 2, such as P-384, and give
  its a = −3 form as Algorithms 4 and 6. `RcbLaws` asks more: that the chains as transcribed
  compute that law, that the results are in the twin's representation (X/Z and Y/Z the
  canonical residues, or (0 : Y : 0) with Y ≠ 0), every coordinate below p, and that the sum
  is a point of the curve. It needs p prime and no point of order 2.
- `GroupLaws` (`p384spec/lemmas/Window.antt`): the sum of two points of the curve is one, and
  the twin's addition is associative on them. Given it, the twin's window computes dQ as SEC 1
  defines it, Q added to itself d times. The `twin` clause does not assume it: it states the
  window's answer.

An independent review checked both outside AnTT: the transcribed chains symbolically, as
polynomials reduced by the curve equation, and both numerically (48,720 projective additions
and 4,872 doublings checked against independent affine arithmetic, 10,000 associativity
checks, and 821 scalar multiplications against binary double-and-add). It found both true.
That is evidence, not proof.

| Claim | Status | Where |
|---|---|---|
| `public_key` and `ecdh` compute `public_key_rcb` and `ecdh_rcb` for every input, writing zeros when they return false | **Proved** | `p384/src/ecdh.rt`, `p384/proofs/Ecdh.antt` |
| `public_key_rcb` and `ecdh_rcb` are the twin's `public_key` and `ecdh` for every input, given `RcbLaws`: the tables, digits, selections, windows, decoding and encodings agree (so `public_key` and `ecdh` satisfy their `twin` clauses) | **Proved**, given `RcbLaws` | `p384/lemmas/Twin.antt` |
| `RcbLaws`: the RCB formulas for a = −3, as transcribed, compute the twin's group law on points of P-384, in the twin's representation, with coordinates below p, and the sum is a point of the curve. The RCB paper's §3 gives the completeness of the addition law; the transcription, the representation, the bounds and closure are this repository's obligations | **Not proved.** Needs Fermat's little theorem for p (so p prime), the absence of points of order 2, and polynomial identities modulo the curve equation. Evidence: the 815 inputs below on which both forms give the same answers, by `refl`; 14 instances of its conclusion on given points, by `refl`; an independent review's checks outside AnTT | [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) |
| The twin's `window_mul k P` (the window method) is `mul k P` (P added to itself k times, SEC 1 §2.2.1's definition of kP), for every k below 2^384 and point P of the curve, given `GroupLaws` (closure and associativity of the addition on the curve's points) | **Proved**, given `GroupLaws`, which is not proved | `p384spec/lemmas/Window.antt` |
| The scalar multiplication `scalar_mul` computes `rcb_window_mul` of the scalar's integer and the point's elements: its table, its digits from the scalar's words, its scan of the table by masks and its windows are the twin's (loop invariants) | **Proved** | `p384/src/scalar.rt`, `p384/proofs/Window.antt`, `Tables.antt`, `Masks.antt`, `Scalar.antt` |
| The point formulas `curve::add` and `curve::double` compute `rcb_add` and `rcb_double`: each of their 43 and 34 field operations is the twin's operation on the elements that its words stand for | **Proved** | `p384/src/curve.rt` |
| Decoding and validation: `decode_point` accepts 97 octets exactly when the twin's checks hold (first octet 04, x < p, y < p, on the curve), and then gives (x : y : 1) in the Montgomery domain; the private key is accepted exactly when it is in [1, n − 1]; `to_affine` gives X/Z and Y/Z, or reports Z = 0; the encodings are SEC 1's | **Proved** | `p384/src/ecdh.rt`, `p384/src/field.rt`, `p384/proofs/Bytes.antt` |
| The field: fiat's `mul`, `square`, `add` and `sub` take words below p to words below p, and compute `a · b · R⁻¹`, `(a + b)`, `(a + p − b)` modulo p, with R⁻¹ = 2^−384 mod p written out; and so the twin's `fmul`, `fadd` and `fsub` on the elements that the words stand for. Each round of the Montgomery multiplication is proved to add a row and a multiple of p and divide by 2^64. `to_montgomery`, `from_montgomery`, the inversion (`invert` gives the twin's `finv`, x^(p − 2), by a chain of 385 squarings and 14 multiplications), the big-endian conversions and the comparisons are proved too | **Proved** | `p384/src/fiat.rt`, `p384/src/field.rt`, `p384/proofs/Fiat.antt`, `Mont.antt`, `Arith.antt`, `Field.antt` |
| ECDSA: `ecdsa::sign`, `verify` and `verify_der` compute `sign_rcb`, `verify_rcb` and `verify_der_rcb` for every input, `sign` writing zeros when it returns false; `signature_to_der` gives the twin's DER encoding and its length; `public_key_valid` is the twin's validation. Inside: RFC 6979's HMAC_DRBG over rattle-sha2's proved `hmac_sha384` (each HMAC's input proved octet for octet), the candidates' loop (invariant: the twin's remaining attempts), r = x mod n and s = k⁻¹ (e + r d) mod n in the Montgomery domain, the strict DER decoder (accepting exactly what the twin's re-encoding check accepts) | **Proved** | `p384/src/ecdsa.rt`, `signing.rt`, `verifying.rt`, `der.rt`; `p384/proofs/Signing.antt`, `Verifying.antt`, `Der.antt`, `DerCode.antt` |
| `sign_rcb`, `verify_rcb` and `verify_der_rcb` are the twin's `sign`, `verify` and `verify_der` for every input, given `RcbLaws` (so the ECDSA functions satisfy their `twin` clauses) | **Proved**, given `RcbLaws` | `p384/lemmas/SignTwin.antt`, `VerifyTwin.antt` |
| Arithmetic modulo n: fiat's `p384_scalar_64.rs` `mul`, `square`, `add` and `sub`, ported as the field's are, take words below n to words below n and compute the twin's `nmul`, `nadd` and `nsub` on the integers that Montgomery-domain words stand for; `to_montgomery`, `from_montgomery`, `reduce_once` (x mod n for any 384-bit x) and `invert` (the twin's `ninv`, k^(n − 2), by square-and-multiply over the bits of the constant n − 2) are proved too | **Proved** | `p384/src/fiatn.rt`, `p384/proofs/FiatN.antt`, `MontN.antt`, `p384spec/lemmas/PowN.antt` |
| All of `p384` is `#[total]`: no panic, every index in bounds, every loop terminates, no arithmetic overflows (fiat's additions of top words included). Every precondition, words below p and points in range, is a `requires`, proved at every call | **Proved** | `p384/src/`, `p384/proofs/` |
| The twin gives the published answers: all 25 CAVP P-384 vectors (public key and shared secret), all 790 Wycheproof tests of the raw-point file, G on the curve, nG = O and (n − 1)G = −G. The code's specification gives the same answers on the same 815 inputs, and the same nG and (n − 1)G. On 14 given inputs it gives what `RcbLaws` asks, coordinates below p standing for the twin's sum (nG as (0 : Y : 0) with Y ≠ 0, G + (−G), the point at infinity and points scaled by constants, and the doubling and self-addition of three points, among them one with x = 0 and one with y = 1); and on those three points its doubling and its addition of the point to itself give the same affine point | **Proved**, by `refl`: AnTT's kernel runs the twin, in `bazel build //p384spec/kats //p384/kats` | `p384spec/kats/`, `p384/kats/` |
| The ECDSA twin gives RFC 6979 A.2.6's answers for P-384 with SHA-384: the public key, and for "sample" and "test" each HMAC of the DRBG, k, R = kG, the signature, its verification as r ‖ s and in DER, and a wrong message rejected (31 theorems); `bits2octets` at n − 1, n and n + 1 (3); a retry of RFC 6979 step h.3, on fixed K and V with e chosen so that the first candidate fails, its expected values computed by an independent transcription of the step (8); its DER encoding and strict decoding give 21 chosen answers, non-DER BER encodings rejected. The code's specification gives the same answers to the RFC 6979 statements and the retry (37 theorems) | **Proved**, by `refl`, each signature in pieces under the kernel's default step limit, put together with `ap` | `p384spec/kats/specs/Ecdsa.antt`, `Der.antt`, `p384/kats/specs/Ecdsa.antt` |
| The twin says what SP 800-186, SP 800-56A, SEC 1, RFC 9846, FIPS 186-5, RFC 6979 and RFC 3279 say | **Reviewed** line by line | [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) |
| The test driver, linked with `p384`, is a whole program whose MIR has no undefined behavior for any input, and whose executable refines that MIR, up to the aborts for lack of a resource that the backend theorem allows | **Proved**: the driver's verdict | `cli/` |
| The driver parses requests, prints answers in hex, exits 2 at a malformed request and 1 at input that is not UTF-8, and prints `invalid` when a function returns false (and not the zeros, which only the proof covers) | **Tested only** | `tests/` |
| The code runs in constant time | **Not claimed.** The port keeps its sources' branch-free shape on secret data, and the machine code of the scalar multiplication and field operations was read in the driver as built before ECDSA (fb8bf19); the ECDSA code's has not been ([docs/PORTING.md](docs/PORTING.md#constant-time)); Rattle makes no claim about timing | [docs/PORTING.md](docs/PORTING.md#constant-time) |

`public_key` returns false exactly when d is not in [1, n − 1] or dG is the point at infinity;
the second never happens, since G has prime order n, but that is not proved, so the contract
states both. Likewise `ecdh` returns false on dQ = O as SP 800-56A §5.7.1.2 says, which never
happens for a valid d and a valid Q.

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

ECDSA:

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

**The driver** reads one request per line and answers each with one line: `public D` prints
the public key or `invalid`; `ecdh D Q` prints the shared secret or `invalid`; `sign D M`
prints r ‖ s, a space and the DER encoding, or `invalid`; `verify Q M S` (S as r ‖ s),
`verifyder Q M S` (S in DER) and `checkkey Q` print `valid` or `invalid`. D must be exactly
96 hex digits, or the request is malformed (exit status 2). Q may be any even number of hex
digits up to 1024: a Q that is not 97 octets is answered `invalid` without a call, because a
TLS implementation rejects a share of the wrong length and the Wycheproof tests need such
points as inputs. M may be any even number of hex digits up to 8192; `verify`'s S up to 1024,
an S that is not 96 octets being answered `invalid` without a call; and `verifyder`'s S up to
16384. A field of an odd number of digits, or over its limit, is malformed.

**Planted bugs.** By hand (the patches are not in this repository), each in the code alone,
built with proofs and then, by a temporary `proved = False` target, without them and tested:

| Bug | Proof build | Tests without proofs |
|---|---|---|
| Montgomery constant −p⁻¹ mod 2^64 as `0x100000003` in a round of `fiat::mul` | fails (`mul_round`: the low word no longer clears) | fail: 0 of 50 CAVP, 19 of 790 Wycheproof |
| A wrong curve constant: one word of b (`B_MONT`) changed by 1 | fails (`curve::add`) | fail: 0 of 50 CAVP |
| A dropped reduction: `fiat::add` without its conditional subtraction of p | fails (`fiat::add`) | fail: 0 of 50 CAVP |
| A swapped formula term: X3 = p1 − p4 for p4 − p1 in `curve::add` | fails (`curve::add`) | fail: 0 of 50 CAVP |
| The on-curve check skipped in `decode_point` | fails (`decode_point`) | CAVP passes; fail: 784 of 790 Wycheproof, 364 of 414 OpenSSL checks |
| The check x < p dropped in `decode_point` | fails (`decode_point`) | fail only the OpenSSL test's x = p point (416 of 417), added for this bug |
| An off-by-one in the window: the digit read one bit too high | fails (`var_digit`) | fail: 0 of 50 CAVP |
| One squaring too few in the inversion chain (93 for 94) | fails (`invert`) | fail: 0 of 50 CAVP |
| The table's odd entry from t[j − 1] for t[j − 2] | fails (`scalar_mul`) | fail: 0 of 50 CAVP |

Four bugs planted in the twin (b, the chord, the tangent, the table) each failed its KATs
([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md)).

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

## Constant time, and what is left in memory

Rattle makes no claim about timing, and nothing here proves one. The port keeps its sources'
branch-free shape on secret data: fiat's arithmetic, selections by mask, a scan of the whole
table for each digit, digits read at addresses that depend only on the loop counter, a fixed
inversion chain. In ECDH's source, two branches depend on secret data: on whether d is in
[1, n − 1] (`ecdh` tests it together with the peer's point, which is public), and on whether
dQ is the point at infinity. The machine code of the driver as built before ECDSA (commit
fb8bf19) was read for the field operations, the point formulas and the scalar multiplication:
their only conditional jumps were on loop counters and the stack's limit, and there was no
`div` or `idiv` instruction. That is an observation of that binary only, not of the current
one. [docs/PORTING.md](docs/PORTING.md#constant-time) says exactly what was checked, and what
was not; none of it is an analysis of what timing reveals.

ECDSA's signing keeps the same shape: d, k and the nonce's HMAC state go through fiat's
arithmetic, the window and branch-free selections; r and s are computed without branches, and
r = 0 or s = 0 is tested after. In the source, its branches on secret data are: whether d is
valid (returned); whether a candidate k fails (k = 0 or k ≥ n, R = O, r = 0, s = 0: below
2^−194 each), after which the next candidate is computed, so the time reveals the number of
candidates; and `to_affine`'s test of Z = 0, which is R = O. The inversion modulo n branches on
the bits of the public constant n − 2 only. SHA-384 and HMAC-SHA-384 are rattle-sha2's, whose
timing is not analysed here. Verification handles public data and may branch on it. The
machine code of the ECDSA functions has not been read.

SP 800-56A Rev. 3 §5.7.1.2 destroys the intermediate values of the primitive (its steps 2 and
4), and FIPS 186-5 §6.4.1 step 10 destroys k and k⁻¹. Neither is implemented or proved: the twin states the primitive's mathematical inputs and
output only, and the code, like its sources, leaves its temporaries on the stack. Nothing
tests that secrets are wiped.

## Layout

| Path | Contents |
|---|---|
| `p384spec/specs/P384.antt` | The twin, which the contracts cite: P-384 and ECDH from SP 800-186, SP 800-56A and SEC 1 |
| `p384spec/specs/Ecdsa.antt`, `ModN.antt` | The ECDSA twin, from FIPS 186-5, RFC 6979 and RFC 3279, on rattle-sha2's SHA-384 and HMAC twin; and arithmetic modulo n |
| `p384spec/lemmas/` | `Pow.antt`: `fpow` is x^e mod p, and the laws of exponents; `PowN.antt`, the same modulo n. `Window.antt`: the window method is kP, given the group laws |
| `p384spec/kats/` | 906 known answers as theorems about the twin (generated by `tools/antt_kats.py`): 843 for ECDH and the group, 42 for ECDSA, 21 for DER |
| `p384/src/` | The library: `fiat.rt` (fiat-crypto's field), `fiatn.rt` (fiat-crypto's arithmetic modulo n, with its inversion and reduction), `field.rt` (constants, inversion, bytes, comparisons), `curve.rt` (AUCurves' RCB formulas), `scalar.rt` (AUCurves' 4-bit window), `ecdh.rt` (ECDH and the checks), `signing.rt`, `verifying.rt` and `der.rt` (ECDSA), all private; `lib.rt` exports `public_key` and `ecdh`, and the module `ecdsa.rt` |
| `p384/specs/` | What the contracts name: `Field.antt` (`eval`, `feval`, `neval`, R⁻¹ modulo p and n), `Rcb.antt` (the formulas and the window, in the twin's terms), `Ecdh.antt` (`public_key_rcb`, `ecdh_rcb`), `Ecdsa.antt` (`sign_rcb`, `verify_rcb`, `verify_der_rcb`) |
| `p384/lemmas/` | `Twin.antt`, `SignTwin.antt`, `VerifyTwin.antt`: the code's specification is the twin's, given `RcbLaws` |
| `p384/proofs/` | The proofs: answers to goals in `Fiat.antt`, `Field.antt`, `Scalar.antt`, `Window.antt` and `Ecdh.antt`; loop invariants in `Invariants.antt`; the other files are lemmas about numbers and lists that cite no goal |
| `p384/kats/` | The same vectors as theorems about the code's specification, 17 about its formulas on given points (`Group.antt`), and 37 about its ECDSA (`Ecdsa.antt`): 896 |
| `cli/` | The test driver: a proved whole program with `p384`, whose executable is the one that the tests run |
| `tests/` | The tests above, and `vectors.py`, which reads the pinned vectors |
| `testdata/` | CAVP's, Wycheproof's and ACVP's vectors, pinned ([SOURCES.md](SOURCES.md)) |
| `third_party/` | The sources: fiat-crypto's and AUCurves' Rust, the licences, and NIST's notices |
| `tools/` | The generator of the KATs, and `check_port.py`, which compares the port's statements with its sources', as text ([docs/PORTING.md](docs/PORTING.md)) |
| `docs/` | The review of the twin against the standards, and the changes from the sources |

## Building and testing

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
```

From a clean output tree, in a new checkout, `bazel build //...` took 3 min 58 s on 8 cores
of this machine (`nice -n 19 taskset -c 16-23`, `--jobs=8`), most of it checking the proofs of
Rattle's standard library; it checks rattle-sha2's proofs and every proof and KAT here. The
driver it built, `bazel-bin/cli/p384cli`, has SHA-256
`971d4db1c4269218b78804135615796f74a0fdd01d6e6f2e409b302d1354974f`, the same as in the
checkout where the tests ran. Before ECDSA, after an edit to the twin, which
rechecks every crate here, it took 38 s: 35 s for the twin's 843 KATs, and, beside them, 17 s
for `p384`'s contracts and theorem, 6 s for the 842 KATs of the code's specification (7 s for
the 859 there are now), 8 s for the driver's theorem and verdict, and 2 s for the twin itself.
Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`. To regenerate the KATs, run `python3 -I tools/antt_kats.py`.

## What to trust

To believe the proved claims, read:

- the contracts of `public_key` and `ecdh` in `p384/src/ecdh.rt`, and of the functions of
  `p384/src/ecdsa.rt`;
- the twin, `p384spec/specs/P384.antt`, `ModN.antt` and `Ecdsa.antt`, against the standards
  ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) is our reading), and rattle-sha2's twin of
  SHA-384 and HMAC (`fips180/specs/` there), which `Ecdsa.antt` uses;
- for the unconditional clauses, `p384/specs/Ecdh.antt`, `Ecdsa.antt` and `Rcb.antt`: the
  twin's functions with the code's scalar multiplication, written as chains of the twin's field
  operations; and `p384/specs/Field.antt`, which says which element of GF(p) six words stand
  for;
- for the `twin` clauses, the statement of `RcbLaws` in `p384/lemmas/Twin.antt`, which is
  what those clauses assume; and, to read kP as SEC 1 defines it, `GroupLaws` in
  `p384spec/lemmas/Window.antt`.

Nothing else in `specs/`, `lemmas/` or `proofs/` needs reading, since AnTT checks it. The
claims also rest on rattle-sha2's proofs of `sha384` and `hmac_sha384` against its twin, at the
commit that `MODULE.bazel` pins; building `p384` checks those proofs too, as it checks every
crate below it. Rattle's
AnTT runs with the built-in `nat` extension, which computes on natural numbers natively. That
is part of what you trust, especially for the KATs, which run the twin, and for the many proof
steps that compute with 384-bit numbers. Beyond that, the claims rest on Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT, and a model of x86 and Linux.

## Licences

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
