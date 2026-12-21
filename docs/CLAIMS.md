# What is proved, and what is only tested

This page holds the claims in full: the summary, the contracts as built, the two hypotheses,
the table of claims with the status of each, what is and is not said about timing and memory,
and what a reader has to trust. The functions themselves are described in [API.md](API.md),
the tests in [TESTING.md](TESTING.md).

## Summary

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
AnTT ([docs/SPEC-REVIEW.md](SPEC-REVIEW.md#evidence-beyond-the-reading)); that is evidence,
not proof. Reading the twin as the standards also takes p and n to be prime: the twin
divides modulo p, and inverts modulo n, by Fermat's little theorem (x^(p − 2), k^(n − 2)), as
the reviews of the twin say. Constant-time execution is not proved, and neither is the
destruction of intermediate values that SP 800-56A and FIPS 186-5 ask for: the code leaves
them on the stack. What only the tests check (the driver's parsing and printing, and
agreement with OpenSSL, ACVP and Wycheproof) is evidence, not proof.

## The whole program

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

## The contracts of ECDH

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
unconditional.

## The two hypotheses

Two hypotheses stand between the first clause and SEC 1's dQ, and **neither is proved** here:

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

## The contracts of ECDSA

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

## The claims

| Claim | Status | Where |
|---|---|---|
| `public_key` and `ecdh` compute `public_key_rcb` and `ecdh_rcb` for every input, writing zeros when they return false | **Proved** | `p384/src/ecdh.rt`, `p384/proofs/Ecdh.antt` |
| `public_key_rcb` and `ecdh_rcb` are the twin's `public_key` and `ecdh` for every input, given `RcbLaws`: the tables, digits, selections, windows, decoding and encodings agree (so `public_key` and `ecdh` satisfy their `twin` clauses) | **Proved**, given `RcbLaws` | `p384/lemmas/Twin.antt` |
| `RcbLaws`: the RCB formulas for a = −3, as transcribed, compute the twin's group law on points of P-384, in the twin's representation, with coordinates below p, and the sum is a point of the curve. The RCB paper's §3 gives the completeness of the addition law; the transcription, the representation, the bounds and closure are this repository's obligations | **Not proved.** Needs Fermat's little theorem for p (so p prime), the absence of points of order 2, and polynomial identities modulo the curve equation. Evidence: the 815 inputs below on which both forms give the same answers, by `refl`; 14 instances of its conclusion on given points, by `refl`; an independent review's checks outside AnTT | [docs/SPEC-REVIEW.md](SPEC-REVIEW.md) |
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
| The twin says what SP 800-186, SP 800-56A, SEC 1, RFC 9846, FIPS 186-5, RFC 6979 and RFC 3279 say | **Reviewed** line by line | [docs/SPEC-REVIEW.md](SPEC-REVIEW.md) |
| The test driver, linked with `p384`, is a whole program whose MIR has no undefined behavior for any input, and whose executable refines that MIR, up to the aborts for lack of a resource that the backend theorem allows | **Proved**: the driver's verdict | `cli/` |
| The driver parses requests, prints answers in hex, exits 2 at a malformed request and 1 at input that is not UTF-8, and prints `invalid` when a function returns false (and not the zeros, which only the proof covers) | **Tested only** | `tests/` |
| The code runs in constant time | **Not claimed.** The port keeps its sources' branch-free shape on secret data, and the machine code of the scalar multiplication and field operations was read in the driver as built before ECDSA (fb8bf19); the ECDSA code's has not been ([docs/PORTING.md](PORTING.md#constant-time)); Rattle makes no claim about timing | [docs/PORTING.md](PORTING.md#constant-time) |

`public_key` returns false exactly when d is not in [1, n − 1] or dG is the point at infinity;
the second never happens, since G has prime order n, but that is not proved, so the contract
states both. Likewise `ecdh` returns false on dQ = O as SP 800-56A §5.7.1.2 says, which never
happens for a valid d and a valid Q.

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
one. [docs/PORTING.md](PORTING.md#constant-time) says exactly what was checked, and what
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

## What to trust

To believe the proved claims, read:

- the contracts of `public_key` and `ecdh` in `p384/src/ecdh.rt`, and of the functions of
  `p384/src/ecdsa.rt`;
- the twin, `p384spec/specs/P384.antt`, `ModN.antt` and `Ecdsa.antt`, against the standards
  ([docs/SPEC-REVIEW.md](SPEC-REVIEW.md) is our reading), and rattle-sha2's twin of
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
