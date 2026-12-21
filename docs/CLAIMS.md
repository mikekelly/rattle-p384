# What is proved, and what is only tested

This page holds the claims in full: the summary, the contracts as built, the two hypotheses
(both now proved), the table of claims with the status of each, what is and is not said about
timing and memory, and what a reader has to trust. The functions themselves are described in [API.md](API.md),
the tests in [TESTING.md](TESTING.md).

## Summary

**Verification status.** The implementation, ECDH and ECDSA alike, is proved in AnTT to
compute the specified projective formulas, validation checks, hashes, RFC 6979 nonces, arithmetic
modulo n and encodings (`p384/specs/`), for every input: that is unconditional. Its
equivalence to the affine P-384 specification (the twin, `p384spec/specs/P384.antt` and
`Ecdsa.antt`) is proved too, for every input and with no hypothesis: `RcbLaws`, that the RCB
formulas, on coordinates below p, compute the affine group law, is proved (`rcb-laws`,
`p384/lemmas/Laws.antt`), and each public function's contract states the twin's answer in an
`affine` clause. That rests on p being prime, which is proved (`p-prime`, by a Pocklington
certificate that AnTT's kernel checks), and on x³ − 3x + b having no root modulo p, so that no
point has order 2, which is proved too (`no-root`). n is proved prime as well (`n-prime`), so the
twin's division modulo p and inversion modulo n (x^(p − 2), k^(n − 2), by Fermat's little
theorem) are proved to be the inverses (`finv-inv`, `ninv-inv`). The twin computes its scalar
multiples (ECDH's dQ, ECDSA's kG, u1 G and u2 Q) by a 4-bit window, and that window's
equivalence to scalar multiplication as SEC 1 defines it, Q added to itself d times, is proved
from `GroupLaws`, closure and associativity of the affine addition, and `GroupLaws` is proved
too (`group-laws`, `p384/lemmas/Assoc.antt`): so the window is SEC 1's dQ with no hypothesis
(`window-is-mul-proved`), nG = O (`nG-proved`), and dG ≠ O for every d in [1, n − 1], so that
`public_key` returns true for every valid private key (its `succeeds` clause). Constant-time
execution is not proved, and neither is the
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
    ensures affine { elim (twin.public_key secret.now) [ the same two cases ] }
    ensures keyed { GroupLaws → twin.valid_scalar (twin.os2i secret.now) ≡ true → result ≡ true }
    ensures succeeds { twin.valid_scalar (twin.os2i secret.now) ≡ true → result ≡ true }

pub fn ecdh(secret: &[u8; 48], peer: &[u8; 97], shared: &mut [u8; 48]) -> bool
    ensures { elim (specs.ecdh_rcb secret.now peer.now) [
                None ↦ (result ≡ false) × (shared.new ≡ replicate 48 0)
              | Some z ↦ (result ≡ true) × (shared.new ≡ z) ] }
    ensures twin { RcbLaws → elim (twin.ecdh secret.now peer.now) [ the same two cases ] }
    ensures affine { elim (twin.ecdh secret.now peer.now) [ the same two cases ] }
```

`twin.public_key` and `twin.ecdh` are the twin's (`p384spec/specs/P384.antt`): SP 800-56A's key
pair and CDH primitive with SEC 1's encodings and SP 800-186's validation, the scalar multiple
computed by a 4-bit window over the affine group law. `specs.public_key_rcb` and
`specs.ecdh_rcb` (`p384/specs/Ecdh.antt`) are the same functions with the scalar multiple
computed as the code computes it: the same 4-bit window, over the RCB formulas in projective
coordinates (`p384/specs/Rcb.antt`), then one division by Z. So the first clause is
unconditional. The `twin` clause is the twin's answer given `RcbLaws`; the `affine` clause is
the same with `RcbLaws` proved, so it too is unconditional. The `twin` clauses are kept as they
were for the callers that cite them (rattle-secp384r1mlkem1024, rattle-composite-mldsa), which
can now apply them to `rcb-laws` or cite the `affine` clauses instead. The `keyed` clause says
that `public_key` succeeds for every valid private key given `GroupLaws` (below), and
`succeeds` says it with `GroupLaws` proved.

## The two hypotheses

Two hypotheses stood between the first clause and SEC 1's dQ. Both are now proved:

- `RcbLaws` (`p384/lemmas/Twin.antt`), which the `twin` clause assumes: one RCB addition or
  doubling of coordinates below p standing for points of the curve gives coordinates below p
  standing for their sum, or double, under the twin's group law. Renes, Costello and Batina
  (EUROCRYPT 2016, ePrint 2015/1060) argue in §3, from Bosma and Lenstra's Theorem 2, that
  their addition law is complete on curves with no point of order 2, such as P-384, and give
  its a = −3 form as Algorithms 4 and 6. `RcbLaws` asks more: that the chains as transcribed
  compute that law, that the results are in the twin's representation (X/Z and Y/Z the
  canonical residues, or (0 : Y : 0) with Y ≠ 0), every coordinate below p, and that the sum
  is a point of the curve. **It is proved**: `rcb-laws : RcbLaws` (`p384/lemmas/Laws.antt`),
  by cases of the twin's law (the chord, the same point twice, opposite points, the point at
  infinity on either side, and the doubling of an affine point and of the point at infinity).
  Each case is a polynomial identity modulo p (`p384/lemmas/RcbIds.antt`), checked by a
  normaliser by reflection (`p384spec/lemmas/Ring.antt`, proved sound) as a combination of
  hypotheses known to be 0 (the points' curve equations, x · x⁻¹ = 1); the cofactors are found
  by `tools/curve_identities.py` and checked by AnTT. What makes Z3 nonzero modulo p, the
  completeness, is that p is prime (`p-prime`, `p384spec/lemmas/Primality.antt`) and that no
  point of the curve has y = 0 (`y-nonzero`, from `no-root`: x³ − 3x + b has no root modulo p,
  since 1 is a combination of it and x^p − x, with x^p reduced modulo the cubic by the kernel,
  `p384spec/lemmas/Curve.antt`).
- `GroupLaws` (`p384spec/lemmas/Window.antt`): the sum of two points of the curve is one, and
  the twin's addition is associative on them. Given it, the twin's window computes dQ as SEC 1
  defines it, Q added to itself d times. The `twin` and `affine` clauses do not assume it: they
  state the window's answer. **It is proved**: `group-laws : GroupLaws`
  (`p384/lemmas/Assoc.antt`). Closure is `closed` (`p384spec/lemmas/Curve.antt`). For
  associativity, with three affine points written (x : y : 1), L = rcb_add (rcb_add P1 P2) P3
  stands for (P1 + P2) + P3 and R = rcb_add P1 (rcb_add P2 P3) for P1 + (P2 + P3) (`add-good`,
  twice), and X_L Z_R ≡ X_R Z_L and Y_L Z_R ≡ Y_R Z_L modulo p and the three curve equations
  (`chain-cross-X`, `chain-cross-Y`, `p384/lemmas/AssocIds.antt`), so that they stand for the
  same point (`same-point`); the formulas being complete, only the point at infinity needs a
  case of its own, where associativity holds by the twin's definition. That identity is too
  large for one declaration (its cross products have about 13,000 terms, and its cofactors as a
  combination of the curve equations about 16,700), so `tools/assoc_identities.py` cuts it in
  three layers: L's and R's coordinates as sums of P3's monomials times 61 coefficients in P1
  and P2; the cross differences, with the coefficients as unknowns, reduced by P3's equation;
  and 36 bilinear forms in the coefficients, each 0 modulo the equations of P1 and P2, checked
  by a normaliser that reduces y² to x³ + a x + b as it compares (`ring-red`,
  `p384spec/lemmas/RingCurve.antt`, proved sound), so that no cofactor is written. The largest
  takes 33.5 million of the kernel's 50 million steps.

## The contracts of ECDSA

Their contracts, as built (`p384/src/ecdsa.rt`):

```
pub fn sign(secret: &[u8; 48], message: &[u8], signature: &mut [u8; 96]) -> bool
    ensures { elim (specs.sign_rcb secret.now message.now) [
                None ↦ (result ≡ false) × (signature.new ≡ replicate 96 0)
              | Some v ↦ (result ≡ true) × (signature.new ≡ v) ] }
    ensures twin { RcbLaws → elim (ecdsa.sign secret.now message.now) [ the same two cases ] }
    ensures affine { elim (ecdsa.sign secret.now message.now) [ the same two cases ] }

pub fn signature_to_der(signature: &[u8; 96], out: &mut [u8; 104]) -> usize
    ensures length { result ≡ length (ecdsa.der_of_raw signature.now) }
    ensures bytes { out.new ≡ ecdsa.der_of_raw signature.now ++ replicate (104 - result) 0 }
    ensures bound { result ≤ 104 }

pub fn verify(public: &[u8; 97], message: &[u8], signature: &[u8; 96]) -> bool
    ensures { result ≡ specs.verify_rcb public.now message.now signature.now }
    ensures twin { RcbLaws → result ≡ ecdsa.verify public.now message.now signature.now }
    ensures affine { result ≡ ecdsa.verify public.now message.now signature.now }

pub fn verify_der(public: &[u8; 97], message: &[u8], signature: &[u8]) -> bool
    ensures { result ≡ specs.verify_der_rcb public.now message.now signature.now }
    ensures twin { RcbLaws → result ≡ ecdsa.verify_der public.now message.now signature.now }
    ensures affine { result ≡ ecdsa.verify_der public.now message.now signature.now }

pub fn public_key_valid(public: &[u8; 97]) -> bool
    ensures { result ≡ ecdsa.public_key_valid public.now }
```

`ecdsa.*` is the ECDSA twin (`p384spec/specs/Ecdsa.antt`): FIPS 186-5's signing and
verification, RFC 6979's HMAC_DRBG, the DER encoding and its strict decoding, on rattle-sha2's
SHA-384 and HMAC twin and on P384.antt's curve. `specs.sign_rcb`, `specs.verify_rcb` and
`specs.verify_der_rcb` (`p384/specs/Ecdsa.antt`) are the same with the code's scalar
multiplications (the RCB window, and u1 G + u2 Q as one RCB addition). The `twin` clauses
follow from the first ones by `sign-is-twin`, `verify-is-twin` and `verify_der-is-twin`
(`p384/lemmas/SignTwin.antt`, `VerifyTwin.antt`), proved for every input given `RcbLaws`,
and the `affine` clauses from those with `rcb-laws` (`p384/lemmas/Affine.antt`: `sign-affine`,
`verify-affine`, `verify_der-affine`); reading the twin's window as SEC 1's kP needs
`GroupLaws`, as for ECDH, which is proved. No other hypothesis is assumed. `signature_to_der` and `public_key_valid` involve no curve arithmetic and are
proved against the twin directly.

## The claims

| Claim | Status | Where |
|---|---|---|
| `public_key` and `ecdh` compute `public_key_rcb` and `ecdh_rcb` for every input, writing zeros when they return false | **Proved** | `p384/src/ecdh.rt`, `p384/proofs/Ecdh.antt` |
| `public_key_rcb` and `ecdh_rcb` are the twin's `public_key` and `ecdh` for every input: the tables, digits, selections, windows, decoding and encodings agree (`ecdh-is-twin`, `public_key-is-twin` given `RcbLaws`; `ecdh-affine`, `public_key-affine` with it proved), so `public_key` and `ecdh` satisfy their `twin` and `affine` clauses | **Proved** | `p384/lemmas/Twin.antt`, `Affine.antt` |
| `RcbLaws`: the RCB formulas for a = −3, as transcribed, compute the twin's group law on points of P-384, in the twin's representation, with coordinates below p, and the sum is a point of the curve (`rcb-laws`). By cases of the twin's law, each a polynomial identity modulo p checked by a normaliser by reflection, with Z3 ≠ 0 from p prime and no point with y = 0 | **Proved** | `p384/lemmas/Laws.antt`, `RcbIds.antt`; `p384spec/lemmas/Ring.antt`, `Modp.antt`, `CurveIds.antt`, `Curve.antt` |
| p = 2^384 − 2^128 − 2^96 + 2^32 − 1 and n are prime (`p-prime`, `n-prime`): Pocklington certificates, chains of 12 and 13 down to primes below 10^10 (trial division), every check computed by the kernel; the chains are SafeCurves' (`tools/primality.py` regenerates and checks them). Fermat's little theorem for every prime (binomial theorem), so x^(p − 1) ≡ 1 (mod p) and k^(n − 1) ≡ 1 (mod n), and the twin's `finv` and `ninv` are inverses (`finv-inv`, `ninv-inv`) | **Proved** | `p384spec/lemmas/Primes.antt`, `Pocklington.antt`, `Primality.antt`, `Fermat.antt` |
| x³ − 3x + b has no root modulo p (`no-root`), so no point of the curve has y = 0 (`y-nonzero`) and P-384 has no point of order 2 | **Proved** | `p384spec/lemmas/Curve.antt` |
| The twin's `window_mul k P` (the window method) is `mul k P` (P added to itself k times, SEC 1 §2.2.1's definition of kP), for every k below 2^384 and point P of the curve (`window-is-mul` given `GroupLaws`; `window-is-mul-proved` with it proved) | **Proved** | `p384spec/lemmas/Window.antt`, `p384/lemmas/Assoc.antt` |
| `GroupLaws`: closure, that the twin's sum of two points of the curve is one (`closed`) | **Proved** | `p384spec/lemmas/Curve.antt` |
| G has order n: the twin's window gives nG = O (`window-nG`, by the kernel); nG = O as SEC 1 defines it (`nG-proved`), dG ≠ O for every d in [1, n − 1] (`dG-nonzero-proved`, from n prime), so the twin's `public_key` gives a key for every valid d (`public_key-valid-proved`) and `public_key` returns true for it (its `succeeds` clause; `keyed` states it given `GroupLaws`) | **Proved** | `p384spec/lemmas/Order.antt`, `p384/lemmas/Assoc.antt`, `Affine.antt`, `p384/src/ecdh.rt` |
| `GroupLaws`: associativity of the twin's `add` on points of the curve (`assoc`; `group-laws : GroupLaws`), from the cross-multiplied identity of the complete formulas modulo the curve equations, in three layers of generated identities, the last checked by a normaliser that reduces by the curve equation (proved sound) | **Proved** | `p384/lemmas/Assoc.antt`, `AssocIds.antt`; `p384spec/lemmas/RingCurve.antt` |
| The scalar multiplication `scalar_mul` computes `rcb_window_mul` of the scalar's integer and the point's elements: its table, its digits from the scalar's words, its scan of the table by masks and its windows are the twin's (loop invariants) | **Proved** | `p384/src/scalar.rt`, `p384/proofs/Window.antt`, `Tables.antt`, `Masks.antt`, `Scalar.antt` |
| The point formulas `curve::add` and `curve::double` compute `rcb_add` and `rcb_double`: each of their 43 and 34 field operations is the twin's operation on the elements that its words stand for | **Proved** | `p384/src/curve.rt` |
| Decoding and validation: `decode_point` accepts 97 octets exactly when the twin's checks hold (first octet 04, x < p, y < p, on the curve), and then gives (x : y : 1) in the Montgomery domain; the private key is accepted exactly when it is in [1, n − 1]; `to_affine` gives X/Z and Y/Z, or reports Z = 0; the encodings are SEC 1's | **Proved** | `p384/src/ecdh.rt`, `p384/src/field.rt`, `p384/proofs/Bytes.antt` |
| The field: fiat's `mul`, `square`, `add` and `sub` take words below p to words below p, and compute `a · b · R⁻¹`, `(a + b)`, `(a + p − b)` modulo p, with R⁻¹ = 2^−384 mod p written out; and so the twin's `fmul`, `fadd` and `fsub` on the elements that the words stand for. Each round of the Montgomery multiplication is proved to add a row and a multiple of p and divide by 2^64. `to_montgomery`, `from_montgomery`, the inversion (`invert` gives the twin's `finv`, x^(p − 2), by a chain of 385 squarings and 14 multiplications), the big-endian conversions and the comparisons are proved too | **Proved** | `p384/src/fiat.rt`, `p384/src/field.rt`, `p384/proofs/Fiat.antt`, `Mont.antt`, `Arith.antt`, `Field.antt` |
| ECDSA: `ecdsa::sign`, `verify` and `verify_der` compute `sign_rcb`, `verify_rcb` and `verify_der_rcb` for every input, `sign` writing zeros when it returns false; `signature_to_der` gives the twin's DER encoding and its length; `public_key_valid` is the twin's validation. Inside: RFC 6979's HMAC_DRBG over rattle-sha2's proved `hmac_sha384` (each HMAC's input proved octet for octet), the candidates' loop (invariant: the twin's remaining attempts), r = x mod n and s = k⁻¹ (e + r d) mod n in the Montgomery domain, the strict DER decoder (accepting exactly what the twin's re-encoding check accepts) | **Proved** | `p384/src/ecdsa.rt`, `signing.rt`, `verifying.rt`, `der.rt`; `p384/proofs/Signing.antt`, `Verifying.antt`, `Der.antt`, `DerCode.antt` |
| `sign_rcb`, `verify_rcb` and `verify_der_rcb` are the twin's `sign`, `verify` and `verify_der` for every input (`sign-is-twin` and the others given `RcbLaws`; `sign-affine`, `verify-affine`, `verify_der-affine` with it proved), so the ECDSA functions satisfy their `twin` and `affine` clauses | **Proved** | `p384/lemmas/SignTwin.antt`, `VerifyTwin.antt`, `Affine.antt` |
| Arithmetic modulo n: fiat's `p384_scalar_64.rs` `mul`, `square`, `add` and `sub`, ported as the field's are, take words below n to words below n and compute the twin's `nmul`, `nadd` and `nsub` on the integers that Montgomery-domain words stand for; `to_montgomery`, `from_montgomery`, `reduce_once` (x mod n for any 384-bit x) and `invert` (the twin's `ninv`, k^(n − 2), by square-and-multiply over the bits of the constant n − 2) are proved too | **Proved** | `p384/src/fiatn.rt`, `p384/proofs/FiatN.antt`, `MontN.antt`, `p384spec/lemmas/PowN.antt` |
| All of `p384` is `#[total]`: no panic, every index in bounds, every loop terminates, no arithmetic overflows (fiat's additions of top words included). Every precondition, words below p and points in range, is a `requires`, proved at every call | **Proved** | `p384/src/`, `p384/proofs/` |
| The twin gives the published answers: all 25 CAVP P-384 vectors (public key and shared secret), all 790 Wycheproof tests of the raw-point file, G on the curve, nG = O and (n − 1)G = −G. The code's specification gives the same answers on the same 815 inputs, and the same nG and (n − 1)G. On 14 given inputs it gives what `RcbLaws` asks, coordinates below p standing for the twin's sum (nG as (0 : Y : 0) with Y ≠ 0, G + (−G), the point at infinity and points scaled by constants, and the doubling and self-addition of three points, among them one with x = 0 and one with y = 1); and on those three points its doubling and its addition of the point to itself give the same affine point | **Proved**, by `refl`: AnTT's kernel runs the twin, in `bazel build //p384spec/kats //p384/kats` | `p384spec/kats/`, `p384/kats/` |
| The ECDSA twin gives RFC 6979 A.2.6's answers for P-384 with SHA-384: the public key, and for "sample" and "test" each HMAC of the DRBG, k, R = kG, the signature, its verification as r ‖ s and in DER, and a wrong message rejected (31 theorems); `bits2octets` at n − 1, n and n + 1 (3); a retry of RFC 6979 step h.3, on fixed K and V with e chosen so that the first candidate fails, its expected values computed by an independent transcription of the step (8); its DER encoding and strict decoding give 21 chosen answers, non-DER BER encodings rejected. The code's specification gives the same answers to the RFC 6979 statements and the retry (37 theorems) | **Proved**, by `refl`, each signature in pieces under the kernel's default step limit, put together with `ap` | `p384spec/kats/specs/Ecdsa.antt`, `Der.antt`, `p384/kats/specs/Ecdsa.antt` |
| The twin says what SP 800-186, SP 800-56A, SEC 1, RFC 9846, FIPS 186-5, RFC 6979 and RFC 3279 say | **Reviewed** line by line | [docs/SPEC-REVIEW.md](SPEC-REVIEW.md) |
| The test driver, linked with `p384`, is a whole program whose MIR has no undefined behavior for any input, and whose executable refines that MIR, up to the aborts for lack of a resource that the backend theorem allows | **Proved**: the driver's verdict | `cli/` |
| The driver parses requests, prints answers in hex, exits 2 at a malformed request and 1 at input that is not UTF-8, and prints `invalid` when a function returns false (and not the zeros, which only the proof covers) | **Tested only** | `tests/` |
| The code runs in constant time | **Not claimed.** The port keeps its sources' branch-free shape on secret data, and the machine code of the scalar multiplication and field operations was read in the driver as built before ECDSA (fb8bf19); the ECDSA code's has not been ([docs/PORTING.md](PORTING.md#constant-time)); Rattle makes no claim about timing | [docs/PORTING.md](PORTING.md#constant-time) |

`public_key`'s first two clauses say that it returns false when d is not in [1, n − 1] or dG
is the point at infinity, as the specifications' `none` does. The second case is proved never
to arise: n is prime, the twin's window gives nG = O (`window-nG`), and with `GroupLaws`
proved that is SEC 1's nG and no d in [1, n − 1] gives dG = O (`dG-nonzero-proved`), which
`public_key`'s `succeeds` clause states: for a valid d it returns true. Likewise `ecdh`
returns false on dQ = O as SP 800-56A §5.7.1.2 says, which never happens for a valid d and a
valid Q, since the curve's group has n points (h = 1); that count is not proved here, so no
clause states it.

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
- for the `affine` and `succeeds` clauses, nothing more: `RcbLaws` and `GroupLaws` are proved,
  so the twin's window is kP as SEC 1 defines it.

Nothing else in `specs/`, `lemmas/` or `proofs/` needs reading, since AnTT checks it; the
Python that writes `Primality.antt`, `CurveIds.antt`, `RcbIds.antt` and `AssocIds.antt`
(`tools/primality.py`, `tools/curve_identities.py`, `tools/assoc_identities.py`) is not trusted
either, since a wrong certificate, cofactor or coefficient is refused. The
claims also rest on rattle-sha2's proofs of `sha384` and `hmac_sha384` against its twin, at the
commit that `MODULE.bazel` pins; building `p384` checks those proofs too, as it checks every
crate below it. Rattle's
AnTT runs with the built-in `nat` extension, which computes on natural numbers natively. That
is part of what you trust, especially for the KATs, which run the twin, and for the many proof
steps that compute with 384-bit numbers. Beyond that, the claims rest on Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT, and a model of x86 and Linux.
