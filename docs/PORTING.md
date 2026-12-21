# Porting notes: fiat-crypto's P-384 field and AUCurves' P-384 group, to Rattle

The library `p384` has three origins:

- **The field GF(p)** (`p384/src/fiat.rt`) is ported from fiat-crypto's
  `fiat-rust/src/p384_64.rs` at commit `88d4884b1206`
  ([third_party/fiat-crypto/p384_64.rs](../third_party/fiat-crypto/p384_64.rs)): Rust that
  fiat-crypto generated from its Coq-verified word-by-word Montgomery template, for
  p = 2^384 − 2^128 − 2^96 + 2^32 − 1, 64-bit words and R = 2^384. **Arithmetic modulo n**,
  the order of G (`p384/src/fiatn.rt`), is ported from `p384_scalar_64.rs` at the same commit
  ([third_party/fiat-crypto/p384_scalar_64.rs](../third_party/fiat-crypto/p384_scalar_64.rs)),
  the same template's output for n.
- **The group** (`p384/src/curve.rt`, `p384/src/scalar.rt`) is ported from AUCurves'
  `p384-safe-rust` at commit `f1df41d1d9c2`
  ([third_party/aucurves/p384-safe-rust/](../third_party/aucurves/p384-safe-rust/)): the
  point addition and doubling from `src/g1_a3_extracted.rs`, Rust that Rocq extracted for the
  a = −3 complete formulas of Renes, Costello and Batina (EUROCRYPT 2016), Algorithms 4 and 6; and the
  scalar multiplication from `src/group.rs`, the hand-written constant-time 4-bit window
  `g1_scalar_mul`, with the helpers that it calls and the Montgomery-domain constants.
- **Written here**, with no source to port: the inversion by Fermat's little theorem, the
  big-endian conversions of SEC 1, the comparisons that validation needs (`p384/src/field.rt`),
  the inversion and reduction modulo n (`p384/src/fiatn.rt`), the public interface with its
  decoding and validation (`p384/src/ecdh.rt`), and all of ECDSA: signing with RFC 6979's k
  (`p384/src/signing.rt`), verification (`p384/src/verifying.rt`), the DER encoding and its
  strict decoding (`p384/src/der.rt`), and the public module (`p384/src/ecdsa.rt`). AUCurves
  has an ECDSA of its own, which this port does not use; SHA-384 and HMAC-SHA-384 are
  rattle-sha2's, called through its public functions.

The port keeps the sources' names, statements and order wherever it can, so that the two can be
read side by side. What changed, and why, follows. `python3 -I tools/check_port.py` checks some
of the claims below mechanically, as a comparison of text; its docstring says exactly what it
compares and what it leaves out. For fiat, it inlines the port's calls of `mul_round0`,
`mul_round` and `reduce` (each round's loads of the accumulator replaced by the words that the
round before returned, in the order returned) and compares each of `mul`, `add`, `sub` and
`nonzero` so rebuilt with fiat's function, statement by statement, the stores to `out1`
included, up to a consistent renaming of variables; and fiat's square with its mul. It does the
same for `fiatn.rt`'s `mul`, `add` and `sub` against `fiat_p384_scalar_mul`, `_add` and `_sub`,
and checks that the scalar file's helpers and `nonzero` are the p file's, up to their names,
and that `fiatn.rt`'s constants are fiat's words. For AUCurves, every line of the two extracted
point functions and of the port's must be of a known form, and it compares their field
operations with operands and order (43 and 34), their variables, which coordinate each input is
read from and each output written from, and the `cB` literal with `B_MONT`. It does not compare
`fiat.rt`'s port of fiat's helpers (`addcarryx_u64` and the others, described in the table
below), the constants other than `B_MONT` and `fiatn.rt`'s (whose values are proved), or the
scalar multiplication; those were compared by reading.

## What the sources claim, and what this port relies on

**fiat-crypto.** Each function of `p384_64.rs` comes with fiat-crypto's statement of what it
computes (its doc comment: preconditions such as `0 ≤ eval arg1 < m`, and postconditions such
as `eval (from_montgomery out1) mod m = (eval (from_montgomery arg1) * eval (from_montgomery arg2)) mod m`),
which fiat-crypto proves in Coq of its template. This port does not rely on those proofs: it
proves the ported functions again, in Rattle, against the twin ([CLAIMS.md](CLAIMS.md#the-claims)).

**AUCurves.** Its README describes the field configurations, the group code and the tests, and
does not say what is proved in Rocq. The headers of its source files do:

- `g1_a3_extracted.rs`: "Emitted by Rocq from the borrow-checked rust_cmd_ed bodies
  `p384_g1_add_a3_body` / `p384_g1_double_a3_body` … (borrow certificates … Qed)", the a = −3
  specialisations of RCB Algorithms 4 and 6, "derived in Rocq by
  `src/Bedrock/Group/CurveAdd/CurveAddA3.v` and `…/CurveDoubleA3.v` and proved equal to the
  general-a chain at a = −3 by `src/Bedrock/Group/CurveAdd/CurveA3Equiv.v`". So, as AUCurves
  states it: the extracted text is the printout of a Rocq term that passed its borrow
  checker, and the a = −3 chains of field operations equal the general-a chain (RCB
  Algorithm 1). That holds as a polynomial identity for the addition, but not for the
  doubling on every input: the independent review found that the general-a addition of P to
  itself and the a = −3 doubling agree in X and Y, and that their Z differ by
  6Y(X³ − 3XZ² + bZ³ − Y²Z), which is 0 on the curve and not off it: for (0 : 1 : 1), the
  general addition gives Z = 2 + 6b and the doubling Z = 8. The equality that this repository
  needs, on points of the curve, holds.
  The Rocq sources were not inspected (below), so what `CurveA3Equiv.v` proves, and under
  which hypothesis, is not known here.
- `group.rs`: `g1_add_a3` and `g1_double_a3` are "transcribed from the Rupicola derivations"
  above; `g1_add_general_a` is "a line-by-line transcription of the Qed-proved bedrock2
  function body in `src/Bedrock/Curve/P256_G1_Add_Spec.v`"; the curve constants "are validated
  jointly by the tests". The constant-time window `g1_scalar_mul` that this port uses is
  hand-written, and nothing in AUCurves states a proof of it.
- `scalar_mul_extracted.rs`: a w = 4 wNAF driver that AUCurves' Rocq development
  (`P384_wNAF_Instance.p384_wnaf_single_full`, Qed) proves computes kP. It is not constant
  time (its header says so) and is not used here.
- `lib.rs`: the Bernstein–Yang inversion of `safegcd-rs`, "verified against the convergence
  certificate in `src/Arithmetic/safegcd/divsteps_p384_half.v`". Not used here.

The Rocq sources that these headers cite (`src/Bedrock/…`) are not in the snapshot pinned in
[SOURCES.md](../SOURCES.md), so the statements above are AUCurves', quoted, and were not
checked. In particular nothing in the snapshot states that the RCB formulas compute the group
law. The RCB paper (Renes, Costello and Batina, EUROCRYPT 2016, ePrint 2015/1060) argues in
§3, from Bosma and Lenstra's Theorem 2, that the addition law is complete when the curve has
no point of order 2, and gives the a = −3 formulas as Algorithms 4 and 6. This port proves the
code equal to the twin's transcription of the extracted chains (`p384/specs/Rcb.antt`), and,
separately, that the whole ECDH equals the twin's affine one given `RcbLaws`, which asks more
than the paper's result: that the transcribed chains compute the law, in the twin's
representation, with coordinates below p. `RcbLaws` is now proved for P-384
(`p384/lemmas/Laws.antt`), so that equality holds with no hypothesis
([CLAIMS.md](CLAIMS.md#the-two-hypotheses)).

## fiat-crypto's field (`p384/src/fiat.rt`)

| fiat-crypto | Rattle port | Why |
|---|---|---|
| `fiat_p384_addcarryx_u64(out1, out2, arg1, arg2, arg3)`, `subborrowx`, `mulx` and `cmovznz` write their results through `&mut` | They return them: `let (x19, x20): (u64, u8) = addcarryx_u64(0x0, x18, x15);` | The same values, without a borrow per result. The statement order and names are fiat's. |
| `fiat_p384_subborrowx_u64` computes `arg2 − arg1 − arg3` in `i128`, takes the borrow from an arithmetic shift and two casts | `(arg2 as u128).wrapping_sub(arg1 as u128).wrapping_sub(arg3 as u128)`; the borrow is bit 64, the word the low 64 bits | Two's complement makes the bits the same; Rattle's proofs of the unsigned form are shorter. The contract states the result: `result.0 + arg1 + arg3 ≡ arg2 + 2^64 · result.1`, with a borrow of 0 or 1. |
| `fiat_p384_cmovznz_u64` builds its mask through `i2`, `i1` and `i128` casts | `0u64.wrapping_sub(x1 as u64)`; `!(!arg1)` and the final `(x2 & arg3) \| ((!x2) & arg2)` are kept | The same mask, all ones or zero, with no branch. |
| `(*IndexConst(arg2).index(5))` | `arg2[5]` | `IndexConst` exists only for `const fn` in Rust. |
| `fiat_p384_mul`: six rounds of word-by-word Montgomery multiplication, unrolled (251 statements once its out-parameters are read as tuples; variables `x1` to `x473`), then a conditional subtraction of p | `mul_round0` (round 1: fiat's statements `x7` to `x68`), `mul_round` (round 3: statements `x146` to `x222`, with their names) called for rounds 2 to 6, and `reduce` (statements `x454` to `x473`); `mul` reads `arg1`'s words as `x1` to `x6` and calls them in turn | Rounds 2 to 6 are the same 40 statements with other names: renaming each round's variables in the order they first appear gives the same text for rounds 3 to 6, and round 2 differs only in reading `(x68 as u64)` where the others read the sum of carries of the round before. That cast moves from round 2's addition to round 1's return, which is the seventh word of the accumulator that every later round takes. Each round is then proved once: it adds a row and a multiple of p and divides by 2^64. The arithmetic is fiat's, statement for statement; only the grouping into functions and the passing of seven words between them are new. |
| `fiat_p384_square` | `mul(out1, arg1, arg1)` | fiat's square is its mul with `arg1` for `arg2`: substituting `arg1` for `arg2` in `fiat_p384_mul`'s text gives `fiat_p384_square`'s, character for character (checked). |
| `fiat_p384_add` | Its twelve statements of addition, then `reduce` on `[x1, x3, x5, x7, x9, x11, (x12 as u64)]` | Its last twenty statements, the subtraction of p with borrow and the selection by mask, are those of `fiat_p384_mul`'s end, with `(x12 as u64)` for `x453`. |
| `fiat_p384_sub`, `fiat_p384_nonzero` | The same statements | |
| `fiat_p384_to_montgomery`, `fiat_p384_from_montgomery` | `field::to_montgomery` and `field::from_montgomery` call `mul` with R² mod p and with 1 | fiat's two are the same multiplications with the constant folded in, so they compute the same function (their postconditions say so), by other instructions. Calling `mul` saves proving two more 400-line functions. |
| `fiat_p384_to_bytes`, `fiat_p384_from_bytes` (little-endian, byte by byte) | `field::to_bytes` and `field::from_bytes`, big-endian, by `u64::to_be_bytes` and `u64::from_be_bytes` on each 8-byte group | SEC 1 §2.3.5 and §2.3.6, and so TLS (RFC 9846 §4.3.8.2), are big-endian. |
| `fiat_p384_opp`, `selectznz`, `set_one`, `msat`, `divstep`, `divstep_precomp` | Not ported | ECDH needs none of them. The check that d is below n uses `subborrowx_u64` against n's words (`field::lt`). `p384_scalar_64.rs`, arithmetic modulo n, is ported in `fiatn.rt` (below). |
| No contracts | `requires` and `ensures` on every function: words below p in and out, and the value both as the Montgomery equation (with R⁻¹ written out) and as the twin's operation on the elements that the words stand for | The proofs need them; [CLAIMS.md](CLAIMS.md) says what they claim. |

fiat's code has additions that are not modular: the top word of each row of products
(`x29 = (x28 as u64) + x8` and the like) and the sum of a round's last two carries (`x145`).
Rattle proves that none overflows; a row's is safe because the high word of a 64 × 64-bit
product is at most 2^64 − 2, which `mulx_u64` ensures.

## fiat-crypto's arithmetic modulo n (`p384/src/fiatn.rt`)

ECDSA computes modulo n, the order of G (FIPS 186-5 §6.4): s = k⁻¹ (e + r d) to sign, and
u1 = e s⁻¹ and u2 = r s⁻¹ to verify. `fiatn.rt` ports `p384_scalar_64.rs` as `fiat.rt` ports
`p384_64.rs`: the table above holds for it with n for p, except as below. Its contracts state
the words' value with R⁻¹ mod n written out (`specs.Rn_inv`) and, through `specs.neval`, the
twin's `nadd`, `nsub`, `nmul` and `ninv` (`p384spec/specs/ModN.antt`).

| fiat-crypto | Rattle port | Why |
|---|---|---|
| `fiat_p384_scalar_addcarryx_u64`, `subborrowx`, `mulx` and `cmovznz`; `fiat_p384_scalar_montgomery_domain_field_element` | `fiat.rt`'s helpers and `fe`, imported | The scalar file's helpers are the p file's, comments included, character for character once the prefix `fiat_p384_scalar_` is read as `fiat_p384_` (checked). |
| `fiat_p384_scalar_mul` | `mul_round0`, `mul_round` (rounds 2 to 6) and `reduce`, as in `fiat.rt` | `fiat_p384_mul`'s 251 statements but for constants: each reduction step multiplies the low word by −n⁻¹ mod 2^64 = `0x6ed46089e88fdc45`, where p's multiplies by `0x100000001`, then by n's six words, and the last statements subtract n (checked against fiat's text). The rounds and their proofs (`proofs/FiatN.antt`, `proofs/MontN.antt`) are `fiat.rt`'s, with n for p. |
| `fiat_p384_scalar_square`, `_add`, `_sub` | `mul(out1, arg1, arg1)`; add's twelve statements, then `reduce`; sub's statements | As for p (checked). |
| `fiat_p384_scalar_nonzero` | Not ported: `fiat::nonzero` serves | Its statement is `fiat_p384_nonzero`'s (checked): whether six words are zero does not depend on the modulus. |
| `fiat_p384_scalar_to_montgomery`, `_from_montgomery` | `fiatn::to_montgomery` and `fiatn::from_montgomery` call `mul` with R² mod n (`R2`) and with 1 | As `field.rt` does for p. `R2` is the six words by which fiat's `to_montgomery` multiplies (checked); its value is proved by `to_montgomery`'s contract. |
| `fiat_p384_scalar_set_one`, `msat` | The constants `ONE_MONT` and `N_MINUS_2` | `set_one`'s words, and `msat`'s n less 2 (checked); the proofs of `invert` and `exponent_bit` prove their values. |
| `fiat_p384_scalar_opp`, `selectznz`, `to_bytes`, `from_bytes`, `divstep`, `divstep_precomp` | Not ported | `field::to_bytes` and `field::from_bytes` serve for any integer below 2^384, and are big-endian as SEC 1 asks. The inversion is Fermat's (below). |

Written here, in `fiatn.rt`:

- **Inversion modulo n** (`fiatn::invert`): x^(n − 2), the twin's `ninv`, by square-and-multiply
  over the 384 bits of n − 2 from the top: a loop of 384 turns, each a squaring and, when the
  bit is 1, a multiplication by x; 384 squarings and 288 multiplications in all. The `if` reads
  bit 383 − j of the constant n − 2 (`exponent_bit`: word (383 − j) / 64 of `N_MINUS_2`, shifted
  and masked). One loop invariant proves it: after j turns, the accumulator stands for x to the
  power of the top j bits of n − 2. A fixed chain like `field::invert`'s would take fewer
  multiplications (the top 194 bits of n − 2 are ones), with a proof step for each link; the
  loop was preferred for its single invariant.
- **Reduction modulo n** (`fiatn::reduce_once`): the integer of any six words modulo n, outside
  the Montgomery domain, by `reduce`'s statements on the words with a seventh word of 0. An
  integer below 2^384 is below 2n, so one subtraction of n, selected by fiat's mask, is enough.
  For integers such as ECDSA's e and r, which are below 2^384 but not always below n.

## AUCurves' point formulas (`p384/src/curve.rt`)

| AUCurves | Rattle port | Why |
|---|---|---|
| `p384_g1_add_a3_extracted(out, arg0, arg1)` and `p384_g1_double_a3_extracted(out, arg0)` on `[u8; 144]` buffers (X ‖ Y ‖ Z, 48 little-endian Montgomery bytes each), with `&mut` arguments | `curve::add(out, arg0, arg1)` and `curve::double(out, arg0)` on `point = (fe, fe, fe)`, the arguments `&` | The extracted functions only read their arguments. Six words for each coordinate in place of 48 bytes: the same little-endian layout, the type of fiat's field. |
| The coordinates copied out of the buffers by loops of 48 bytes | `let X1: fe = arg0.0;` and so on | The same copies, as values. |
| `cB.copy_from_slice(&[204u8, 45u8, …])` | `let cB: fe = field::B_MONT;` | The same 48 bytes read as six little-endian words: b in the Montgomery domain, AUCurves' `B_MONT` in `group.rs`. Its value is proved, as is every constant's. |
| 50 temporaries declared zeroed, then 43 (34) calls `unsafe { p384_fp_mul(t0.as_mut_ptr(), X1.as_ptr(), X2.as_ptr()) }` through raw-pointer shims (`extracted_leaves.rs`) that load and store the buffers | The same temporaries, declared zeroed, and the same calls, in the same order, as `fiat::mul(&mut t0, &X1, &X2)` | No raw pointers: the shims only convert between the byte buffers and fiat's words. |
| The result copied into `out` by loops | `*out = (X3, Y3, Z3)` | The same copy. |

## AUCurves' scalar multiplication (`p384/src/scalar.rt`)

| AUCurves `group.rs` | Rattle port | Why |
|---|---|---|
| `g1_scalar_mul(k: &[u64; 6], p: &G1) -> G1` | `scalar_mul(out: &mut point, k: &fe, p: &point)` | The same scalar, six little-endian words below 2^384, not reduced modulo n. |
| `VAR_W`, `VAR_WINDOWS`, `VAR_TSIZE` | The literals 4, 96 and 15 | The port fixes the width. |
| `t[j - 1] = if j % 2 == 0 { g1_double(&t[j / 2 - 1]) } else { g1_add(&t[j - 2], p) }` | The source entry copied to a local, then `curve::double(&mut t[j - 1], &half)` or `curve::add(&mut t[j - 1], &before, p)` | Rattle's borrows, like Rust's, forbid writing one entry of `t` while lending another. |
| `var_digit(k, i)`: four steps, each testing `idx < 384` and adding bit `idx` of k | `(k[i / 16] >> ((i % 16) * 4)) & 15` | With a width of 4 the test always holds, and the four bits lie in one word. The value is the same (proved: `twin.digit`, bits 4i to 4i + 3 of k). i is a loop counter. |
| `ct_select_limbs_mask`: a `while` loop over six words | The six statements written out | The same statements. |
| `ct_eq_mask`, `g1_identity`, the scan of the table, `acc = if top { sel } else { g1_add(&acc, &sel) }` | The same, the last as an `if` with a copy of `acc` | |
| `ONE_MONT`, `A_MONT`, `B_MONT`, `GX_MONT`, `GY_MONT` | The same words, in `field.rt` | Each is proved to stand for 1, a = p − 3, b, Gx and Gy. |
| `g1_is_on_curve_affine`, comparing words with `==` | `ecdh::on_curve`, with the same multiplications and additions, comparing by fiat's subtraction and `nonzero` | The same test on canonical words; its inputs are public. |
| `g1_scalar_mul_base` (a fixed-base comb with a 2,400-line table), `g1_add_general_a`, the wNAF of `scalar_mul_extracted.rs` and `wnaf.rs`, `fp_inv` (Bernstein–Yang), `g1_to_affine` | Not ported | `public_key` uses the variable-base window with G, which is slower than the comb but has no table to check. The wNAF is not constant time. The inversion is Fermat's (below). `ecdh::to_affine` does what `g1_to_affine` does, with that inversion. |

## Written here

- **Inversion** (`field::invert`): x^(p − 2) by a fixed chain of 385 squarings and 14
  multiplications, as rattle-x25519's `finv` is: x_k = x^(2^k − 1) for k = 2, 3, 6, 12, 15,
  30, 60, 120, 240, 255 and 32, then the bits of p − 2 below the top 255 (a zero, 32 ones, 64
  zeros, 30 ones, a zero and a one). It is proved step by step, each step's exponent stated,
  and its last step gives the twin's `finv`. Bernstein–Yang's divsteps would need a proof of
  their convergence; a fixed chain needs only the laws of exponents. It runs once per call.
- **Bytes** (`field::from_bytes`, `field::to_bytes`): six big-endian words of 8 bytes, the
  last 8 bytes holding the lowest word.
- **Comparisons** (`field::lt`, `field::equal`): the borrow out of a subtraction, by fiat's
  `subborrowx_u64`, for x < p, y < p and d < n; and equality of two canonical elements as a
  difference that is zero.
- **The interface** (`ecdh.rt`): `public_key` and `ecdh` as SP 800-56A §5.6.1.2 and §5.7.1.2
  and SEC 1 §2.3.3–§2.3.4 say, with partial public-key validation (SP 800-186 D.1.1.1). They
  write zeros when they return false.
- **Signing** (`signing.rt`): FIPS 186-5 §6.4.1 with RFC 6979 §3.2's k, step by step as the
  twin has them: SHA-384 of the message; e reduced modulo n once (it is bits2octets(h1)'s
  integer too; the twin keeps e unreduced and reduces with the sum, which a lemma shows equal);
  RFC 6979 steps b to g with `sha2::hmac_sha384` on 145-octet inputs V ‖ 0x00 or 0x01 ‖
  int2octets(d) ‖ bits2octets(h1); then at most four candidates, each V = HMAC_K(V), k = its
  integer, R = kG by the window, r = x mod n by `fiatn::reduce_once`, s = k⁻¹ (e + r d) mod n
  in the Montgomery domain modulo n; after a failed candidate K = HMAC_K(V ‖ 0x00) and V =
  HMAC_K(V) under the new K (step h.3).
- **Verification** (`verifying.rt`): FIPS 186-5 §6.4.2: the key by `ecdh::decode_point`, r and
  s checked in [1, n − 1], w = s⁻¹, u1 = e w, u2 = r w, u1 G and u2 Q by the window and summed
  by one `curve::add`, then x mod n compared with r. Its inputs are public.
- **DER** (`der.rt`): the encoding writes each INTEGER from the first nonzero octet, with a 00
  before an octet of 128 or more; the decoding reads the lengths where DER puts them, rejects
  early only what can never re-encode to itself (a length over 49, sizes that do not add up),
  copies r and s, re-encodes them with the encoder, and accepts exactly when that gives the
  input back, octet for octet, as the twin's `der_decode` says.

## Constant time

Rattle proves nothing about timing. The port keeps the sources' branch-free shape where data
are secret: fiat's arithmetic has no branch and no data-dependent index; the selections are
masks (`cmovznz_u64`, `ct_select_limbs_mask`); the table entry for a digit is chosen by a scan
of all 15 entries with `ct_eq_mask`, so the addresses read do not depend on the digit; the
digit is read from word i / 16 of the scalar, i being a loop counter; the inversion is a fixed
chain. The source divides only by constants, of loop counters: i / 16 and i % 16 for the digit,
j / 2 and j % 2 for the table (`scalar.rt`), i / 64 and i % 64 for a bit of n − 2
(`fiatn::exponent_bit`). The inversion modulo n branches on bits of the public constant n − 2,
chosen by the loop counter, never on x; `fiatn::reduce_once` selects by fiat's mask. ECDSA's
signing and verification call `fiatn.rt`.

In the source, these branches depend on secret data:

- in ECDH, whether d is in [1, n − 1] (`public_key` stops early when it is not, and `ecdh`
  when d is not valid or the peer's point, which is public, is not), and whether the result
  of the scalar multiplication is the point at infinity (`to_affine`);
- in ECDSA's signing (`signing.rt`), whether d is valid (the answer is returned); whether a
  candidate k fails, k = 0 or k ≥ n tested before kG, R = O by `to_affine`, and r = 0 or s = 0
  tested after r and s are computed without branches; each fails with probability below
  2^−194, and the next candidate is then computed, so the time reveals how many candidates
  were tried. SHA-384 and HMAC-SHA-384 are rattle-sha2's, whose timing is not analysed here.

ECDSA's verification handles public data (the key, the message and the signature) and
branches on it.

Everything below is about one binary only: the driver as built before ECDSA was added
(commit fb8bf19, `bazel-bin/cli/p384cli`, SHA-256
`f919f4995f460a66dc667b6a327f3f2de933c5db8b328399026dcae636e7c195`). Its machine code was
read, function by function: `fiat::mul_round` and `fiat::add` have no conditional jump; `fiat::mul`,
`curve::add` and `curve::double` have one each, the check of the stack's limit at entry; the
conditional jumps of `scalar::scalar_mul` compare loop counters (the table's j, the window's i,
the scan's j) and the stack's limit, and the scan's selections are vector XORs and ANDs (`vxorps`, `vandps`); there
is no `div` or `idiv` instruction in any `p384::` function. Not done: a mechanical check of secret-dependent
timing (with a tool such as Valgrind's memcheck on secrets marked undefined), and a check of
the functions that the compiler inlined into the driver (`public_key`, `ecdh`,
`decode_point`). The driver built from the current code, with ECDSA, has not been read: none of
the machine code of `signing.rt`, `verifying.rt`, `der.rt` or `fiatn.rt`, and the observations
above establish no timing property of it. None of this is an analysis of what timing reveals.
Wipes are not attempted:
like its sources, the code leaves its temporaries on the stack, so the destruction of
intermediate values in SP 800-56A Rev. 3 §5.7.1.2 (steps 2 and 4) and of k and k⁻¹ in
FIPS 186-5 §6.4.1 step 10 is not implemented.

## Rust habits that cost time

- **`&mut` results.** fiat's out-parameters for single words made each call two borrows;
  tuples made the facts simpler.
- **Long straight-line functions.** Proving `fiat_p384_mul` as one function of 251 statements
  would have meant one goal with hundreds of facts; the rounds made three functions, of 32, 40
  and 13 statements, each proved once.
