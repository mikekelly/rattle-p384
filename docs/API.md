# The interface

The library `p384` exports two functions for ECDH and the module `ecdsa`; that is its whole
interface. What is proved of them is in [CLAIMS.md](CLAIMS.md); the driver that the tests run
is described in [TESTING.md](TESTING.md#the-driver).

## ECDH

```rust
pub fn public_key(secret: &[u8; 48], public: &mut [u8; 97]) -> bool
pub fn ecdh(secret: &[u8; 48], peer: &[u8; 97], shared: &mut [u8; 48]) -> bool
```

`public_key` gives the public key Q = dG of the private key d (48 octets, big-endian) as TLS
sends it, 04 ‖ x ‖ y, each coordinate in 48 big-endian octets. It returns false, and writes 97
zeros, if d is 0 or not below n (and would if dG were the point at infinity, which no such d
gives, since G has prime order n; its `keyed` clause proves that it returns true for every
valid d, given the associativity of the affine addition, [CLAIMS.md](CLAIMS.md#the-two-hypotheses)). `ecdh` gives the shared secret Z, the x-coordinate of dQ in 48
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

## ECDSA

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
departures are in [docs/SPEC-REVIEW.md](SPEC-REVIEW.md). It also returns false if d is 0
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
