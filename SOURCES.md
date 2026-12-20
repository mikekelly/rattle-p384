# Sources

Fetched on 20 December 2026, pinned to these commits. SHA-256 of each file follows.

- `third_party/fiat-crypto/`: https://github.com/mit-plv/fiat-crypto, commit 88d4884b1206, `fiat-rust/src/p384_64.rs` and `p384_scalar_64.rs` (Rust generated from Coq-verified templates: word-by-word Montgomery arithmetic modulo p and modulo the group order n), with `COPYRIGHT` and its three licence files. MIT OR Apache-2.0 OR BSD-1-Clause.
- `third_party/aucurves/`: https://github.com/AU-COBRA/AUCurves, commit f1df41d1d9c2, `p384-safe-rust/` (README, Cargo.toml, `src/`) and `LICENSE`: P-384 group arithmetic, including Rust extracted from Rocq for the a = −3 complete formulas of Renes, Costello and Batina (below). The repository's `LICENSE` is MIT; the crate's `Cargo.toml` declares `license = "Apache-2.0"`. `LICENSE-APACHE` is the Apache License 2.0 as published at https://www.apache.org/licenses/LICENSE-2.0.txt, added here because of that declaration; it is not a file of AUCurves.
- `testdata/wycheproof/`: https://github.com/C2SP/wycheproof, commit cb2308fa39a7, `testvectors_v1/ecdh_secp384r1_ecpoint_test.json` and `ecdh_secp384r1_test.json`, with Wycheproof's `LICENSE`. Apache License 2.0. The tests use the first. The second, with public keys wrapped in SubjectPublicKeyInfo, is kept but not used: its valid tests are the first file's, with the same keys, points and shared secrets (checked), and its other tests are about the ASN.1 encoding and explicit curve parameters, which this library does not parse.
- `testdata/cavp/ecccdhtestvectors.zip`: NIST CAVP, https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip (`KAS_ECC_CDH_PrimitiveTest.txt`, 2012), the ECC CDH primitive tests, including P-384. From the National Institute of Standards and Technology; NIST's distribution statement for such data, quoted from https://www.nist.gov/open/license, is in `third_party/nist/NOTICE.txt`.
- Read and cited, not copied (the twin is written from these; docs/SPEC-REVIEW.md cites their
  sections): NIST SP 800-186 (February 2023), https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf;
  NIST SP 800-56A Rev. 3 (April 2018), https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf;
  FIPS 186-5 (February 2023), https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf;
  SEC 1 version 2.0 (May 21, 2009), https://www.secg.org/sec1-v2.pdf;
  RFC 9846 and RFC 10024, https://www.rfc-editor.org/rfc/rfc9846.txt and https://www.rfc-editor.org/rfc/rfc10024.txt.
  The hashes below are of the files as read, fetched on 20 December 2026.
- Cited, not pinned: Joost Renes, Craig Costello and Lejla Batina, "Complete addition formulas
  for prime order elliptic curves", EUROCRYPT 2016 (LNCS 9665, Springer);
  IACR ePrint 2015/1060, https://eprint.iacr.org/2015/1060. This repository cites its §3, where
  the completeness of the addition law, on curves with no point of order 2, rests on Bosma and
  Lenstra's Theorem 2 (W. Bosma and H. W. Lenstra Jr., "Complete systems of two addition laws
  for elliptic curves", Journal of Number Theory 53, 1995), and its Algorithms 4 and 6, the
  formulas for a = −3. The paper proves that addition law; `RcbLaws` (p384/lemmas/Twin.antt)
  also asks that the transcribed chains compute it in the twin's representation, with every
  coordinate below p, which is this repository's obligation, not the paper's.
- Tools of the tests, not pinned in this repository: OpenSSL 3.5.5 and pyca/cryptography 46.0.5 (tests/openssl.py).

```
6c935d087a2992d0f092665400a2fa99c98db58d96fbe29368f8f48182bed9aa  third_party/fiat-crypto/COPYRIGHT
9eacbcb81be660840c714a560a9d65ba07913db98dd4baf969f78dd499fdd60f  third_party/fiat-crypto/LICENSE-APACHE
0c1240e29b4a2c528bcc3ccc38a98b1dba5e3e6b465da910208935f082e2ced6  third_party/fiat-crypto/LICENSE-BSD-1
0034712d5e97a4f5b900a160a5c19d582b740d8e0638b4e44fd07e7b492dcd13  third_party/fiat-crypto/LICENSE-MIT
f52d2dc1312383cfe9436c24d10301be4a968826102183d5ed9055edf07d0c4b  third_party/fiat-crypto/p384_64.rs
1b56a244228f49fbcd98382b6388c3ee9070d448c3c2670fb515f13db8d00412  third_party/fiat-crypto/p384_scalar_64.rs
5a2a86baa5fa5b69be64b293ac245848bb96c50191e10efd47e4ba72dcb4ed80  third_party/aucurves/LICENSE
cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30  third_party/aucurves/LICENSE-APACHE
4eac5cef894e4da106897b9ae481a6cfb9b98a80f73fca82a9e7dfa7ef906265  third_party/aucurves/p384-safe-rust/Cargo.toml
73856fb3ea481cfb527ed8494b9fdaa13a6a0b9c08ad36a86298da3c91de20a9  third_party/aucurves/p384-safe-rust/README.md
51e60abbfab9cdc33590b02804a8249ec13795b77a8d736a2153da671a976587  third_party/aucurves/p384-safe-rust/src/extracted_leaves.rs
cad617a0f885a5f9613fbde7668bf16e572e39f76bda864721cb6b1277bb63f9  third_party/aucurves/p384-safe-rust/src/g1_a3_extracted.rs
57d213079003ccb50328237f711722d7abef8d78ba41258e17282e907614ceb3  third_party/aucurves/p384-safe-rust/src/g1_extracted.rs
f6cabe111fb50e21306d98c2b028fd3df3957a0a7309652330700083f445001e  third_party/aucurves/p384-safe-rust/src/group.rs
ebaf4305ead643dfdd02116762bed565ee430adb2ac6fef4b4c8e53b86ecd3a7  third_party/aucurves/p384-safe-rust/src/group/g_table.rs
58db40c28d9a27a78006f40a849ed39636ac25d91b91de3962d92afef6f1ecdd  third_party/aucurves/p384-safe-rust/src/kat.rs
40bf675364790fba2b262b1cd6b24770f44bf35a93e5878590c6d554e48d85ea  third_party/aucurves/p384-safe-rust/src/lib.rs
961bc43b6a0b1fd7a322eedb3134cb674b16b37fe0dda56fe30757ad3f56229e  third_party/aucurves/p384-safe-rust/src/scalar_mul_extracted.rs
83bdd2ddf90dfafb32fa72a5a15c32e135da82db96e10b6a3228865b2ff85e53  third_party/aucurves/p384-safe-rust/src/wnaf.rs
58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd  testdata/wycheproof/LICENSE
ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3  testdata/wycheproof/ecdh_secp384r1_ecpoint_test.json
25a9c41573dbea97c5b4be2dd00369fa68dc37ac8f41807d8e16226d188ec6a7  testdata/wycheproof/ecdh_secp384r1_test.json
5fff092551f2d72e89a3d9362711878708f9a14b502f0dfae819649105b0ea39  testdata/cavp/ecccdhtestvectors.zip
53c7cf3340528aaa0a7bbeaef947f2099568192367d4341a7d4abceb55f78432  NIST.SP.800-186.pdf (read; not in this repository)
6b315e3a91012981f9a88ad62c97ea7d4b170a7746e713f34dd29538ee46f403  NIST.SP.800-56Ar3.pdf (read; not in this repository)
fbb9c7c2ba442f03c57b63b43c888311903c9d0f29f89b06efdebd9b619140c5  NIST.FIPS.186-5.pdf (read; not in this repository)
54687189af3de645756a30a801b596fd14c6566992c13bfd58eede399f324a89  sec1-v2.pdf (read; not in this repository)
b1bee06a814f92ca4677c85b97519be53869b2bf8edc79ade955fb51c0402b17  rfc9846.txt (read; not in this repository)
5efcfacef53549ec4ff57450dfec28085b34cf3f34d829c541c0ddbe19230dfe  rfc10024.txt (read; not in this repository)
```
