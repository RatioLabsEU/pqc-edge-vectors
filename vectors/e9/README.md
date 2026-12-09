# LMS and HSS verification: lengths, typecodes, the leaf index, HSS levels and the RFC 9858 hash functions

Family E9. The vectors test the verification of LMS and HSS signatures as specified in RFC 8554 (Algorithms 4b, 6 and
6a, Section 6.3 and Section 9), with the parameter sets that RFC 9858 adds (SHA-256/192, SHAKE256/256 and
SHAKE256/192). Each vector is an HSS public key, a message and an HSS signature: RFC 8554, Section 6, requires every
implementation to support HSS. With L = 1 the formats are the LMS formats with 4 bytes in front, so an implementation
of LMS alone can run those vectors by removing the 4-byte L from the key and the 4-byte Nspk = 0 from the signature.
Only verification is covered.

## Files

The hash function is in the file name: `sha256_m32` is SHA-256 (RFC 8554), `sha256_m24` is SHA-256/192,
`shake_m32` is SHAKE256/256 and `shake_m24` is SHAKE256/192 (RFC 9858, Section 2). The `h5_w1` to `h5_w8` files have
L = 1, an LMS H5 key (one group with H10) and one LM-OTS parameter set each. The `multilevel` files cover the HSS
level with L = 0, 1, 2, 3, 8 and 9. The `mixed_families` file covers what exists only with several hash functions.
Schema: `hss_verify_schema.json`. Wycheproof has no LMS schema; this one follows the SLH-DSA verification schema
without `publicKeyDer` and `ctx`.

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `hss_lms_sha256_m32_h5_w1_verify_test.json` | 66 | 10 | 55 | 1 |
| `hss_lms_sha256_m32_h5_w2_verify_test.json` | 66 | 10 | 55 | 1 |
| `hss_lms_sha256_m32_h5_w4_verify_test.json` | 66 | 10 | 55 | 1 |
| `hss_lms_sha256_m32_h5_w8_verify_test.json` | 65 | 10 | 54 | 1 |
| `hss_lms_sha256_m32_multilevel_verify_test.json` | 52 | 9 | 40 | 3 |
| `hss_lms_sha256_m24_h5_w1_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_sha256_m24_h5_w2_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_sha256_m24_h5_w4_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_sha256_m24_h5_w8_verify_test.json` | 70 | 10 | 59 | 1 |
| `hss_lms_sha256_m24_multilevel_verify_test.json` | 52 | 9 | 40 | 3 |
| `hss_lms_shake_m32_h5_w1_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_shake_m32_h5_w2_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_shake_m32_h5_w4_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_shake_m32_h5_w8_verify_test.json` | 70 | 10 | 59 | 1 |
| `hss_lms_shake_m32_multilevel_verify_test.json` | 52 | 9 | 40 | 3 |
| `hss_lms_shake_m24_h5_w1_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_shake_m24_h5_w2_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_shake_m24_h5_w4_verify_test.json` | 71 | 10 | 60 | 1 |
| `hss_lms_shake_m24_h5_w8_verify_test.json` | 70 | 10 | 59 | 1 |
| `hss_lms_shake_m24_multilevel_verify_test.json` | 52 | 9 | 40 | 3 |
| `hss_lms_mixed_families_verify_test.json` | 36 | 0 | 29 | 7 |
| Total (21 files) | 1,356 | 196 | 1,125 | 35 |

## What the public vectors already cover, and what these add

Measured by injecting faults into the reference verifier and running each collection through it. Public collections:

- **RB**: the RFC 8554 test cases and the Botan test data at commit 3a5a820fa54e (8 vectors, including the three
  RFC 9858 cases that Botan carries; one Botan vector with trailing bytes is left out, since E9 counts that case as
  acceptable).
- **ACVP**: LMS sigVer from ACVP-Server commit 975de31eb83d (16 vectors). It has two SHA-256/192 sets only:
  LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W1 and LMS_SHA256_M24_H10 with LMOTS_SHA256_N24_W2.
- **MB**: the LMS and LM-OTS test suites of Mbed TLS / TF-PSA-Crypto v1.3.0 (19 vectors, LMS_SHA256_M32_H10 with
  LMOTS_SHA256_N32_W8 only), and **MBd**, the 13,572 negative vectors that its test functions derive.

E9 enters with its 1,321 valid and invalid vectors. Control: the reference without a fault agrees with the expected
result of all 14,936 vectors. "Always active" faults break the normal path; "lenient" faults keep the correct
behaviour and also accept a class of invalid inputs.

| Round | Faults | Detected by E9 and a public collection | Only by E9 | Only by public collections | By none |
|---|---|---|---|---|---|
| Always active | 49 | 32 | 11 | 0 | 6 |
| Lenient | 25 | 6 | 19 | 0 | 0 |

- Always-active faults that only E9 detects: typecodes read as 31 bits; the LM-OTS or the LMS typecode of the
  signature used without comparing it with the key's; a public key with extra bytes accepted; the root compared on 16
  bytes or on m - 1 bytes; in HSS, Nspk ignored, L = 0 treated as 1, at most four intermediate signatures checked,
  intermediate signatures not checked, and the message signature not checked.
- In the lenient round only E9 has negatives made with SHA-224, with SHA-256/192 truncated at the wrong end, with
  SHAKE128 or SHA3-256 in place of SHAKE256, or with a 32-byte message digest in an n = 24 set.
- ACVP detects no fault that another collection does not also detect.
- Detected by no collection (6): bytes after an LMS signature accepted (inside HSS that is the acceptable TrailingData
  case); q not checked, and q <= 2^h (both make the verifier fail with an error rather than accept); Nspk + 1 computed
  in 32 bits; and two conforming controls that reject trailing data or L > 8, which the text allows.

The faults were chosen by the authors of the vectors. The counts are of these faults, not of real defects.

## Expected results

The results are decided from the text. RFC 9858 changes no algorithm of RFC 8554; its Section 5 says that the hash
function of the parameter set is used for every hash in key generation, signing and verification.

| Flags | Result | Clause |
|---|---|---|
| ValidSignature (also EmptyMessage, LongMessage, MessagePaddingBoundary, LeafBoundary, ChainBoundary, MixedParameterSets, MaxLevels) | valid | Algorithms 4b, 6, 6a; Section 6.3 |
| ShortSignature, IncorrectSignatureLength, TruncatedSignature | invalid | Algorithm 6a steps 1, 2d, 2i; Section 6.3 |
| InvalidLeafIndex, LeafIndexAlias, ModifiedLeafIndex | invalid | Algorithm 6a step 2i; Algorithm 4b step 3 |
| OtsTypeMismatch, LmsTypeMismatch, TypeConfusion | invalid | Algorithm 6a steps 2c and 2g; Section 9 |
| OtherHashFunction: a typecode of another hash function with the same lengths | invalid | Algorithm 6a steps 2c, 2g; when key and signature both carry it, RFC 9858 Section 5 and Algorithm 6 step 4 |
| OtherOutputLength: N24 for N32, M24 for M32, and the reverse | invalid | the lengths no longer match: Algorithm 6a steps 2c, 2g, 2i; Algorithm 6 step 2d |
| UnknownType, TypecodeAlias, SameSizeType | invalid | Section 9: a signature with an unknown type MUST be INVALID |
| ModifiedSignature, ModifiedMessage, Checksum, ModifiedPublicKey, IncorrectPublicKeyLength, WrongKey | invalid | Algorithm 6 steps 2d and 4; Algorithm 4b step 3 |
| LevelMismatch, InvalidLevels, ModifiedIntermediateKey, ModifiedIntermediateSignature, SwappedLevels, WrongBottomKey, DroppedLevel, FormatConfusion | invalid | Section 6.3 |
| WrongHashImplementation: SHA-256/192 from the other end of SHA-256 or as truncated SHA-224; SHAKE128 for SHAKE256; SHA3-256 for SHAKE256/256 | invalid | RFC 9858 Sections 2.1, 2.2, 2.3 and 8.1 |
| UntruncatedDigest: in n = 24 sets, a 32-byte Q that reaches the coefficients through the checksum or digits 24 and 25 | invalid | RFC 8554 Algorithm 4b step 3 with RFC 9858 Sections 2.1 and 2.3 |
| MixedHashFunctions with one bit changed (8) | invalid | invalid whether or not the mixing is accepted |
| TrailingData (24), TooManyLevels (4), MixedHashFunctions (7) | acceptable | below |

The 35 acceptable vectors:

- **TrailingData** (24, six per hash function): bytes after the last LMS signature of an HSS signature. Section 6.3
  parses each LMS signature with a routine that returns the appended string and never examines what is left after
  the last one; Section 9 says that an object of the wrong length gives an INVALID signature, which can be read as
  covering the whole HSS signature. A verifier of LMS alone must reject an LMS signature with extra bytes (Algorithm
  6a step 2i).
- **TooManyLevels** (4): a well-formed nine-level key and signature. Section 6 says L is between one and eight and the
  XDR of Section 3.3 bounds the signed keys to 7, but Section 6.3 has no such check.
- **MixedHashFunctions** (7): an HSS key whose levels use different hash functions (L = 2 and 3), and LMS keys whose
  tree and LM-OTS use different functions, also with n different from m. The algorithms of RFC 8554 give VALID;
  RFC 8554, Section 5.1, says the two functions SHOULD be the same, and Section 6 allows different parameter sets per
  level; RFC 9858 adds no rule. NIST SP 800-208, Section 4, forbids the mixing when generating a key pair; its Section
  8.2 (verification) says nothing about it.

Other choices:

- An HSS public key with one extra byte is invalid by Algorithm 6 step 2d applied to pub[0]. Of the invalid labels,
  this is the most open to another reading.
- The typecode 0xFFFFFFFF is in the private-use range of both registries; it is invalid as an unknown type
  (Section 9).
- In the SHA-256 files the SHAKE256 typecodes of RFC 9858 carry the flags UnknownType and SameSizeType, written for a
  verifier of RFC 8554 alone. Under RFC 9858 those codes are defined; the result stays invalid because every hash was
  computed with SHA-256. The files of the RFC 9858 sets use OtherHashFunction instead.

## How the vectors were made

- Reference `lms_ref.py`: LM-OTS, LMS and HSS in Python with `hashlib` only, following the numbered algorithms of
  RFC 8554, with the four hash functions. All W values and H5 to H25 (H15 and above are slow). Private keys follow
  the method of RFC 8554, Appendix A (an n-byte SEED, as in the RFC 9858 test cases); the randomizer C follows the
  hash-sigs derivation, except where a vector says C was searched (a signer may choose C freely). Not constant-time,
  no state, not for production.
- Self-test `selftest_lms.py`: 70 of 70 checks pass, 19 from RFC 8554 Appendix F, 29 from RFC 9858 Appendix A and 22
  round trips (the 16 LM-OTS sets of the four functions, H5, H10 with SHA-256, HSS with L = 1, 2 and 3). For the
  RFC 9858 cases A.1, A.2 and A.3 (H5/W8) the public key is rebuilt from SEED and I and the LMS signature is rebuilt
  byte for byte. A.4 is H20: the LM-OTS signature of leaf 100 is rebuilt byte for byte, and its one-time public key,
  hashed up the path given in the RFC, gives T[1] of the key. In all four, the C of the RFC equals the hash-sigs
  derivation.
- Generator `gen_e9_lms_verify.py`. Deterministic: every I and SEED comes from SHAKE-256 of a fixed label. No leaf
  signs two different messages. Every vector is checked with the reference verifier before it is written; the
  coherent negatives ("a lenient verifier would accept this") are also checked against the lenient verifier they
  target. Two full runs give the same bytes in the 21 files.
- The `vectorgen` tool of Wycheproof (commit c0cfeee06548): `fmt --check` leaves the 21 files unchanged and `lint`
  validates them with the schema.
- Usage: `python gen_e9_lms_verify.py <output directory> [family ...]`, with the families `SHA-256`, `SHA-256/192`,
  `SHAKE256/256`, `SHAKE256/192` and `mixed`; all of them take about 2.5 minutes.

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/lms`](../../cross-checks/lms/).

All 1,356 vectors, on x86_64. In an earlier check, whose log is not in this repository, a second run of the same builds
gave byte-identical results.

| Implementation | Version | Sets | Valid: accepted / rejected | Invalid: rejected / accepted | Acceptable: accepted / rejected | Not run (no interface or no support) |
|---|---|---|---|---|---|---|
| hash-sigs, main branch | commit 77688282cbfc | RFC 8554 only | 49 / 0 | 243 / 0 | 0 / 8 | 1,056 |
| hash-sigs, branch `192` | commit d711fa7c8a7a | all; its typecodes match RFC 9858 | 196 / 0 | 1,075 / 0 | 7 / 28 | 50 |
| Bouncy Castle | `bcprov-jdk18on` 1.87 | all | 196 / 0 | 1,125 / 0 | 7 / 28 | 0 |
| Botan | commit 3a5a820fa54e | all | 196 / 0 | 1,041 / 0 | 0 / 35 | 84 |
| OpenSSL | master 4.2.0-dev, commit 354f1cf64842, `enable-lms` | all, LMS only (L = 1) | 168 / 0 | 885 / 0 | 0 / 20 | 283 |
| pyhsslms | 2.0.0 (PyPI wheel) | all | 196 / 0 | 1,061 / **64** | 32 / 3 | 0 |
| pyhsslms | 2.0.1 (PyPI wheel) | all | 196 / 0 | 1,125 / 0 | 4 / 31 | 0 |

- An earlier run with the pyhsslms repository at commit 9c04adaa5eb0, before 2.0.1 was on PyPI, gave the same
  per-vector results as the 2.0.1 wheel; its log is not in this repository.
- hash-sigs (both branches), Bouncy Castle 1.87, Botan, OpenSSL and pyhsslms 2.0.1 agree with the expected result on
  every valid and invalid vector they ran. Counting each row separately, every valid and invalid vector has at least
  three rows that agree with the expected result (12 vectors with 3, 94 with 4, 186 with 5, 793 with 6 and 236
  with 7).
- In this table the only disagreement is pyhsslms 2.0.0 (64 invalid vectors accepted, in all four hash functions),
  a defect fixed in 2.0.1 (see Defects).
- Rejections by exception count as rejections (Bouncy Castle 4, pyhsslms 2.0.0 459, pyhsslms 2.0.1 471). Botan and
  OpenSSL reject at import the well-formed keys that mix hash functions, also in invalid vectors; those are counted
  as "not run".

The acceptable vectors split the implementations:

| Case | Accept | Reject |
|---|---|---|
| Bytes after the last LMS signature (24) | pyhsslms 2.0.0 | hash-sigs, Bouncy Castle, Botan, OpenSSL, pyhsslms 2.0.1 |
| L = 9 (4) | pyhsslms 2.0.0 | hash-sigs `192`; hash-sigs main on the one it can read; Bouncy Castle and Botan at key import; pyhsslms 2.0.1 |
| HSS with a different hash function per level (3) | hash-sigs `192`, Bouncy Castle, pyhsslms 2.0.0 and 2.0.1 | Botan; hash-sigs main on the one it can read |
| LMS key whose tree and LM-OTS use different functions (4) | hash-sigs `192`, Bouncy Castle; pyhsslms only SHA-256 with SHA-256/192 | Botan and OpenSSL at key import; pyhsslms the other three (by exception) |

Other implementations, all 1,356 vectors:

| Implementation | Version | Valid accepted | Invalid accepted | Notes |
|---|---|---|---|---|
| wolfSSL (its own LMS, with SHA-256/192 and SHAKE256) | 5.9.4 and main branch, commit 31b69197430f | 173 of 196 | 0 of 1,125 | It rejects 23 valid vectors, all in the four multilevel files: 8 with different parameter sets per level (MixedParameterSets, #47 and #48 of each file), 4 with L = 8 (#49 of each file) and 11 with L = 2 or 3 and one set at every level (#1 to #3 of the SHA-256/192, SHAKE256/256 and SHAKE256/192 files, #39 of the two SHAKE256 files). The log gives no reason. This is an interoperability limit, not a security fault |
| RustCrypto `lms-signature` | 0.1.0-rc.2 | 42 of 42 applicable | 0 of 183 applicable | LMS only, SHA-256 with n = 32, H5 and H10; 1,127 vectors not applicable |
| `lms-go` (Trail of Bits) | commit d2f2806cebf9 | 84 of 84 applicable | 0 | LMS only, no SHAKE256. It panics on 8 invalid vectors, counted as rejections: tcId 14 of the eight SHA-256 files with h = 5 (the LMS signature cut after the LM-OTS signature, with no LMS typecode), by the per-vector results of our run; the log gives only the count. Pull request 18 of that project, opened by someone else on 27 November 2026, is about a panic in `LmsSignatureFromBytes` |
| `hbs-lms` (Fraunhofer AISEC) | 0.1.1 and 0.2.0-alpha.1 | 49 of 49 in the SHA-256 (n = 32) files | 4 | The 4 are the LMS public key one byte long (a zero byte appended) of the four SHA-256 `h5` files. In the five RFC 8554 files (315 vectors) it panics on 111 invalid vectors and 1 acceptable one; over all 1,356 vectors, 1,145 results are panics, counted as rejections. Panics on malformed input are already the subject of an open pull request by someone else (number 103). It uses other typecodes for the SHA-256/192 and SHAKE256 sets, so those files are not comparable |

Earlier Bouncy Castle versions, all 1,356 vectors (jars from Maven Central; adapter `LmsBcOld` for 1.79 to 1.85 and for
the old package of 1.86, `LmsBc` for 1.86 and 1.87):

| Version | Invalid accepted | Which |
|---|---|---|
| 1.79 to 1.84 | 68 | 52 with an LMS typecode in the signature that differs from the key's, and 16 with an LMS public key with one extra byte |
| 1.85 | 52 | the LMS typecode mismatches |
| 1.86, classes in `org.bouncycastle.crypto` | 0 | - |
| 1.86, old package `org.bouncycastle.pqc.crypto.lms` (deprecated in that version) | 52 | the same |
| 1.87 | 0 | the old package no longer exists |

No version rejects a valid vector. Versions 1.79 to 1.84 accept all 35 acceptable vectors.
In 1.79 to 1.84, 238 invalid vectors are rejected with a NullPointerException (172 when verifying, 66 when importing the
key) and 4 with a NegativeArraySizeException.

## Defects these vectors detect in released software

Neither is our finding; both are documented and fixed by their projects.

- **Bouncy Castle Java 1.79 to 1.85** (and the old package `org.bouncycastle.pqc.crypto.lms` in 1.86): LMS
  verification accepts a signature whose LMS typecode differs from the key's (RFC 8554, Section 5.4.2, Algorithm 6a
  step 2g). The release notes of Bouncy Castle 1.86 document it: LMS verification did not apply step 2g, nor step 2i;
  they say this did not allow forgery and that it is now checked. E9 has 52 vectors that those versions accept. In
  the injected-fault measurement, the fault that matches this defect (the LMS typecode of the signature used without
  comparing it with the key's) makes the verifier accept the same 52 vectors, and no public collection measured
  detects it. Versions 1.79 to 1.84 also accept an LMS public key with one extra byte (16 vectors); the release notes
  of 1.85 record a hardening of the public key parsing.
- **pyhsslms 1.1.1 and 2.0.0**: verification accepts signatures whose LM-OTS typecode differs from the key's
  (Algorithm 6a step 2c) and public keys with extra bytes (Algorithm 6 step 2d). Reported by someone else in issue 16
  of the project (30 November 2026) and fixed by pull request 17, version 2.0.1, in the repository (commit
  9c04adaa5eb0, 1 December 2026). E9 has 64 vectors that 2.0.0 accepts; the 2.0.1 wheel from PyPI, run here, rejects
  all of them.

## Limits

- Verification only: state management and key reuse are not covered.
- No vectors for H15 to H25 (the H20 case A.4 of RFC 9858 is used only in the self-test), and few with H10.
- No file of LMS alone (Algorithm 6 input). Bytes after an LMS signature can only be tested inside HSS, where they
  are acceptable; a file of LMS alone would make them invalid.
- Keys in SPKI/DER form (RFC 9708 and RFC 9802) are not covered.
- A SHAKE256 output of the wrong length cannot be built as an isolated fault: the 192-bit output is the beginning of
  the 256-bit output. Only the UntruncatedDigest vectors test whether the extra bytes reach the checksum or digits.
- NIST SP 800-208 (October 2020) lists the identifiers of these sets as "TBD"; the values used are those of RFC 9858.
  No later revision of the SP was looked for.
- ACVP-Server has only SHA-256/192 sets for LMS, at the commit used and on its main branch; no public NIST vectors
  for the SHAKE256 sets were found. Wycheproof had no LMS vectors at commit c0cfeee06548; later commits were not
  checked.
- The hash-sigs `192` branch is not a release, and the hash-sigs main branch does not have the RFC 9858 sets.
- Not run: SymCrypt (LMS only), and liboqs, whose LMS comes from hash-sigs.
- Only x86_64.
- Six injected faults are detected by no collection (listed above).
