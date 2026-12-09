# Composite ML-DSA (RFC 10073): verification of well-formed signatures made for something else

Family E8. Test vectors for the verification of composite ML-DSA signatures (RFC 10073, Sections 2.2 and 3.3), one file
per composite algorithm, 18 algorithms. Most invalid vectors are signatures that are well formed and made with the right
keys, but for another message representative, another context of the ML-DSA half, another encoding of the traditional
half, or put together from the wrong pieces.

## Files

File names are `composite_<algorithm>_verify_test.json`; counts are per file. Schema:
`composite_mldsa_verify_schema.json` (Wycheproof has no composite-signature schema); the 18 files validate.

| Traditional half: algorithms | Files | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|---|
| ECDSA: `mldsa44_ecdsa_p256_sha256`, `mldsa65_ecdsa_{p256,p384,brainpoolp256r1}_sha512`, `mldsa87_ecdsa_{p384,p521,brainpoolp384r1}_sha512` | 7 | 52 | 7 | 41 | 4 |
| Ed25519: `mldsa{44,65}_ed25519_sha512` | 2 | 45 | 6 | 39 | 0 |
| Ed448: `mldsa87_ed448_shake256` | 1 | 48 | 6 | 42 | 0 |
| RSASSA-PKCS1-v1_5: `mldsa44_rsa2048_pkcs15_sha256`, `mldsa65_rsa{3072,4096}_pkcs15_sha512` | 3 | 52 | 6 | 43 | 3 |
| RSASSA-PSS: `mldsa44_rsa2048_pss_sha256`, `mldsa{65,87}_rsa{3072,4096}_pss_sha512` | 5 | 53 | 6 | 45 | 2 |
| Total | 18 | 923 | 115 | 761 | 47 |

Every file has 6 or 7 valid signatures (baseline, empty message, 255-byte and one-zero-byte contexts, 300-byte message,
halves taken from two signatures of the same message, and for ECDSA the twin (r, n − s)); 9 other message
representatives (12 for Ed448); 6 context cases; 6 ML-DSA halves with the wrong context or interface; 2 traditional
halves over M or PH(M); 3 pairs of halves that disagree; structure cases; a bit changed in each half. Then the
traditional part: ECDSA r or s out of range, raw r ‖ s, wrong hash; EdDSA with a non-canonical S or a double pre-hash;
RSA with another salt, hash or padding, an out-of-range signature; and the "acceptable" cases.

## What the public vectors already cover, and what these add

- The test vectors of RFC 10073, Appendix E, are valid signatures only (two per algorithm, 36 in all). Wycheproof has
  no composite-signature vectors.
- 54 faults were injected one at a time into the reference and run against the 36 RFC signatures and against E8. The
  13 faults that break the normal path are detected by both. The 30 lenient verifiers and the 11 relaxed rules of
  the traditional half are detected only by E8; no fault escapes E8. The RFC vectors detect no lenient verifier,
  including one that accepts a single valid half, one that checks only ML-DSA and one that checks only the traditional
  half. The faults were written by the authors of the vectors: this is regression coverage, not independent detection.
- Of the 876 vectors with a fixed result, 469 (25 to 28 per algorithm) detect the same faults. No reduced set was made.

## Expected results

| Case | RFC 10073 | Result |
|---|---|---|
| Either half does not verify | 3.3: valid only if every component signature validates | invalid |
| Other message representative (prefix, label, length byte, pre-hash) | 2.2; 3.3, step 3 | invalid |
| ML-DSA half with a context other than the Label, stand-alone or pre-hash | 3.3, step 4: mldsa_ctx = Label | invalid |
| Context of 256 bytes | 3.3, step 1 | invalid |
| A half missing, halves swapped, traditional half of the wrong length | 3.3, step 2 | invalid |
| PSS with another salt or hash; PKCS #1 v1.5 where PSS is required, and the reverse | 6.1 (SHALL); 6 | invalid |
| Non-canonical S in EdDSA; r or s out of range in ECDSA; RSA signature out of range | RFC 8032; FIPS 186-5; RFC 8017 | invalid |
| ML-DSA half of one signature with the traditional half of another of the same message | 9.2.2: "will also be valid" | valid |
| ECDSA half (r, n − s) | 9.2.2: ECDSA malleability passes through | valid |
| ECDSA in BER and not DER, or with a byte after it; compressed point; RSA exponent 3; DigestInfo without NULL; RSA key of another size | 4 requires DER and uncompressed points; 6 lets an implementation reject exponents other than 65537; 10.6 encourages lenient parsing of the traditional key | acceptable |

On the RSA key size: Section 3.3, step 2, makes a component key "not of the correct type or length" invalid, while
Section 10.6 points the other way, and the working group's reference implementation and Bouncy Castle accept a key of
another size. This is an observation about the text, not a defect of anyone.

## How the vectors were made

Generator `gen_e8_composite_verify.py`, on `composite_ref.py`: pure Python, standard library only, with ML-DSA, ECDSA
(P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1), Ed25519, Ed448, RSASSA-PKCS1-v1_5 and RSASSA-PSS. Curve
constants are read from the text of RFC 5903, 5639 and 8032 by `extract_curve_constants.py`. Every byte derives from
SHAKE-256 of a fixed label; the same bytes come out on Windows and Linux. Self-test (`selftest_composite.py`), 0
failures: base-point order of the seven curves; RFC 8032 vectors for Ed25519 (3) and Ed448 (2), byte for byte; both
Appendix E signatures of each of the 18 algorithms verify, five changes to them fail; round trips with its own keys.

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/composite`](../../cross-checks/composite/).

| Implementation | Version | Vectors with a fixed result | Acceptable vectors |
|---|---|---|---|
| Working-group reference in Python, `lamps-wg/draft-composite-sigs` | commit `7b2bf64dc4` (23 November 2026); ML-DSA from dilithium-py 1.5.1, traditional half from `cryptography` 51.0.0 | 876 of 876 | Accepts exponent 3 and the other RSA key size (16); rejects BER, the trailing byte and the DigestInfo without NULL (24); the key with the compressed point does not load (7) |
| Bouncy Castle, JCA interface | 1.87 | 876 of 876 | Also accepts the compressed point and the DigestInfo without NULL |
| OpenSSL composite provider, `CompositeCrypto/composite-provider`, on OpenSSL 3.6.0 | commit `746f205` (24 August 2026) | 876 of 876 | Accepts 23, rejects 24 |

Caveats: in the traditional half the independence is partial, since `cryptography` is built on OpenSSL and the
provider runs on OpenSSL 3.6.0; Bouncy Castle is separate. The ML-DSA half has three origins (dilithium-py, Bouncy
Castle, OpenSSL). When we tried, the provider did not build against OpenSSL 4.x (that attempt has no log in this
repository), hence 3.6.0; it predates the RFC but uses the final prefix and labels. If the provider refuses the context
parameter, the adapter (`comp_openssl.c`) counts that as a rejection; the log does not show which vectors, if any, took
that path.

## Defects these vectors detect in released software

None.

## Limits

- Verification only. One key per algorithm, apart from the extra groups (compressed point, RSA exponent 3, other size).
- leancrypto (Ed25519 and Ed448 only) was not run; it would be a fourth implementation in three algorithms. Ed25519
  with small-order or mixed-order points is left out: RFC 8032 allows two verification equations.
- The pruning rests on faults written by the authors of the vectors; a dropped vector may detect a fault not listed.
