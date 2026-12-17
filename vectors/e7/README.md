# HashSLH-DSA and HashML-DSA: the encoding of the pre-hash

Family E7. Wycheproof-format vectors for HashSLH-DSA (FIPS 205, Section 10.2.2, Algorithms 23 and 25) and HashML-DSA
(FIPS 204, Section 5.4, Algorithms 4 and 5): verification and deterministic signing of M' = 0x01 ‖ |ctx| ‖ ctx ‖ OID ‖
PH(M), OID in DER. Most invalid vectors are well-formed signatures over a wrong M'. One group per pre-hash function.

## Files

Counts are per file; where three numbers are given they are for the 128, 192 and 256 sets, or for ML-DSA-44, -65 and
-87. Schemas: `hashslhdsa_{verify,sign}_schema.json`, `hashmldsa_{verify,sign}_schema.json` (Wycheproof has none).

| File | Files | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|---|
| `hash_slh_dsa_{sha2,shake}_{128,192,256}{s,f}_verify_test.json` | 12 | 63 | 16, 8, 6 | 44 | 3, 11, 13 |
| `hash_slh_dsa_{sha2,shake}_{128,192,256}{s,f}_sign_test.json` | 12 | 21 | 16, 8, 6 | 2 | 3, 11, 13 |
| `hash_ml_dsa_{44,65,87}_verify_test.json` | 3 | 53 | 14, 6, 4 | 34 | 5, 13, 15 |
| `hash_ml_dsa_{44,65,87}_sign_test.json` | 3 | 21 | 14, 6, 4 | 2 | 5, 13, 15 |
| Total | 30 | 1,230 | 288 | 660 | 282 |

Every file has 19 well-formed signatures (valid or acceptable): baseline and empty message with SHA2-256, SHA2-512,
SHAKE-128 and SHAKE-256; 255-byte contexts (2) and a one-zero-byte context; one with each of SHA2-224, SHA2-384,
SHA2-512/224, SHA2-512/256, SHA3-224 to SHA3-512. Signing files add 2 with a 256-byte context; verification files add:

| Flag | Vectors (HashSLH-DSA / HashML-DSA) | What |
|---|---|---|
| `DomainSeparation` | 10 / 8 | Pure signature of the same message; separator 0 instead of 1; pure signature of the digest; signature of the digest through the internal interface |
| `PrehashEncoding` | 22 / 17 | OID missing; OID without its DER tag and length; AlgorithmIdentifier with NULL parameters instead of the bare OID; message not hashed; OID and digest of different functions; a signature made with another function; digest truncated |
| `XofOutputLength` | 4 / 2 | SHAKE128 with 128 or 512 bits instead of 256; in HashSLH-DSA, SHAKE256 with 256 or 1024 bits instead of 512 |
| `ContextMismatch` | 6 / 5 | Signature for the empty context checked with context 'a', the reverse, and a one-zero-byte context checked with the empty context |
| `InvalidContext` | 2 / 2 | Context of 256 bytes, signed with the length byte wrapped to 0 or over its first 255 bytes |

## What the public vectors already cover, and what these add

- Wycheproof (commit `c0cfeee06548`) has no HashSLH-DSA or HashML-DSA vectors. Of the faults injected into the
  reference verifiers, the ML-DSA pre-hash ones (domain separator, OID missing or without DER, SHAKE128 length, message
  not hashed) are detected by E7 and by no Wycheproof vector; in SLH-DSA, verifiers that also accept separator 0, no
  OID, an OID without DER, an AlgorithmIdentifier with NULL, a halved XOF output, an unhashed message or a pure
  signature of the digest are detected by E7, not by ACVP sigVer. Faults written by the vectors' authors (regression).
- No invalid class of E7 detects a documented real defect; its valid vectors detect only one that ACVP's also detect.

## Expected results

- **Invalid:** any M' other than that of the algorithms above; SHAKE128 output other than 256 bits, or SHAKE256 other
  than 512 bits (FIPS 205, Algorithm 23); a context over 255 bytes (signing must fail).
- **Valid:** a well-formed signature with a function spelled out in the algorithms, or with another approved one: the
  variants "may be used with other hash functions or XOFs" (flag `OtherApprovedHash`; skip unsupported groups).
- **Acceptable, `WeakPrehash`:** FIPS 205 asks for a pre-hash with at least 8n bits of collision and second-preimage
  strength (Section 10.2; SHA-256 and SHAKE128 only for category 1, Section 10.2.2); FIPS 204, Section 5.4, asks for λ
  bits. Neither tells a verifier to reject. Weak: SHA2-224, SHA2-512/224, SHA3-224 in the 128 sets and ML-DSA-44; also
  SHA2-256, SHAKE128, SHA2-512/256, SHA3-256 in 192 and ML-DSA-65; also SHA2-384, SHA3-384 in 256 and ML-DSA-87.
- **Acceptable, `XofOutputLengthByConvention`:** FIPS 204, Algorithm 4, does not fix the output of SHAKE256; the
  HashML-DSA vectors use 512 bits, as FIPS 205 Algorithm 23 and the NIST ACVP vectors do.
- Signing is deterministic: opt_rand = PK.seed in HashSLH-DSA, rnd = 32 zero bytes in HashML-DSA.

## How the vectors were made

Generators `gen_e7_hashslhdsa.py` (on `slhdsa_ref.py`, with Algorithms 23 and 25) and `gen_e7_hashmldsa.py` (on
`mldsa_ref.py`, ML-DSA in pure Python). Standard library only, no randomness (keys from SHAKE-256 of a fixed label):
a second run gives the same bytes. Each vector is checked with the reference verifier before it is written. Self-tests,
0 differences: `selftest_slhdsa.py` against OpenSSL (key generation, deterministic signing, twelve sets);
`selftest_mldsa.py` against Wycheproof (key generation, signing byte for byte, 631 verification vectors). An earlier
version passed `vectorgen fmt --check` and `lint` with the four schemas.

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/slhdsa`](../../cross-checks/slhdsa/).

No implementation disagreed on a valid or invalid vector. The SLH-DSA programs ran ACVP sigVer first, as a clean
control, except Python `SLH-DSA`, Dart `pqcrypto` and `@noble/post-quantum`, which the scripts run without it.

| Implementation | Version | Scope | Acceptable vectors |
|---|---|---|---|
| sphincsplus (reference), liboqs | `ef36d20`, 0.16.0 | HashSLH-DSA, 12 sets | Accept |
| wolfSSL | `511ea63`, in three build modes | HashSLH-DSA; HashML-DSA, verification | Refuses weak pre-hashes; in HashML-DSA accepts SHAKE256 with 512 bits |
| leancrypto | 1.9.1 | HashSLH-DSA, 6 sets | Refuses 38 of the 54 by policy, in verification and in signing; no interface for the other 16 |
| BoringSSL | `12cb590` | HashSLH-DSA, SHA2-128s with SHA2-256 and SHA2-384 | (none in scope) |
| `@noble/post-quantum` | 0.7.1 | HashSLH-DSA, 12 sets; HashML-DSA, verification and signing | Refuses weak pre-hashes; accepts SHAKE256 with 512 bits |
| SymCrypt | `286762b7730e` | HashML-DSA, verification | Accepts weak pre-hashes and SHAKE256 with 512 bits |
| Rust `fips205` 0.5.0, Go CIRCL 1.6.5, Python `pqcrypto` 1.0.0, Python `SLH-DSA` 0.2.5, Dart `pqcrypto` 0.4.4, SwiftSPHINCS 3.5.0 | | HashSLH-DSA, every function | Accept |
| Bouncy Castle Java 1.87 and C# 2.7.0 | | HashSLH-DSA, the one function each set fixes | No interface |

HashSLH-DSA signatures are equal byte for byte wherever the randomness can be fixed. wolfSSL has no interface for 2
valid or invalid HashSLH-DSA vectors per set, in verification and in signing, and leancrypto for 1 in each 128 set; the
log does not name them. HashML-DSA: 48, 40 and 38 verification vectors per level have a fixed result and agree. In
wolfSSL two of them per level, HashML-DSA vectors 13 and 14 (contexts of 256 bytes), do not reach the library, which
takes the length of the context in one byte: our adapter counts them as rejected. Signing was compared with noble only,
byte for byte.

**Correction, 17 December 2026.** The first version of this file did not say that wolfSSL does not run HashML-DSA
vectors 13 and 14.

## Defects these vectors detect in released software

None. The split on acceptable vectors is a difference of policy that FIPS 204 and FIPS 205 leave open.

## Limits

- No vectors with additional randomness (`rnd`) and no altered signatures (bit flips, hint encoding, challenge): see E1
  and Wycheproof. One key per parameter set. Earlier releases (`run_slhdsa_older.sh`) were run on the valid and invalid
  HashSLH-DSA vectors only, signing only in the six "f" sets and the two 128s sets: liboqs 0.15.0 agrees on all of them;
  leancrypto 1.7.0 refuses 92 verification vectors by policy, has no interface for 1 per 128 set and agrees on the
  rest; OpenSSL 3.5.0 and Botan 3.6.0 have no pre-hash interface.
- OpenSSL (`354f1cf64842`) has no HashSLH-DSA interface. HashML-DSA was not run in OpenSSL, in the other-language
  implementations above or in Bouncy Castle, which supports only SHA-512 for it.
