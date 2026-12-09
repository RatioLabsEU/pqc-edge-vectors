# Defects that have existed, and which vectors detect them

Functional defects of ML-KEM, ML-DSA and SLH-DSA implementations that are documented in a public source. Each one is
reproduced as one injected fault in our reference implementations, and the public vectors and the vectors of this
repository are run against it (`ROUND=real` in `mutants_mlkem.py`, `mutants_mldsa.py` and `mutants_slhdsa.py`). The
outputs are `mutants_mlkem_real.md`, `mutants_mldsa_real.md` and `mutants_slhdsa_real.md`.

"Public vectors" are Wycheproof for ML-KEM and ML-DSA and NIST ACVP for SLH-DSA. A defect is listed only if it changes
a result (accepts what must be rejected, rejects what is valid, or returns another value). Timing, memory safety and
key generation are out of scope.

What the table measures is the fault as modelled here. Except where the last column says a version was run, the
affected software itself was not run with these vectors.

## Summary

| | Defects | Detected by both | Only by the public vectors | Only by these vectors | By neither |
|---|---|---|---|---|---|
| ML-KEM | 14 | 9 | 1 | 4 | 0 |
| ML-DSA | 10 | 7 | 2 | 0 | 1 |
| SLH-DSA | 3 | 2 | 0 | 1 | 0 |
| Total | 27 | 18 | 3 | 5 | 1 |

Three of the four ML-KEM defects that only these vectors detect were known when the vectors were written, and are the
reason they were written: for those the vectors are regression tests. The fourth, in libsodium, was found with them.

Three further defects that we know only from our own tests, and have not published, are not in this table. All three
are detected by the public vectors and not by ours.

## ML-KEM (FIPS 203)

| Id | Public source | Software | Defect | Detected by | Run with these vectors |
|---|---|---|---|---|---|
| R-MLKEM-01 | CVE-2026-10097; wolfSSL pull request 10430 | wolfSSL 5.7.0 to 5.9.1, AVX2 | The re-encryption comparison covers 1,536 of the 1,568 ciphertext bytes of ML-KEM-1024 (Algorithm 18, line 9) | Both | Not with E2c: wolfSSL 5.8.0 to 5.9.1 were run with E11 and E12 only |
| R-MLKEM-02 | CVE-2026-6330 | wolfSSL 5.7.4 to 5.9.1, ARM64 NEON | Incomplete re-encryption comparison (Algorithm 18, line 9); modelled as a comparison of the first 32 bytes | Both | Not with E2c: wolfSSL 5.9.1 with NEON was run with E11 and E12 only |
| R-MLKEM-03 | wolfSSL pull request 10430 | wolfSSL up to 5.9.1, AVX2 | `Decompress_5` mask `0x00fb` instead of `0x00f8`: in ML-KEM-1024, coefficient 7 of each 8 of `v` takes two bits of coefficient 6 (Algorithm 15, line 4) | Only these (E11, E12) | Yes: 5.8.0 to 5.9.1 fail, 5.9.2 does not |
| R-MLKEM-04 | RUSTSEC-2026-0585; pqc-field-notes `2026-mlkem-input-validation` | `pqcrypto-mlkem` 0.1.1 and earlier; liboqs 0.12.0 | Neither the modulus check of the encapsulation key nor the hash check of the decapsulation key (Sections 7.2 and 7.3) | Both | Yes: liboqs 0.12.0, under emulation. `pqcrypto-mlkem` is in no log here |
| R-MLKEM-05 | pqc-field-notes `2026-noble-mlkem-modulus-check` and `2026-own-implementations` | `@noble/post-quantum` before 0.6.0; `keeper-mlkem` 1.0.2 | The modulus check exists but cannot fail: the decoding does not reduce, so the round trip always matches (Section 7.2) | Both | Yes: keeper-mlkem 1.0.2. noble only in 0.7.1, which has the fix |
| R-MLKEM-06 | pqc-field-notes `2026-ssh-hybrid-kex-conformance` | Dropbear 2026.94 | Encapsulates without calling the encapsulation key check that its copy of libcrux has (Section 7.2) | Both | No |
| R-MLKEM-07 | pqc-field-notes `2026-mlkem-npm-dk-hash-check`, `2026-zig-mlkem-dk-hash-check`, `2026-own-implementations` | `mlkem` (npm) 2.7.1; the Zig standard library from 0.16.0; libsodium 1.0.22; `cipherlib` 0.7.2; `quick-mlkem768` 0.1.1 | Does not compare H(ek) with the hash stored in the decapsulation key (Section 7.3) | Both | Yes: libsodium 1.0.22 and its two branches, Zig 0.16.0 and 0.17.1, cipherlib 0.7.2 and quick-mlkem768 0.1.1. `mlkem` only in 3.0.0, which has the fix |
| R-MLKEM-09 | Crucible, symbolic.software/blog/2026-03-23-crucible | Bouncy Castle Java 1.80 | Accepts a decapsulation key one byte longer or shorter (Section 7.3) | Only public | No |
| R-MLKEM-11 | pqc-field-notes `2026-wolfssl-mlkem-rejection-secret` | wolfSSL 5.8.0 and 5.8.2 built with `--enable-intelasm` | The implicit-rejection value does not depend on `z` (Algorithm 18, line 7) | Both | Not with E2c: wolfSSL 5.8.0 and 5.8.2 were run with E11 and E12 only |
| R-MLKEM-12 | RUSTSEC-2025-0133 | libcrux 0.0.3 on aarch64 without the `vxarq_u64` intrinsic | A fallback corrupts SHA-3; modelled by its effect | Both | No |
| R-MLKEM-13 | wolfSSL pull request 11472 | wolfSSL before 5.9.4, AVX2 and AVX-512 | `mlkem_to_msg` with −831 instead of −832: `w` = 833 and 2496 give bit 0 (Algorithm 15, line 7) | Only these (E11, E12) | Yes: 5.8.0 to 5.9.2 fail, 5.9.4 does not |
| R-MLKEM-14 | wolfSSL pull request 11472 | wolfSSL before 5.9.4, ARM64 NEON | `mlkem_to_msg_neon` with lower limit 883 instead of 833: `w` from 833 to 882 gives bit 0 | Only these (E11, E12) | Yes, under emulation: 5.9.1 and 5.9.2 fail, 5.9.4 does not |
| R-MLKEM-15 | wolfSSL pull request 11480 | wolfSSL before 5.9.4, built for Intel without AVX2 in use | The SHAKE object is not reset before deriving the implicit-rejection value (Algorithm 18, line 7); modelled by its effect | Both | No |
| R-MLKEM-16 | libsodium commit `769cda104fd5` | libsodium 1.0.22 | `poly_tomsg` gives 1 instead of 0 for `w` = 2497 (Algorithm 15, line 7) | Only these (E11, E12) | Yes: 1.0.22 fails, the fixed branches do not |

## ML-DSA (FIPS 204)

| Id | Public source | Software | Defect | Detected by | Run with these vectors |
|---|---|---|---|---|---|
| R-MLDSA-01 | pq-crystals/dilithium issue 113; RUSTSEC-2026-0586 and RUSTSEC-2026-0593; pqc-field-notes `2026-mldsa-avx2-verifier` | The AVX2 verifier of pq-crystals before its commit `d35ba3f`: liboqs 0.12.0 to 0.15.0, PQClean `avx2`, `pqcrypto-mldsa` 0.1.2, `oqs` 0.11.0 | The norm of `z` is not checked (Algorithm 8, line 13) | Both | liboqs 0.12.0 to 0.16.0 and PQClean: yes |
| R-MLDSA-02 | pq-crystals/dilithium commit `bba9534`; RUSTSEC-2026-0125 | The same AVX2 code and its copies; `libcrux-ml-dsa` 0.0.8 and earlier with AVX2 | `UseHint` with hint 1 and `r0` = 0 adds 1 instead of subtracting it (Algorithm 40, line 4) | Both | liboqs 0.12.0 to 0.15.0 and PQClean show it; liboqs 0.16.0 does not |
| R-MLDSA-03 | RUSTSEC-2026-0077 | `libcrux-ml-dsa` 0.0.7 and earlier | The bound on `z` is 2γ1 − β (Algorithm 8, line 13) | Both | No |
| R-MLDSA-04 | RUSTSEC-2026-0076 | `libcrux-ml-dsa` 0.0.7 and earlier | `HintBitUnpack` does not bound the last counter by ω (Algorithm 21, line 4) | Only public | No |
| R-MLDSA-05 | CVE-2026-24850 | RustCrypto `ml-dsa` up to 0.1.0-rc.3 | Repeated hint indices are accepted (Algorithm 21, line 9) | Only public | No |
| R-MLDSA-07 | backbone-hq/pqcrypto-rust issue 1 | `pqcrypto` 1.0.0 on PyPI | Contexts of 254 and 255 bytes are rejected (Algorithm 3, line 1) | Both | Yes |
| R-MLDSA-08 | emmansun/gmsm issue 680 | gmsm 0.45.4 | Verification fails with the empty message | Both | Yes; the fix, 0.45.5, was not run |
| R-MLDSA-09 | CVE-2025-15469 | OpenSSL 3.5.0 to 3.5.4 and 3.6.0, `openssl dgst` in one pass | The input is cut to its first 16 MB when signing and verifying | Neither | No |
| R-MLDSA-10 | RUSTSEC-2025-0133 | libcrux 0.0.3 on aarch64 without the `vxarq_u64` intrinsic | A fallback corrupts SHA-3; modelled by its effect | Both | No |
| R-MLDSA-11 | C2SP/wycheproof pull request 234 | tink-go | `UseHint` with hint 1 and `r0` = 0 returns `r1` unchanged (Algorithm 40, line 4) | Both | tink-go v2.9.0 only: no failure, 6 vectors per set without interface. No affected version is named in the source |

## SLH-DSA (FIPS 205)

| Id | Public source | Software | Defect | Detected by | Run with these vectors |
|---|---|---|---|---|---|
| R-SLHDSA-01 | pqc-field-notes `2026-slhdsa-interoperability` | libbitcoinpqc at `fc08c052`, and projects that ship SPHINCS+ 3.1 as SLH-DSA | The FORS indices follow SPHINCS+ 3.1 and the external interface has no prefix (Algorithm 17, line 1; Algorithm 24, line 4) | Both | No |
| R-SLHDSA-02 | pqcrypto-cn/PQMagic issue 15 | PQMagic at `42f5b6e6`; fixed in `9d04fd7` | The public function is the internal one: no prefix and no context (Algorithm 24, line 4) | Both | No. PQMagic `48e8607`, after the fix, only in an earlier run whose log is not in this repository |
| R-SLHDSA-03 | pqc-field-notes `2026-mldsa-signing-and-slhdsa` | gmsm 0.45.4 | The empty message is rejected when signing and when verifying | Only these (E1) | Yes |

## Defects outside this table

- LMS, XMSS: the defects that the vectors detect in Bouncy Castle and pyhsslms are in the READMEs of E9 and E15.
- Memory errors: two controls with liboqs releases under a memory checker are in the READMEs of E1 and E15.
- A corrupted SHA-3 (R-MLKEM-12, R-MLDSA-10) is detected by any valid vector; it says nothing about a collection.
