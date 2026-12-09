note: Botan "Too long signature" is the signature of test case 1 with 3 bytes at the end: "acceptable" in our reading; not counted
note: ACVP LMS-sigVer-1.0: 8 used, 0 left out (-: sets that the reference does not implement)
note: ACVP LMS-sigVer-SP800-208: 8 used, 0 left out (-: sets that the reference does not implement)
note: Mbed TLS test_suite_lms.data: 13 verification cases used, 0 left out (sets not implemented), 10190 negatives derived by the test function
note: Mbed TLS test_suite_lmots.data: 6 verification cases used, 0 left out (sets not implemented), 3382 negatives derived by the test function
control (reference without a fault): 0 disagreements in 14936 vectors

Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR). RB = RFC 8554 and Botan; MB = Mbed TLS (the cases of the file); MBd = negatives derived by its test functions.

| Mutant | Fault it models | RB | ACVP | MB | MBd | E9 | Detected by | Class | Before (RB only) | Example |
|---|---|---|---|---|---|---|---|---|---|---|
| reference without a fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | — | control correct | control correct |  |
| lenient: one-byte typecodes | also accepts: codes with extra high bits | 0/0/0 | 0/0/0 | 0/0/0 | 3/0/0 | 132/0/0 | MBd, E9 | both | E9 only | FP mbedtls-lmots-1/sig[0] (derived from "LMOTS hsslms interop test #1": sig[0]) |
| lenient: 31-bit typecodes | also accepts: codes with the high bit set | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 32/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#62 (key and signature both carry the LM-OTS typecode 0x80000005;) |
| lenient: family: SHA-256 for everything | also accepts: another function with the same lengths | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 20/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#65 (key and signature both carry the LM-OTS typecode 0x0000000D ) |
| lenient: SHA-256/192 from the other end | also accepts: SHA-256/192 truncated at the wrong end | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 1/0/0 | E9 | E9 only | E9 only | FP mixed_families#13 (every hash of the key and of the signature computed with SHA) |
| lenient: SHA-256/192 as SHA-224 | also accepts: truncated SHA-224 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 1/0/0 | E9 | E9 only | E9 only | FP mixed_families#14 (every hash of the key and of the signature computed with SHA) |
| lenient: SHAKE256 as SHAKE128 | also accepts: SHAKE128 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 2/0/0 | E9 | E9 only | E9 only | FP mixed_families#15 (every hash of the key and of the signature computed with SHA) |
| lenient: SHAKE256 as SHA3-256 | also accepts: SHA3-256 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 1/0/0 | E9 | E9 only | E9 only | FP mixed_families#17 (every hash of the key and of the signature computed with SHA) |
| lenient: n = 24: checksum over a 32-byte Q | also accepts: untruncated digest in the checksum | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 2/0/0 | E9 | E9 only | E9 only | FP mixed_families#18 (Q taken from untruncated SHA-256 and the checksum computed o) |
| lenient: n = 24: checksum digits from a 32-byte Q | also accepts: untruncated digest in the digits | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 2/0/0 | E9 | E9 only | E9 only | FP mixed_families#19 (Q taken from untruncated SHA-256 and the two checksum coeffi) |
| lenient: key LM-OTS typecode | also accepts: a different LM-OTS typecode in the signature | 0/0/0 | 0/0/0 | 4/0/0 | 3/0/0 | 92/0/0 | MB, MBd, E9 | both | E9 only | FP mbedtls-lms-11 (LMS negative test (invalid lm_ots type) #1) |
| lenient: signature LM-OTS typecode | also accepts: a signature of another LM-OTS set | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 84/0/0 | E9 | E9 only | E9 only | FP mixed_families#1 (key LMS_SHAKE_M32_H5 / LMOTS_SHAKE_N32_W8; the signature is ) |
| lenient: key LMS typecode | also accepts: a different LMS typecode in the signature | 0/0/0 | 4/0/0 | 2/0/0 | 0/0/0 | 92/0/0 | ACVP, MB, E9 | both | E9 only | FP acvp-LMS-sigVer-1.0-tc2 (modify signature header) |
| lenient: signature LMS typecode | also accepts: a signature of a tree of another height | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 52/0/0 | E9 | E9 only | E9 only | FP mixed_families#9 (the key says LMS_SHAKE_M32_H5 but its tree (and T[1]) was co) |
| lenient: q modulo 2^h | also accepts: q out of range | 0/0/0 | 0/0/0 | 1/0/0 | 7/0/0 | 68/0/0 | MB, MBd, E9 | both | E9 only | FP mbedtls-lms-13 (LMS negative test (invalid leaf ID)) |
| lenient: long key | also accepts: a key with extra bytes | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 16/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#47 (LMS public key one byte long (Algorithm 6 step 2d)) |
| lenient: checksum not shifted | also accepts: checksum chains without ls | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 18/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#42 (hash chains correct, checksum chains for the checksum omitte) |
| lenient: checksum omitted | also accepts: checksum chains at zero | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 25/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#42 (hash chains correct, checksum chains for the checksum omitte) |
| lenient: checksum reversed | also accepts: checksum bytes swapped | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 25/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#42 (hash chains correct, checksum chains for the checksum omitte) |
| lenient: Nspk not compared with L | also accepts: a chain of another depth | 1/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 20/0/0 | RB, E9 | both | both | FP botan-invalid-1 (Signature signs only root level) |
| lenient: Nspk ignored | also accepts: an altered Nspk | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 16/0/0 | E9 | E9 only | E9 only | FP sha256_m24_multilevel#7 (Nspk = 0 instead of 1, rest unchanged (Section 6.3: Nspk + 1) |
| lenient: Nspk + 1 <= L | also accepts: fewer levels | 1/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 8/0/0 | RB, E9 | both | both | FP botan-invalid-1 (Signature signs only root level) |
| lenient: intermediate signatures not checked | also accepts: an uncertified chain | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 42/0/0 | E9 | E9 only | E9 only | FP mixed_families#24 (the same chain with one bit of y[0] of sig[0] flipped (INVAL) |
| lenient: L = 0 as 1 | also accepts: a key with L = 0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 4/0/0 | E9 | E9 only | E9 only | FP sha256_m24_multilevel#37 (L = 0 in the key, valid L = 1 signature (Section 6.3: Nspk +) |
| lenient: at most 4 intermediate signatures | also accepts: a long chain with a bad link at the end | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 4/0/0 | E9 | E9 only | E9 only | FP sha256_m24_multilevel#51 (L = 8, sig[6] (signature of pub[7]): one bit flipped in y[0]) |
| lenient: 16-byte root | also accepts: a key with the root changed at the end | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 32/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#50 (lowest bit of byte 16 of T[1] flipped (Algorithm 6 step 4)) |

Vectors per collection (without "acceptable"): RB 8, ACVP 16, MB 19, MBd 13572, E9 1321
Mutants: 25. Now: both 6; E9 only 19; public only 0; none 0.
With RB as the only public collection: both 2; E9 only 23; RB only 0; none 0.
Change class: lenient: one-byte typecodes: E9 only -> both (MBd); lenient: key LM-OTS typecode: E9 only -> both (MB, MBd); lenient: key LMS typecode: E9 only -> both (ACVP, MB); lenient: q modulo 2^h: E9 only -> both (MB, MBd)
