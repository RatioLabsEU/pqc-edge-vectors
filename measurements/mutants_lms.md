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
| typecodes: low byte only | reads the typecodes in one byte | 0/0/0 | 0/0/0 | 0/0/0 | 3/0/0 | 132/0/0 | MBd, E9 | both | E9 only | FP mbedtls-lmots-1/sig[0] (derived from "LMOTS hsslms interop test #1": sig[0]) |
| typecodes: 31 bits | typecode treated as a signed integer and masked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 32/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#62 (key and signature both carry the LM-OTS typecode 0x80000005;) |
| family: SHA-256 for everything | takes only the lengths from the typecode; computes with truncated SHA-256 | 0/2/0 | 0/0/0 | 0/0/0 | 0/0/0 | 20/98/0 | RB, E9 | both | both | FN botan-valid-4 |
| family: SHA-256 and SHAKE256 swapped | wrong function table | 0/5/0 | 0/4/0 | 0/10/0 | 0/0/0 | 12/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| SHA-256/192 from the other end | drops the first 64 bits instead of the last | 0/1/0 | 0/4/0 | 0/0/0 | 0/0/0 | 1/49/0 | RB, ACVP, E9 | both | both | FN botan-valid-3 |
| SHA-256/192 as SHA-224 | another initial value (RFC 9858 2.1) | 0/1/0 | 0/4/0 | 0/0/0 | 0/0/0 | 1/49/0 | RB, ACVP, E9 | both | both | FN botan-valid-3 |
| SHAKE256 as SHAKE128 | the other XOF (RFC 9858 8.1) | 0/2/0 | 0/0/0 | 0/0/0 | 0/0/0 | 2/98/0 | RB, E9 | both | both | FN botan-valid-4 |
| SHAKE256 as SHA3-256 | the fixed-length function | 0/2/0 | 0/0/0 | 0/0/0 | 0/0/0 | 1/98/0 | RB, E9 | both | both | FN botan-valid-4 |
| n = 24: checksum over a 32-byte Q | message digest not truncated | 0/2/0 | 0/4/0 | 0/0/0 | 0/0/0 | 2/98/0 | RB, ACVP, E9 | both | both | FN botan-valid-3 |
| n = 24: checksum digits read from a 32-byte Q | Q not truncated before the checksum | 0/2/0 | 0/4/0 | 0/0/0 | 0/0/0 | 2/98/0 | RB, ACVP, E9 | both | both | FN botan-valid-3 |
| LM-OTS: key typecode used without comparing | skips 6a 2c; uses the key's | 0/0/0 | 0/0/0 | 4/0/0 | 3/0/0 | 92/0/0 | MB, MBd, E9 | both | E9 only | FP mbedtls-lms-11 (LMS negative test (invalid lm_ots type) #1) |
| LM-OTS: signature typecode used without comparing | skips 6a 2c; uses the signature's | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 84/0/0 | E9 | E9 only | E9 only | FP mixed_families#1 (key LMS_SHAKE_M32_H5 / LMOTS_SHAKE_N32_W8; the signature is ) |
| LMS: key typecode used without comparing | skips 6a 2g; uses the key's | 0/0/0 | 4/0/0 | 2/0/0 | 0/0/0 | 92/0/0 | ACVP, MB, E9 | both | E9 only | FP acvp-LMS-sigVer-1.0-tc2 (modify signature header) |
| LMS: signature typecode used without comparing | skips 6a 2g; uses the signature's | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 52/0/0 | E9 | E9 only | E9 only | FP mixed_families#9 (the key says LMS_SHAKE_M32_H5 but its tree (and T[1]) was co) |
| LMS signature: extra bytes accepted | 6a 2i with >= (the last signature, whole) | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | — | NONE | none |  |
| key: extra bytes accepted | Algorithm 6 2d with >= | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 16/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#47 (LMS public key one byte long (Algorithm 6 step 2d)) |
| q: reduced modulo 2^h | reduces q instead of rejecting it | 0/0/0 | 0/0/0 | 1/0/0 | 7/0/0 | 68/0/0 | MB, MBd, E9 | both | E9 only | FP mbedtls-lms-13 (LMS negative test (invalid leaf ID)) |
| q: not checked | skips 6a 2i (in C, a read outside the path) | 0/0/0 | 0/0/0 | 0/0/1 | 0/0/7 | 0/0/68 | — | NONE | none | ERR IndexError mbedtls-lms-13 |
| q: q <= 2^h | off-by-one in the comparison | 0/0/0 | 0/0/0 | 0/0/1 | 0/0/0 | 0/0/20 | — | NONE | none | ERR IndexError mbedtls-lms-13 |
| root: not compared | does not compare Tc with T[1] | 0/0/0 | 8/0/0 | 1/0/0 | 19/0/0 | 409/0/0 | ACVP, MB, MBd, E9 | both | E9 only | FP acvp-LMS-sigVer-1.0-tc1 (modify signature) |
| root: 16 bytes | truncated comparison | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 32/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#50 (lowest bit of byte 16 of T[1] flipped (Algorithm 6 step 4)) |
| root: without the last byte | comparison of m - 1 bytes | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 16/0/0 | E9 | E9 only | E9 only | FP sha256_m24_h5_w1#51 (lowest bit of byte 23 of T[1] flipped (Algorithm 6 step 4)) |
| coef: bits from the least significant | order of the digits within the byte | 0/1/0 | 0/4/0 | 0/0/0 | 0/0/0 | 0/128/0 | RB, ACVP, E9 | both | both | FN botan-valid-2 |
| checksum: not shifted | the ls shift is missing | 0/1/0 | 0/4/0 | 0/0/0 | 0/0/0 | 18/128/0 | RB, ACVP, E9 | both | both | FN botan-valid-2 |
| checksum: omitted | checksum chains as if it were 0 | 0/5/0 | 0/4/0 | 0/10/0 | 0/0/0 | 25/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| checksum: bytes reversed | u16 in machine byte order | 0/5/0 | 0/4/0 | 0/10/0 | 0/0/0 | 25/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| checksum: 8 bits | one-byte accumulator | 0/5/0 | 0/0/0 | 0/10/0 | 0/0/0 | 0/116/0 | RB, MB, E9 | both | both | FN botan-valid-1 |
| checksum: with 2^w | 2^w instead of 2^w - 1 | 0/5/0 | 0/4/0 | 0/10/0 | 0/0/0 | 0/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| chain: at least one iteration | do-while loop: fails with the digit 2^w - 1 | 0/3/0 | 0/4/0 | 0/0/0 | 0/0/0 | 0/141/0 | RB, ACVP, E9 | both | both | FN botan-valid-1 |
| chain: one iteration too many | loop bound | 0/5/0 | 0/4/0 | 0/10/0 | 0/0/0 | 0/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| chain: j from 0 | numbers the iterations from 0 and not from the digit | 0/5/0 | 0/2/0 | 0/10/0 | 0/0/0 | 0/156/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| message: no q in Q | Q without the leaf index | 0/5/0 | 0/4/0 | 0/6/0 | 0/0/0 | 0/156/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| message: no C in Q | Q without the randomizer | 0/5/0 | 0/4/0 | 0/10/0 | 0/0/0 | 0/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| tree: left and right swapped | node parity reversed | 0/5/0 | 0/4/0 | 0/7/0 | 0/0/0 | 0/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| tree: D_LEAF and D_INTR swapped | domain separation | 0/5/0 | 0/4/0 | 0/7/0 | 0/0/0 | 0/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| tree: node number not halved | u32str(node_num) instead of node_num/2 | 0/5/0 | 0/4/0 | 0/7/0 | 0/0/0 | 0/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| tree: path reversed | path[h-1-i] instead of path[i] | 0/5/0 | 0/4/0 | 0/7/0 | 0/0/0 | 0/196/0 | RB, ACVP, MB, E9 | both | both | FN botan-valid-1 |
| HSS: Nspk not compared with L | parses with Nspk and ignores L | 1/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 20/0/0 | RB, E9 | both | both | FP botan-invalid-1 (Signature signs only root level) |
| HSS: Nspk ignored | parses with L and ignores Nspk | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 16/0/0 | E9 | E9 only | E9 only | FP sha256_m24_multilevel#7 (Nspk = 0 instead of 1, rest unchanged (Section 6.3: Nspk + 1) |
| HSS: Nspk + 1 <= L | accepts fewer levels | 1/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 8/0/0 | RB, E9 | both | both | FP botan-invalid-1 (Signature signs only root level) |
| HSS: Nspk + 1 in 32 bits | with L = 0 and Nspk = 0xFFFFFFFF it gives 0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | — | NONE | none |  |
| HSS: L = 0 treated as 1 | default value for a zero L | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 4/0/0 | E9 | E9 only | E9 only | FP sha256_m24_multilevel#37 (L = 0 in the key, valid L = 1 signature (Section 6.3: Nspk +) |
| HSS: at most 4 intermediate signatures | bound of the chain loop | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 4/0/0 | E9 | E9 only | E9 only | FP sha256_m24_multilevel#51 (L = 8, sig[6] (signature of pub[7]): one bit flipped in y[0]) |
| HSS: intermediate signatures not checked | verifies only the message signature, with the last key | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 42/0/0 | E9 | E9 only | E9 only | FP mixed_families#24 (the same chain with one bit of y[0] of sig[0] flipped (INVAL) |
| HSS: message signature with pub[0] | wrong key in the last step | 0/2/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/28/0 | RB, E9 | both | both | FN botan-valid-1 |
| HSS: each signature with the key it certifies | order of the key update | 0/2/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/28/0 | RB, E9 | both | both | FN botan-valid-1 |
| HSS: message signature not verified | checks the chain and forgets the message | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 667/0/0 | E9 | E9 only | E9 only | FP mixed_families#1 (key LMS_SHAKE_M32_H5 / LMOTS_SHAKE_N32_W8; the signature is ) |
| conforming: rejects trailing bytes | strict reading; the RFC leaves it open | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | — | NONE | none |  |
| conforming: rejects L > 8 | strict reading; the RFC leaves it open | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | — | NONE | none |  |

Vectors per collection (without "acceptable"): RB 8, ACVP 16, MB 19, MBd 13572, E9 1321
Mutants: 49. Now: both 32; E9 only 11; public only 0; none 6.
With RB as the only public collection: both 27; E9 only 16; RB only 0; none 6.
Change class: typecodes: low byte only: E9 only -> both (MBd); LM-OTS: key typecode used without comparing: E9 only -> both (MB, MBd); LMS: key typecode used without comparing: E9 only -> both (ACVP, MB); q: reduced modulo 2^h: E9 only -> both (MB, MBd); root: not compared: E9 only -> both (ACVP, MB, MBd)
Detected by none: LMS signature: extra bytes accepted; q: not checked; q: q <= 2^h; HSS: Nspk + 1 in 32 bits; conforming: rejects trailing bytes; conforming: rejects L > 8
