# Blind mutants: which vectors detect them

Mutants written without access to any test vector (blind/; method and self-test in the header of this script
and in blind/selftest.txt). Output of `python3 -B measurements/mutants_blind.py vectors <Wycheproof testvectors_v1> 8`.

## ML-KEM

Each cell: accepts invalid / rejects valid or gives another result / breaks (FP/FN/ERR).

| Blind mutant | Fault it represents | W | E3 | E2c | E11 | E12 | Detected by |
|---|---|---|---|---|---|---|---|
| clean version | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| ek_min_length | Length check of ek with `<` instead of `!=`: accepts ek with extra bytes at the end, uses the first 384k+32 and computes H(ek) over everything received. Typical of slice-based APIs (Go, Rust) that only check that there is enough. | 30/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| ek_no_modulus_check | The modulus check of ek is missing: accepts 12-bit integers >= q and reduces them. It was the norm in round-3 Kyber (the check is new in FIPS 203) and shows up in ports made from Kyber. | 336/0/0 | 540/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| ek_modulus_poly0_only | The modulus check only looks at the first polynomial of t (a memcmp of 384 bytes instead of 384k). | 24/0/0 | 342/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| ek_modulus_accepts_q | The modulus check uses `> q` instead of `>= q`: accepts exactly the value q = 3329. | 18/0/0 | 462/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| ek_modulus_even_only | The modulus check only looks at the even coefficients: the odd one of each group of 3 bytes is assembled with a signed char and comes out negative when it is 2048 or more, so it always passes. | 18/0/0 | 277/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| ek_modulus_lane15 | Vectorised modulus check (16 lanes of 16 bits): the final mask ignores lane 15, so coefficients 15, 31, ..., 255 of each polynomial are not checked. | 18/0/0 | 83/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| ek_modulus_no_coef0 | The loop of the modulus check starts at 1: coefficient 0 of each polynomial is not checked. | 18/0/0 | 13/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| c_min_length | Length check of the ciphertext with `<` instead of `!=`: accepts c with extra bytes and ignores them (also in J(z\|\|c)). | 33/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| dk_min_length | Length check of dk with `<` instead of `!=`: accepts dk with extra bytes and ignores them. | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| dk_no_hash_check | The check H(ek) == h of dk is missing (new in FIPS 203; many Kyber implementations did not have it). Uses the stored h as it is. | 6/0/0 | 0/0/0 | 114/0/0 | 0/0/0 | 0/0/0 | both |
| dk_hash_8_bytes | The check of h compares only 8 bytes: memcmp(a, b, sizeof(h)) with h a pointer. | 0/0/0 | 0/0/0 | 72/0/0 | 0/0/0 | 0/0/0 | only ours |
| dk_strict_s | Over-strict fault: rejects dk if s_hat carries a 12-bit integer >= q, which FIPS 203 does not require (there it is reduced modulo q). Happens in private-key parsers that reuse the strict decoder of the public key. | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NONE |
| dk_strict_ek | Over-strict fault: applies the modulus check of 7.2 to the ek inside dk and rejects if it fails; FIPS 203 does not require it in decapsulation. | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NONE |
| fo_c1_only | The comparison of the recomputed ciphertext only looks at c1 (the part of u) and forgets c2 (that of v). | 0/18/0 | 0/0/0 | 0/6/0 | 0/0/0 | 0/0/0 | both |
| fo_no_last_byte | The comparison of the recomputed ciphertext stops one byte early (loop up to len-1). | 0/6/0 | 0/0/0 | 0/3/0 | 0/0/0 | 0/0/0 | both |
| fo_last_byte_only | Constant-time comparison with `d = a[i]^b[i]` instead of `d \|= ...`: only the last byte counts. | 0/49/0 | 0/0/0 | 0/9/0 | 0/0/0 | 0/0/0 | both |
| fo_half_word | Vectorised comparison in blocks of 32 bytes whose mask is compared with 0xFFFF instead of 0xFFFFFFFF: bytes 16 to 31 of each block are not compared. | 0/30/0 | 0/0/0 | 0/6/0 | 0/0/0 | 0/0/0 | both |
| explicit_rejection | If the recomputed ciphertext does not match, returns an error (None) instead of the implicit-rejection key J(z\|\|c). | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| kyber_style_rejection | Implicit-rejection key in the style of round-3 Kyber: SHAKE256(z \|\| SHA3-256(c)) instead of J(z \|\| c). | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| rejection_reads_h | Offset shifted by 32 bytes when reading z from dk: the rejection key comes from J(h \|\| c) instead of J(z \|\| c). | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| message_threshold_832 | Compress_1 of decryption with the lower threshold off by one (832 already gives 1). A constant error of the kind that can slip in when poly_tomsg is rewritten with a multiplication and a shift (the KyberSlash fix). Invisible with honest inputs: the noise never reaches the threshold. | 0/0/0 | 0/0/0 | 0/0/0 | 0/15/0 | 0/3/0 | only ours |
| message_threshold_lane | Vectorised Compress_1 in blocks of 16: in lane 15 the constant of the upper threshold is off by one (2497 gives 1). Invisible with honest inputs. | 0/0/0 | 0/0/0 | 0/0/0 | 0/7/0 | 0/0/0 | only ours |
| decompress_truncating | Decompress_du and Decompress_dv of decryption without the rounding constant 2^(d-1): (y*q) >> d. Changes each value by 0 or 1; invisible with honest inputs. | 0/0/0 | 0/0/0 | 0/0/0 | 0/78/0 | 0/42/0 | only ours |
| sample_ntt_3_blocks | SampleNTT squeezes 3 blocks of SHAKE128 (504 bytes, like the first step of the Kyber reference) and the loop that asks for more is missing: if they are not enough, the last coefficients of that polynomial of A stay at zero. FAILS WITH HONEST INPUTS with noticeable probability: 0.83 % of the polynomials of A (exact binomial), that is 3.3 %, 7.3 % and 12.5 % of the keys of ML-KEM-512, 768 and 1024. | 0/145/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/15/0 | both |

Vectors per collection: W 1725, E3 543, E2c 138, E11 81, E12 45
Blind mutants: 24. only W: 3; only ours: 4; both: 15; none: 2

## ML-DSA, verification

Each cell: accepts invalid / rejects valid or gives another result / breaks (FP/FN/ERR).

| Blind mutant | Fault it represents | W | E4 | E10 | E13 | Detected by |
|---|---|---|---|---|---|---|
| clean version | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| ctx_no_limit | \|ctx\| <= 255 is not checked and the length is stored in a uint8: a context of 256 bytes or more is accepted with the length byte truncated (len & 0xFF). | 6/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | both |
| ctx_255_rejected | Limit of the context off by one on the strict side: rejects \|ctx\| = 255, which is valid (`>=` instead of `>`). | 0/3/0 | 0/0/0 | 0/3/0 | 0/0/0 | both |
| ctx_as_c_string | The context is passed as a C string and its length is taken with strlen: it is cut at the first zero byte. | 0/0/0 | 0/0/0 | 0/1/0 | 0/0/0 | only ours |
| sig_min_length | Length check of the signature with `<` instead of `!=`: accepts signatures with extra bytes at the end. | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| pk_min_length | Length check of pk with `<` instead of `!=`: accepts pk with extra bytes; tr is computed over the part that was read (as when the key is parsed into a structure and encoded again). | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| hint_unordered | HintBitUnpack does not check that the indices of each polynomial are strictly increasing (malleable signature; it is one of the checks that Dilithium added for strong unforgeability). | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| hint_allows_repeats | Order of the hints checked with `>` instead of `>=`: lets a repeated index in a row through. | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| hint_order_from_third | The order check starts one index late: the pair formed by the first and the second hint of each polynomial is not compared. | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| hint_no_zero_padding | HintBitUnpack does not check that the unused index bytes (up to omega) are zero (malleable signature). | 3/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | both |
| hint_padding_skips_last | The loop that checks the zero padding stops one byte early (up to omega-1): the last index byte is not checked. | 0/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | only ours |
| hint_count_up_to_omega_plus_1 | Bound of the cumulative counts off by one: allows a count of omega+1 and then reads the first count byte as an index. | 2/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| hint_no_monotonicity | No check that the cumulative count of each polynomial does not go below the previous one: if it does, that polynomial gets no hints instead of the signature being rejected. | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| hint_rejects_exact_omega | Bound of the counts with `>=` instead of `>`: rejects valid signatures with exactly omega hints. FAILS WITH HONEST INPUTS when the signature reaches exactly omega hints: in 300 honest signatures per parameter set it happened once in ML-DSA-44 and once in ML-DSA-65 (of the order of 0.2 to 0.4 %). | 0/6/0 | 0/3/0 | 0/0/0 | 0/3/0 | both |
| z_norm_less_or_equal | Norm of z with `<=` instead of `<`: accepts coefficients of absolute value exactly gamma1-beta. | 5/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | both |
| z_norm_positive_only | The norm is compared signed, without the absolute value: only rejects z >= gamma1-beta; large negative values pass. | 68/0/0 | 202/0/0 | 0/0/0 | 0/0/0 | both |
| z_norm_lane7 | Vectorised norm with 8 lanes of 32 bits: the final mask ignores lane 7 (coefficients 7, 15, ...). | 15/0/0 | 58/0/0 | 0/0/0 | 0/0/0 | both |
| z_norm_no_last_poly | The loop of the norm goes over l-1 polynomials: the last polynomial of z is not checked. | 26/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | both |
| z_norm_no_coef0 | The loop of the norm starts at 1: coefficient 0 of each polynomial of z is not checked. | 3/0/0 | 12/0/0 | 0/0/0 | 0/0/0 | both |
| z_beta_of_44 | Copied table of constants: beta = 78 (that of ML-DSA-44) in every parameter set. In ML-DSA-65 and 87 the bound on z becomes looser; in ML-DSA-44 nothing changes. | 40/0/0 | 272/0/0 | 0/0/0 | 0/0/0 | both |
| usehint_r0_zero | UseHint with `r0 >= 0` instead of `r0 > 0`: with hint 1 and r0 = 0 it adds instead of subtracting. Honest signatures never set a hint where r0 = 0. | 0/3/0 | 0/0/0 | 3/3/0 | 0/0/0 | both |
| decompose_edge | Decompose with r0 in [-gamma2, gamma2) instead of (-gamma2, gamma2] (mod± with the boundary the wrong way round). FAILS WITH HONEST INPUTS if some coefficient of w' falls exactly on the boundary: of the order of 0.3 to 0.5 % of the signatures by the count (256k coefficients over 2*gamma2 residues); in 900 honest signatures it failed once. | 0/5/0 | 0/1/0 | 0/0/0 | 0/151/0 | both |
| expanda_accepts_q | RejNTTPoly accepts the candidate equal to q (`<= q` instead of `< q`). FAILS WITH HONEST INPUTS when the stream of some entry of A contains that value: around 0.05 %, 0.09 % and 0.17 % of the keys of ML-DSA-44, 65 and 87. | 0/3/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| ctilde_compares_32 | The final comparison of c~ looks at 32 bytes (in round-3 Dilithium c~ was 32 bytes in every parameter set); in ML-DSA-65 and 87 the tail of c~ is not compared. | 48/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| ctilde_last_byte_only | Constant-time comparison of c~ with `d = a[i]^b[i]` instead of `d \|= ...`: only the last byte counts. | 142/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |

Vectors per collection: W 631, E4 663, E10 54, E13 304
Blind mutants: 24. only W: 10; only ours: 2; both: 12; none: 0

Total: 48 blind mutants. only W: 13; only ours: 6; both: 27; none: 2
