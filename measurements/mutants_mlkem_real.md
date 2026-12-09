Each cell: accepts invalid / rejects valid or gives another result / breaks (FP/FN/ERR).

| Mutant | Fault it represents | W | E3 | E2c | E11 | E12 | Detected by |
|---|---|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| real: 1024 re-encryption check without the last 32 bytes | [R-MLKEM-01 · CVE-2026-10097; wolfSSL PR 10430] mlkem_cmp_avx2 compares 1536 of 1568 bytes; ML-KEM-1024 only (alg. 18, l. 9): wolfSSL 5.7.0-5.9.1 with AVX2 | 0/3/0 | 0/0/0 | 0/1/0 | 0/0/0 | 0/0/0 | both |
| real: re-encryption check on the first 32 bytes only | [R-MLKEM-02 · CVE-2026-6330] incomplete NEON comparison; modelled as only bytes 0-31 counting, in the three parameter sets (alg. 18, l. 9): wolfSSL 5.7.4-5.9.1 on ARM64 | 0/49/0 | 0/0/0 | 0/9/0 | 0/0/0 | 0/0/0 | both |
| real: Decompress_5 with mask 0x00fb | [R-MLKEM-03 · wolfSSL PR 10430] lane 7 of every 8 of v in ML-KEM-1024 receives 2 bits of coefficient 6 (alg. 15, l. 4): wolfSSL up to 5.9.1 with AVX2 | 0/0/0 | 0/0/0 | 0/0/0 | 0/7/0 | 0/2/0 | only ours |
| real: without the checks of 7.2 and 7.3 | [R-MLKEM-04 · RUSTSEC-2026-0585; pqc-field-notes 2026-mlkem-input-validation] neither the modulus of ek nor the hash of dk: pqcrypto-mlkem <= 0.1.1, liboqs 0.12.0 | 342/0/0 | 540/0/0 | 114/0/0 | 0/0/0 | 0/0/0 | both |
| real: modulus check that never fails | [R-MLKEM-05 · pqc-field-notes 2026-noble-mlkem-modulus-check, 2026-own-implementations] ByteDecode12 without reduction: the round trip of 7.2 never fails; @noble/post-quantum < 0.6.0, keeper-mlkem 1.0.2 | 336/0/0 | 540/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| real: without the modulus check | [R-MLKEM-06 · pqc-field-notes 2026-ssh-hybrid-kex-conformance] encapsulates without calling the encapsulation key check (7.2) that its copy of libcrux has: Dropbear 2026.94 | 336/0/0 | 540/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| real: without the hash check of dk | [R-MLKEM-07 · pqc-field-notes 2026-mlkem-npm-dk-hash-check, 2026-zig-mlkem-dk-hash-check, 2026-own-implementations] does not compare H(ek) with the h stored in dk (7.3): mlkem (npm) 2.7.1, the Zig standard library from 0.16.0, libsodium 1.0.22, cipherlib 0.7.2, quick-mlkem768 0.1.1 | 6/0/0 | 0/0/0 | 114/0/0 | 0/0/0 | 0/0/0 | both |
| real: length of dk not checked | [R-MLKEM-09 · Crucible, symbolic.software/blog/2026-03-23-crucible] accepts a decapsulation key one byte longer or shorter (7.3, 2): Bouncy Castle Java 1.80 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| real: rejection key without z | [R-MLKEM-11 · pqc-field-notes 2026-wolfssl-mlkem-rejection-secret] returns SHAKE256(c[0:32] || c[104:]) instead of J(z||c) (alg. 18, l. 7): wolfSSL 5.8.0 and 5.8.2 with --enable-intelasm | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| real: SHA-3 with a wrong result | [R-MLKEM-12 · RUSTSEC-2025-0133] unverified fallback of vxarq_u64 on aarch64: corrupted SHA-3 (effect model); libcrux 0.0.3 | 0/1185/0 | 0/3/0 | 0/6/0 | 0/81/0 | 0/45/0 | both |
| real: Compress_1 with w = 833 or 2496 | [R-MLKEM-13 · wolfSSL PR 11472] mlkem_to_msg AVX2 and AVX-512 with -831 instead of -832: the coefficients 833 and 2496 give 0 (alg. 15, l. 7); wolfSSL before 5.9.4 | 0/0/0 | 0/0/0 | 0/0/0 | 0/30/0 | 0/7/0 | only ours |
| real: Compress_1 with w in 833..882 | [R-MLKEM-14 · wolfSSL PR 11472] mlkem_to_msg NEON with lower bound 883 instead of 833: the coefficients 833 to 882 give 0 (alg. 15, l. 7); wolfSSL before 5.9.4 on ARM64 | 0/0/0 | 0/0/0 | 0/0/0 | 0/27/0 | 0/7/0 | only ours |
| real: rejection key with SHAKE not reset | [R-MLKEM-15 · wolfSSL PR 11480] mlkem_derive_secret does not reset SHAKE in Intel builds without AVX2 (alg. 18, l. 7; effect model): wolfSSL before 5.9.4 | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| real: Compress_1 with w = 2497 | [R-MLKEM-16 · libsodium 769cda104fd5] poly_tomsg gives 1 instead of 0 with w = 2497 (alg. 15, l. 7); libsodium 1.0.22 | 0/0/0 | 0/0/0 | 0/0/0 | 0/15/0 | 0/3/0 | only ours |

Vectors per collection: W 1725, E3 543, E2c 138, E11 81, E12 45
Mutants: 14. only W: 1; only ours: 4; both: 9; none: 0

First vector that detects each mutant (or on which it breaks), per collection:

- real: 1024 re-encryption check without the last 32 bytes: W FN mlkem_1024_test tcId 201 (Ciphertext modified at byte 1536 (c2); implicit rejection mu); E2c FN mlkem_1024_semi_expanded_decaps_hash_check_test tcId 44 (Key with z modified and a ciphertext that fails re-encryptio)
- real: re-encryption check on the first 32 bytes only: W FN mlkem_512_test tcId 154 (Bit flipped ciphertext); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 42 (Key with z modified and a ciphertext that fails re-encryptio)
- real: Decompress_5 with mask 0x00fb: E11 FN mlkem_1024_semi_expanded_decaps_rounding_test tcId 15 (w = 2496 at a coefficient in lane 7 of 8 (coefficient 103); ); E12 FN mlkem_1024_semi_expanded_decaps_every_w_test tcId 8 (every coefficient of w set: where the message bit is 1, the )
- real: without the checks of 7.2 and 7.3: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329)); E2c FP mlkem_512_semi_expanded_decaps_hash_check_test tcId 3 (Bit 0 of byte 0 of the stored hash flipped)
- real: modulus check that never fails: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- real: without the modulus check: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- real: without the hash check of dk: W FP mlkem_512_semi_expanded_decaps_test tcId 6 (Decapsulation key with corrupted hash); E2c FP mlkem_512_semi_expanded_decaps_hash_check_test tcId 3 (Bit 0 of byte 0 of the stored hash flipped)
- real: length of dk not checked: W FP mlkem_512_semi_expanded_decaps_test tcId 4 (Decapsulation key too short (1631 bytes instead of 1632))
- real: rejection key without z: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- real: SHA-3 with a wrong result: W FN mlkem_512_test tcId 1 (); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- real: Compress_1 with w = 833 or 2496: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 2 (w = 833 at the first coefficient with that message bit (coef); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 2 (every coefficient of w set: where the message bit is 1, the )
- real: Compress_1 with w in 833..882: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 2 (w = 833 at the first coefficient with that message bit (coef); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 2 (every coefficient of w set: where the message bit is 1, the )
- real: rejection key with SHAKE not reset: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- real: Compress_1 with w = 2497: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 22 (w = 2497 at the first coefficient with that message bit (coe); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 8 (every coefficient of w set: where the message bit is 1, the )

## Vector classes that detect each real defect

- **real: 1024 re-encryption check without the last 32 bytes**: 
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c#); implicit rejection must fire, so a re-encryption comparison that skips thi": 2
  - W · valid · MalleableCiphertext · "Decapsulation key with last byte of c# zeroed that makes decapsulation succeed on faulty c# re-encryption comp": 1
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of v; re-encrypt": 1
- **real: re-encryption check on the first 32 bytes only**: 
  - W · valid · - · "Bit flipped ciphertext": 22
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c#); implicit rejection must fire, so a re-encryption comparison that skips thi": 12
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c# poly-block #); implicit rejection must fire, so a re-encryption comparison t": 9
  - W · valid · MalleableCiphertext · "Decapsulation key with last byte of c# zeroed that makes decapsulation succeed on faulty c# re-encryption comp": 6
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of u; re-encrypt": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the first byte of v; re-encryp": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of v; re-encrypt": 3
- **real: Decompress_5 with mask 0x00fb**: 
  - E11 · acceptable · RoundingBoundary · "w = # at a coefficient in lane # of # (coefficient #); Compress_# gives #": 4
  - E12 · acceptable · EveryValueOfW · "every coefficient of w set: where the message bit is #, the values from # on (the last is #); where it is #, f": 2
  - E11 · acceptable · RoundingBoundary · "w = # at the last coefficient with that message bit (coefficient #); Compress_# gives #": 1
  - E11 · acceptable · RoundingBoundary · "every coefficient of w on the boundary nearest to q/#: # where the message bit is #, # where it is #": 1
  - E11 · acceptable · RoundingBoundary · "every coefficient of w on the boundary nearest to #q/#: # where the message bit is #, # where it is #": 1
- **real: without the checks of 7.2 and 7.3**: 
  - W · invalid · - · "Public key not reduced": 300
  - W · invalid · ModulusOverflow · "": 36
  - W · invalid · InvalidDecapsulationKey · "Decapsulation key with corrupted hash": 3
  - W · invalid · InvalidDecapsulationKey · "Decapsulation key with corrupted embedded encapsulation key": 3
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is q (#)": 297
  - E3 · invalid · ModulusOverflow · "Diagonal: coefficient # of polynomial # is q (block # of #, lane # of #)": 144
  - E2c · invalid · InvalidDecapsulationKey · "Bit # of byte # of the stored hash flipped": 96
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is its value in the base key plus q; the key reduces to the base key": 27
  - E3 · invalid · ModulusOverflow · "Coefficients # and # of polynomial # are # and # (they share one byte of the encoding)": 12
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xd#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xe#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xf#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xffe)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xfff)": 9
  - ... and 11 more classes
- **real: modulus check that never fails**: 
  - W · invalid · - · "Public key not reduced": 300
  - W · invalid · ModulusOverflow · "": 36
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is q (#)": 297
  - E3 · invalid · ModulusOverflow · "Diagonal: coefficient # of polynomial # is q (block # of #, lane # of #)": 144
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is its value in the base key plus q; the key reduces to the base key": 27
  - E3 · invalid · ModulusOverflow · "Coefficients # and # of polynomial # are # and # (they share one byte of the encoding)": 12
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xd#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xe#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xf#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xffe)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xfff)": 9
  - E3 · invalid · ModulusOverflow · "Every coefficient below # - q is its value in the base key plus q (# coefficients); the key reduces to the bas": 3
  - E3 · invalid · ModulusOverflow · "Coefficients # and # of polynomial # are q (they share one byte of the encoding)": 3
  - E3 · invalid · ModulusOverflow · "Coefficient # of every polynomial is q": 3
  - ... and 2 more classes
- **real: without the modulus check**: 
  - W · invalid · - · "Public key not reduced": 300
  - W · invalid · ModulusOverflow · "": 36
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is q (#)": 297
  - E3 · invalid · ModulusOverflow · "Diagonal: coefficient # of polynomial # is q (block # of #, lane # of #)": 144
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is its value in the base key plus q; the key reduces to the base key": 27
  - E3 · invalid · ModulusOverflow · "Coefficients # and # of polynomial # are # and # (they share one byte of the encoding)": 12
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xd#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xe#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xf#)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xffe)": 9
  - E3 · invalid · ModulusOverflow · "Coefficient # of polynomial # is # (#xfff)": 9
  - E3 · invalid · ModulusOverflow · "Every coefficient below # - q is its value in the base key plus q (# coefficients); the key reduces to the bas": 3
  - E3 · invalid · ModulusOverflow · "Coefficients # and # of polynomial # are q (they share one byte of the encoding)": 3
  - E3 · invalid · ModulusOverflow · "Coefficient # of every polynomial is q": 3
  - ... and 2 more classes
- **real: without the hash check of dk**: 
  - W · invalid · InvalidDecapsulationKey · "Decapsulation key with corrupted hash": 3
  - W · invalid · InvalidDecapsulationKey · "Decapsulation key with corrupted embedded encapsulation key": 3
  - E2c · invalid · InvalidDecapsulationKey · "Bit # of byte # of the stored hash flipped": 96
  - E2c · invalid · InvalidDecapsulationKey · "Embedded encapsulation key: bit # flipped in the last byte of the first polynomial of t; stored hash unchanged": 3
  - E2c · invalid · InvalidDecapsulationKey · "Embedded encapsulation key: bit # flipped in the middle of t; stored hash unchanged": 3
  - E2c · invalid · InvalidDecapsulationKey · "Embedded encapsulation key: bit # flipped in the last byte of t; stored hash unchanged": 3
  - E2c · invalid · InvalidDecapsulationKey · "Embedded encapsulation key: bit # flipped in the first byte of rho; stored hash unchanged": 3
  - E2c · invalid · InvalidDecapsulationKey · "Embedded encapsulation key: bit # flipped in the byte # of rho; stored hash unchanged": 3
  - E2c · invalid · InvalidDecapsulationKey · "Embedded encapsulation key: bit # flipped in the last byte of rho; stored hash unchanged": 3
- **real: length of dk not checked**: 
  - W · invalid · IncorrectDecapsulationKeyLength · "Decapsulation key too short (# bytes instead of #)": 3
  - W · invalid · IncorrectDecapsulationKeyLength · "Decapsulation key too long (# bytes instead of #)": 3
- **real: rejection key without z**: 
  - W · valid · - · "Random ciphertext": 30
  - W · valid · - · "Bit flipped ciphertext": 30
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c# poly-block #); implicit rejection must fire, so a re-encryption comparison t": 12
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c#); implicit rejection must fire, so a re-encryption comparison that skips thi": 12
  - W · valid · MalleableCiphertext · "Decapsulation key with last byte of c# zeroed that makes decapsulation succeed on faulty c# re-encryption comp": 6
  - W · valid · Strcmp · "": 3
  - W · valid · - · "ciphertext secret and error zero": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the first byte of u; re-encryp": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of u; re-encrypt": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the first byte of v; re-encryp": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of v; re-encrypt": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (all bytes zero): K is J(z || c)": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (all bytes #xff): K is J(z || c)": 3
- **real: SHA-3 with a wrong result**: 
  - W · valid · - · "Test vector based on official round # seeds #": 900
  - W · valid · - · "Rho leads to frequent rejection on matrix expansion": 60
  - W · valid · - · "Rho leads to matrix containing zeroes": 60
  - W · valid · - · "Rho leads to a matrix with unusually large entries": 60
  - W · valid · - · "Random ciphertext": 30
  - W · valid · - · "Bit flipped ciphertext": 30
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c# poly-block #); implicit rejection must fire, so a re-encryption comparison t": 12
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c#); implicit rejection must fire, so a re-encryption comparison that skips thi": 12
  - W · valid · Strcmp · "": 3
  - W · valid · - · "message all #xff": 3
  - W · valid · - · "ciphertext secret and error zero": 3
  - W · valid · - · "Zero secret and error": 3
  - W · valid · - · "Zero error": 3
  - W · valid · - · "Zero secret": 3
  - ... and 12 more classes
- **real: Compress_1 with w = 833 or 2496**: 
  - E11 · acceptable · RoundingBoundary · "w = # at a coefficient in lane # of # (coefficient #); Compress_# gives #": 12
  - E12 · acceptable · EveryValueOfW · "every coefficient of w set: where the message bit is #, the values from # on (the last is #); where it is #, f": 7
  - E11 · acceptable · RoundingBoundary · "w = # at the first coefficient with that message bit (coefficient #); Compress_# gives #": 6
  - E11 · acceptable · RoundingBoundary · "w = # at the last coefficient with that message bit (coefficient #); Compress_# gives #": 6
  - E11 · acceptable · RoundingBoundary · "every coefficient of w on the boundary nearest to q/#: # where the message bit is #, # where it is #": 3
  - E11 · acceptable · RoundingBoundary · "every coefficient of w on the boundary nearest to #q/#: # where the message bit is #, # where it is #": 3
- **real: Compress_1 with w in 833..882**: 
  - E11 · acceptable · RoundingBoundary · "w = # at a coefficient in lane # of # (coefficient #); Compress_# gives #": 12
  - E12 · acceptable · EveryValueOfW · "every coefficient of w set: where the message bit is #, the values from # on (the last is #); where it is #, f": 7
  - E11 · acceptable · RoundingBoundary · "w = # at the first coefficient with that message bit (coefficient #); Compress_# gives #": 6
  - E11 · acceptable · RoundingBoundary · "w = # at the last coefficient with that message bit (coefficient #); Compress_# gives #": 6
  - E11 · acceptable · RoundingBoundary · "every coefficient of w on the boundary nearest to q/#: # where the message bit is #, # where it is #": 3
- **real: rejection key with SHAKE not reset**: 
  - W · valid · - · "Random ciphertext": 30
  - W · valid · - · "Bit flipped ciphertext": 30
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c# poly-block #); implicit rejection must fire, so a re-encryption comparison t": 12
  - W · valid · MalleableCiphertext · "Ciphertext modified at byte # (c#); implicit rejection must fire, so a re-encryption comparison that skips thi": 12
  - W · valid · MalleableCiphertext · "Decapsulation key with last byte of c# zeroed that makes decapsulation succeed on faulty c# re-encryption comp": 6
  - W · valid · Strcmp · "": 3
  - W · valid · - · "ciphertext secret and error zero": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the first byte of u; re-encryp": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of u; re-encrypt": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the first byte of v; re-encryp": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of v; re-encrypt": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (all bytes zero): K is J(z || c)": 3
  - E2c · valid · ImplicitRejection · "Key with z modified and a ciphertext that fails re-encryption (all bytes #xff): K is J(z || c)": 3
- **real: Compress_1 with w = 2497**: 
  - E11 · acceptable · RoundingBoundary · "w = # at a coefficient in lane # of # (coefficient #); Compress_# gives #": 6
  - E11 · acceptable · RoundingBoundary · "w = # at the first coefficient with that message bit (coefficient #); Compress_# gives #": 3
  - E11 · acceptable · RoundingBoundary · "w = # at the last coefficient with that message bit (coefficient #); Compress_# gives #": 3
  - E11 · acceptable · RoundingBoundary · "every coefficient of w on the boundary nearest to #q/#: # where the message bit is #, # where it is #": 3
  - E12 · acceptable · EveryValueOfW · "every coefficient of w set: where the message bit is #, the values from # on (the last is #); where it is #, f": 3

## Our vector classes and how many real defects they detect

| Collection | Result | Flags | Comment (digits = #) | Vectors | Real defects it detects |
|---|---|---|---|---|---|
| E11 | acceptable | RoundingBoundary | every coefficient of w on the boundary nearest to #q/#: # where the message bit is #, # where it is # | 3 | R-MLKEM-03, R-MLKEM-12, R-MLKEM-13, R-MLKEM-16 |
| E11 | acceptable | RoundingBoundary | every coefficient of w on the boundary nearest to q/#: # where the message bit is #, # where it is # | 3 | R-MLKEM-03, R-MLKEM-12, R-MLKEM-13, R-MLKEM-14 |
| E11 | acceptable | RoundingBoundary | w = # at a coefficient in lane # of # (coefficient #); Compress_# gives # | 36 | R-MLKEM-03, R-MLKEM-12, R-MLKEM-13, R-MLKEM-14, R-MLKEM-16 |
| E11 | acceptable | RoundingBoundary | w = # at the first coefficient with that message bit (coefficient #); Compress_# gives # | 18 | R-MLKEM-12, R-MLKEM-13, R-MLKEM-14, R-MLKEM-16 |
| E11 | acceptable | RoundingBoundary | w = # at the last coefficient with that message bit (coefficient #); Compress_# gives # | 18 | R-MLKEM-03, R-MLKEM-12, R-MLKEM-13, R-MLKEM-14, R-MLKEM-16 |
| E11 | valid | - | Base key of this group and a ciphertext made for it (control: honest key) | 3 | R-MLKEM-12 |
| E12 | acceptable | EveryValueOfW | every coefficient of w set: where the message bit is #, the values from # on (the last is #); where it is #, f | 42 | R-MLKEM-03, R-MLKEM-12, R-MLKEM-13, R-MLKEM-14, R-MLKEM-16 |
| E12 | valid | - | Base key of this group and a ciphertext made for it (control: honest key) | 3 | R-MLKEM-12 |
| E2c | invalid | InvalidDecapsulationKey | Bit # of byte # of the stored hash flipped | 96 | R-MLKEM-04, R-MLKEM-07 |
| E2c | invalid | InvalidDecapsulationKey | Embedded encapsulation key: bit # flipped in the byte # of rho; stored hash unchanged | 3 | R-MLKEM-04, R-MLKEM-07 |
| E2c | invalid | InvalidDecapsulationKey | Embedded encapsulation key: bit # flipped in the first byte of rho; stored hash unchanged | 3 | R-MLKEM-04, R-MLKEM-07 |
| E2c | invalid | InvalidDecapsulationKey | Embedded encapsulation key: bit # flipped in the last byte of rho; stored hash unchanged | 3 | R-MLKEM-04, R-MLKEM-07 |
| E2c | invalid | InvalidDecapsulationKey | Embedded encapsulation key: bit # flipped in the last byte of t; stored hash unchanged | 3 | R-MLKEM-04, R-MLKEM-07 |
| E2c | invalid | InvalidDecapsulationKey | Embedded encapsulation key: bit # flipped in the last byte of the first polynomial of t; stored hash unchanged | 3 | R-MLKEM-04, R-MLKEM-07 |
| E2c | invalid | InvalidDecapsulationKey | Embedded encapsulation key: bit # flipped in the middle of t; stored hash unchanged | 3 | R-MLKEM-04, R-MLKEM-07 |
| E2c | valid | - | Base key of this group and a ciphertext made for it (control) | 3 | R-MLKEM-12 |
| E2c | valid | - | Base key with two bits of z flipped: z is not covered by the hash and is not used for this ciphertext | 3 | R-MLKEM-12 |
| E2c | valid | ImplicitRejection | Key with z modified and a ciphertext that fails re-encryption (all bytes #xff): K is J(z // c) | 3 | R-MLKEM-11, R-MLKEM-15 |
| E2c | valid | ImplicitRejection | Key with z modified and a ciphertext that fails re-encryption (all bytes zero): K is J(z // c) | 3 | R-MLKEM-11, R-MLKEM-15 |
| E2c | valid | ImplicitRejection | Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the first byte of u; re-encryp | 3 | R-MLKEM-11, R-MLKEM-15 |
| E2c | valid | ImplicitRejection | Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the first byte of v; re-encryp | 3 | R-MLKEM-02, R-MLKEM-11, R-MLKEM-15 |
| E2c | valid | ImplicitRejection | Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of u; re-encrypt | 3 | R-MLKEM-02, R-MLKEM-11, R-MLKEM-15 |
| E2c | valid | ImplicitRejection | Key with z modified and a ciphertext that fails re-encryption (bit # flipped in the last byte of v; re-encrypt | 3 | R-MLKEM-01, R-MLKEM-02, R-MLKEM-11, R-MLKEM-15 |
| E3 | invalid | ModulusOverflow | Coefficient # of every polynomial is q | 3 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficient # of polynomial # is # (#xd#) | 9 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficient # of polynomial # is # (#xe#) | 9 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficient # of polynomial # is # (#xf#) | 9 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficient # of polynomial # is # (#xffe) | 9 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficient # of polynomial # is # (#xfff) | 9 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficient # of polynomial # is its value in the base key plus q; the key reduces to the base key | 27 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficient # of polynomial # is q (#) | 297 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficients # and # of polynomial # are # and # (they share one byte of the encoding) | 12 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Coefficients # and # of polynomial # are q (they share one byte of the encoding) | 3 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Diagonal: coefficient # of polynomial # is q (block # of #, lane # of #) | 144 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Every coefficient below # - q is its value in the base key plus q (# coefficients); the key reduces to the bas | 3 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Every coefficient is # (all the bytes of t are #xff) | 3 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | invalid | ModulusOverflow | Every coefficient is q (the vector t reduces to zero) | 3 | R-MLKEM-04, R-MLKEM-05, R-MLKEM-06 |
| E3 | valid | - | Base key of this group, well formed (control) | 3 | R-MLKEM-12 |
