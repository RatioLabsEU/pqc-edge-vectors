Each cell: accepts invalid / rejects valid or gives another result / breaks (FP/FN/ERR).

| Mutant | Fault it represents | W | E3 | E2c | E11 | E12 | Detected by |
|---|---|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| ek: length not checked | does not check the length of ek and reads whatever is there | 30/0/26 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| ek: accepts extra bytes | only checks that ek is not too short | 30/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| modulus: not checked | the modulus check of 7.2 is missing (as in round-3 Kyber) | 336/0/0 | 540/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: ByteDecode12 without reduction | decodes without reducing modulo q (poly_frombytes of Kyber r3): the round trip of 7.2 becomes an empty check | 336/0/0 | 540/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: > q instead of >= q | accepts the coefficient equal to q | 18/0/0 | 462/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: high nibble only | only rejects values >= 0xE00 (lets q..0xDFF through) | 18/0/0 | 482/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: byte-wise comparison | compares the high and the low byte separately (high >= 0x0D and low >= 0x01): lets 0xE00 and 0xF00 through | 0/0/0 | 19/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only ours |
| modulus: also scans rho | the loop uses len(ek) and checks rho as if it were coefficients | 0/396/0 | 0/3/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the last polynomial | loop that stops one polynomial early | 12/0/0 | 176/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the first polynomial | loop that starts at 1 | 12/0/0 | 186/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the first coefficient | off-by-one at the start of each polynomial | 18/0/0 | 13/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the last coefficient | off-by-one at the end of each polynomial | 18/0/0 | 13/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the last 4 coefficients | tail of the vector loop not processed (4) | 18/0/0 | 63/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the last 8 coefficients | tail not processed (8) | 18/0/0 | 84/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the last 16 coefficients | tail not processed (16) | 18/0/0 | 105/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the odd coefficients | of every 3 bytes (2 coefficients) only checks the first | 18/0/0 | 277/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without the even coefficients | of every 3 bytes only checks the second | 18/0/0 | 251/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without register 7 (112-127) | one register of 16 coefficients not checked | 0/0/0 | 22/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only ours |
| modulus: without lane 0 of 8 | one lane of a register of 8 is not checked | 18/0/0 | 125/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without lane 3 of 8 | one lane of a register of 8 is not checked | 0/0/0 | 39/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only ours |
| modulus: without lane 7 of 8 | one lane of a register of 8 is not checked | 18/0/0 | 110/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without lane 0 of 16 | one lane of a register of 16 is not checked | 18/0/0 | 97/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without lane 5 of 16 | one lane of a register of 16 is not checked | 0/0/0 | 16/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only ours |
| modulus: without lane 10 of 16 | one lane of a register of 16 is not checked | 0/0/0 | 10/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only ours |
| modulus: without lane 15 of 16 | one lane of a register of 16 is not checked | 18/0/0 | 83/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| modulus: without t[0][50] | a single interior position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NONE |
| modulus: without t[0][100] | a single interior position not checked | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only ours |
| modulus: without t[1][100] | a single interior position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NONE |
| modulus: without t[last][128] | a single interior position not checked | 0/0/0 | 8/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only ours |
| modulus: without t[last][200] | a single interior position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NONE |
| c: length not checked | does not check the length of the ciphertext | 33/0/33 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| c: accepts extra bytes | only checks that c is not too short | 33/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| dk: length not checked | does not check the length of the expanded key | 3/0/3 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| dk: accepts extra bytes | only checks that dk is not too short | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| seed: length not checked | does not check the length of d‖z | 30/0/30 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| seed: accepts extra bytes | only checks that d‖z is not too short | 30/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| hash: not checked | the check H(ek) == h of 7.3 is missing | 6/0/0 | 0/0/0 | 114/0/0 | 0/0/0 | 0/0/0 | both |
| hash: compares 16 bytes | truncated comparison of the hash | 0/0/0 | 0/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | only ours |
| hash: compares 31 bytes | comparison that leaves out the last byte | 0/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | 0/0/0 | only ours |
| hash: compares the last 16 | comparison that starts halfway through the hash | 3/0/0 | 0/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | both |
| hash: with strcmp | comparison that stops at the first zero byte | 0/0/0 | 0/0/0 | 73/0/0 | 0/0/0 | 0/0/0 | only ours |
| rejection: none | returns the decrypted K' even if the re-encryption does not match | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| rejection: explicit | returns an error instead of J(z‖c) | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| rejection: constant K | returns 32 zero bytes | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| rejection: s instead of z | uses the first 32 bytes of dk_PKE as z | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| rejection: J(z) without c | does not feed the ciphertext into J | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| rejection: J(z‖H(c)) | rejection of round-3 Kyber (KDF(z‖H(c))) | 0/96/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| import: z set to zero | does not copy z when importing the expanded key | 0/6/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| import: z read from h | reads z 32 bytes early, where h is | 0/6/0 | 0/0/0 | 0/18/0 | 0/0/0 | 0/0/0 | both |
| re-encryption: without the last byte of c1 | off-by-one at the end of u | 0/6/0 | 0/0/0 | 0/3/0 | 0/0/0 | 0/0/0 | both |
| re-encryption: without the last byte of c2 | off-by-one at the end of v | 0/6/0 | 0/0/0 | 0/3/0 | 0/0/0 | 0/0/0 | both |
| re-encryption: without c2 | only compares c1 (u) | 0/18/0 | 0/0/0 | 0/6/0 | 0/0/0 | 0/0/0 | both |
| re-encryption: without c1 | only compares c2 (v) | 0/37/0 | 0/0/0 | 0/6/0 | 0/0/0 | 0/0/0 | both |
| re-encryption: without the last polynomial of c1 | loop over the polynomials of u that stops one early | 0/14/0 | 0/0/0 | 0/3/0 | 0/0/0 | 0/0/0 | both |
| re-encryption: compares 32 bytes | memcmp with the length of K instead of that of c | 0/49/0 | 0/0/0 | 0/9/0 | 0/0/0 | 0/0/0 | both |
| re-encryption: with strcmp | comparison that stops at the first zero byte | 0/46/0 | 0/0/0 | 0/9/0 | 0/0/0 | 0/0/0 | both |
| Compress c1 (du): truncates | rounds down instead of to the nearest | 0/795/0 | 0/3/0 | 0/6/0 | 0/81/0 | 0/45/0 | both |
| Compress c1 (du): rounding +1 | rounding constant (q+1)/2 instead of (q-1)/2 | 0/169/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| Compress c1 (du): rounding -1 | rounding constant (q-3)/2 instead of (q-1)/2 | 0/151/0 | 0/0/0 | 0/0/0 | 0/27/0 | 0/0/0 | both |
| Compress c1 (du): no mod 2^d | the value 2^d spills into the next coefficient when packing | 0/59/0 | 0/0/0 | 0/0/0 | 0/27/0 | 0/0/0 | both |
| Decompress c1 (du): truncates | rounds down instead of to the nearest | 0/0/0 | 0/0/0 | 0/0/0 | 0/78/0 | 0/42/0 | only ours |
| Decompress c1 (du): rounding +1 | rounding constant 2^(d-1)+1 | 0/0/0 | 0/0/0 | 0/0/0 | 0/9/0 | 0/28/0 | only ours |
| Decompress c1 (du): rounding -1 | rounding constant 2^(d-1)-1 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/1/0 | only ours |
| Compress c2 (dv): truncates | rounds down instead of to the nearest | 0/795/0 | 0/3/0 | 0/6/0 | 0/81/0 | 0/45/0 | both |
| Compress c2 (dv): rounding +1 | rounding constant (q+1)/2 instead of (q-1)/2 | 0/52/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/15/0 | both |
| Compress c2 (dv): rounding -1 | rounding constant (q-3)/2 instead of (q-1)/2 | 0/54/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/15/0 | both |
| Compress c2 (dv): no mod 2^d | the value 2^d spills into the next coefficient when packing | 0/743/0 | 0/2/0 | 0/6/0 | 0/81/0 | 0/45/0 | both |
| Decompress c2 (dv): truncates | rounds down instead of to the nearest | 0/0/0 | 0/0/0 | 0/0/0 | 0/16/0 | 0/6/0 | only ours |
| Decompress c2 (dv): rounding +1 | rounding constant 2^(d-1)+1 | 0/0/0 | 0/0/0 | 0/0/0 | 0/8/0 | 0/2/0 | only ours |
| Decompress c2 (dv): rounding -1 | rounding constant 2^(d-1)-1 | 0/0/0 | 0/0/0 | 0/0/0 | 0/7/0 | 0/1/0 | only ours |
| Compress message (d=1): truncates | rounds down instead of to the nearest | 0/396/0 | 0/0/0 | 0/6/0 | 0/81/0 | 0/45/0 | both |
| Compress message (d=1): rounding +1 | rounding constant (q+1)/2 instead of (q-1)/2 | 0/0/0 | 0/0/0 | 0/0/0 | 0/15/0 | 0/3/0 | only ours |
| Compress message (d=1): rounding -1 | rounding constant (q-3)/2 instead of (q-1)/2 | 0/0/0 | 0/0/0 | 0/0/0 | 0/15/0 | 0/3/0 | only ours |
| Compress message (d=1): no mod 2^d | the value 2^d spills into the next coefficient when packing | 0/393/0 | 0/0/0 | 0/6/0 | 0/78/0 | 0/26/0 | both |
| Decompress message (d=1): truncates | rounds down instead of to the nearest | 0/440/0 | 0/1/0 | 0/4/0 | 0/54/0 | 0/45/0 | both |
| Decompress message (d=1): rounding +1 | rounding constant 2^(d-1)+1 | 0/463/0 | 0/1/0 | 0/2/0 | 0/54/0 | 0/15/0 | both |
| key generation: G(d) without k | the domain separation by k of algorithm 13 is missing | 0/783/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | only W |
| matrix: rho‖i‖j | SampleNTT indices in the wrong order (A transposed) | 0/1185/0 | 0/3/0 | 0/6/0 | 0/81/0 | 0/45/0 | both |
| SampleNTT: accepts d = q | rejection sampling with <= instead of < | 0/573/0 | 0/1/0 | 0/6/0 | 0/54/0 | 0/15/0 | both |
| ML-KEM-512: e1 and e2 with eta1 | uses eta1 = 3 where the standard requires eta2 = 2 | 0/265/0 | 0/1/0 | 0/2/0 | 0/27/0 | 0/15/0 | both |
| round-3 Kyber | m = H(m) and K = KDF(K‖H(c)): the version before the standard | 0/891/0 | 0/3/0 | 0/24/0 | 0/81/0 | 0/45/0 | both |

Vectors per collection: W 1725, E3 543, E2c 138, E11 81, E12 45
Mutants: 81. only W: 10; only ours: 18; both: 50; none: 3

First vector that detects each mutant (or on which it breaks), per collection:

- ek: length not checked: W FP mlkem_512_encaps_test tcId 220 (Public key is too long); W ERR mlkem_512_encaps_test tcId 210 (IndexError)
- ek: accepts extra bytes: W FP mlkem_512_encaps_test tcId 220 (Public key is too long)
- modulus: not checked: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: ByteDecode12 without reduction: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: > q instead of >= q: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: high nibble only: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: byte-wise comparison: E3 FP mlkem_512_encaps_sparse_modulus_test tcId 71 (Coefficient 1 of polynomial 0 is 3584 (0xe00))
- modulus: also scans rho: W FN mlkem_512_encaps_test tcId 10 (Test vector based on official round 3 seeds 0); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control))
- modulus: without the last polynomial: W FP mlkem_512_encaps_test tcId 6 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 35 (Coefficient 0 of polynomial 1 is q (3329))
- modulus: without the first polynomial: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: without the first coefficient: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: without the last coefficient: W FP mlkem_512_encaps_test tcId 3 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 34 (Coefficient 255 of polynomial 0 is q (3329))
- modulus: without the last 4 coefficients: W FP mlkem_512_encaps_test tcId 3 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 31 (Coefficient 252 of polynomial 0 is q (3329))
- modulus: without the last 8 coefficients: W FP mlkem_512_encaps_test tcId 3 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 29 (Coefficient 248 of polynomial 0 is q (3329))
- modulus: without the last 16 coefficients: W FP mlkem_512_encaps_test tcId 3 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 27 (Coefficient 240 of polynomial 0 is q (3329))
- modulus: without the odd coefficients: W FP mlkem_512_encaps_test tcId 3 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 3 (Coefficient 1 of polynomial 0 is q (3329))
- modulus: without the even coefficients: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: without register 7 (112-127): E3 FP mlkem_512_encaps_sparse_modulus_test tcId 19 (Coefficient 127 of polynomial 0 is q (3329))
- modulus: without lane 0 of 8: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: without lane 3 of 8: E3 FP mlkem_512_encaps_sparse_modulus_test tcId 5 (Coefficient 3 of polynomial 0 is q (3329))
- modulus: without lane 7 of 8: W FP mlkem_512_encaps_test tcId 3 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 7 (Coefficient 7 of polynomial 0 is q (3329))
- modulus: without lane 0 of 16: W FP mlkem_512_encaps_test tcId 2 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 2 (Coefficient 0 of polynomial 0 is q (3329))
- modulus: without lane 5 of 16: E3 FP mlkem_512_encaps_sparse_modulus_test tcId 94 (Coefficients 100 and 101 of polynomial 0 are 3328 and 3329 ()
- modulus: without lane 10 of 16: E3 FP mlkem_512_encaps_sparse_modulus_test tcId 108 (Diagonal: coefficient 170 of polynomial 0 is q (block 10 of )
- modulus: without lane 15 of 16: W FP mlkem_512_encaps_test tcId 3 (); E3 FP mlkem_512_encaps_sparse_modulus_test tcId 10 (Coefficient 15 of polynomial 0 is q (3329))
- modulus: without t[0][100]: E3 FP mlkem_512_encaps_sparse_modulus_test tcId 95 (Coefficients 100 and 101 of polynomial 0 are 3329 and 3328 ()
- modulus: without t[last][128]: E3 FP mlkem_512_encaps_sparse_modulus_test tcId 53 (Coefficient 128 of polynomial 1 is q (3329))
- c: length not checked: W FP mlkem_512_test tcId 132 (Ciphertext too long); W ERR mlkem_512_test tcId 112 (IndexError)
- c: accepts extra bytes: W FP mlkem_512_test tcId 132 (Ciphertext too long)
- dk: length not checked: W FP mlkem_512_semi_expanded_decaps_test tcId 5 (Decapsulation key too long (1633 bytes instead of 1632)); W ERR mlkem_512_semi_expanded_decaps_test tcId 4 (IndexError)
- dk: accepts extra bytes: W FP mlkem_512_semi_expanded_decaps_test tcId 5 (Decapsulation key too long (1633 bytes instead of 1632))
- seed: length not checked: W FP mlkem_512_test tcId 122 (Private key too long); W ERR mlkem_512_test tcId 102 (IndexError)
- seed: accepts extra bytes: W FP mlkem_512_test tcId 122 (Private key too long)
- hash: not checked: W FP mlkem_512_semi_expanded_decaps_test tcId 6 (Decapsulation key with corrupted hash); E2c FP mlkem_512_semi_expanded_decaps_hash_check_test tcId 3 (Bit 0 of byte 0 of the stored hash flipped)
- hash: compares 16 bytes: E2c FP mlkem_512_semi_expanded_decaps_hash_check_test tcId 19 (Bit 0 of byte 16 of the stored hash flipped)
- hash: compares 31 bytes: E2c FP mlkem_512_semi_expanded_decaps_hash_check_test tcId 34 (Bit 7 of byte 31 of the stored hash flipped)
- hash: compares the last 16: W FP mlkem_512_semi_expanded_decaps_test tcId 6 (Decapsulation key with corrupted hash); E2c FP mlkem_512_semi_expanded_decaps_hash_check_test tcId 3 (Bit 0 of byte 0 of the stored hash flipped)
- hash: with strcmp: E2c FP mlkem_512_semi_expanded_decaps_hash_check_test tcId 9 (Bit 6 of byte 6 of the stored hash flipped)
- rejection: none: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- rejection: explicit: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- rejection: constant K: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- rejection: s instead of z: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- rejection: J(z) without c: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- rejection: J(z‖H(c)): W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- import: z set to zero: W FN mlkem_512_semi_expanded_decaps_test tcId 8 (Decapsulation key with last byte of c1 zeroed that makes dec); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- import: z read from h: W FN mlkem_512_semi_expanded_decaps_test tcId 8 (Decapsulation key with last byte of c1 zeroed that makes dec); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- re-encryption: without the last byte of c1: W FN mlkem_512_test tcId 196 (Ciphertext modified at byte 639 (c1 poly-block 1); implicit ); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 42 (Key with z modified and a ciphertext that fails re-encryptio)
- re-encryption: without the last byte of c2: W FN mlkem_512_test tcId 200 (Ciphertext modified at byte 767 (c2); implicit rejection mus); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 44 (Key with z modified and a ciphertext that fails re-encryptio)
- re-encryption: without c2: W FN mlkem_512_test tcId 161 (Bit flipped ciphertext); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 43 (Key with z modified and a ciphertext that fails re-encryptio)
- re-encryption: without c1: W FN mlkem_512_test tcId 152 (Bit flipped ciphertext); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 41 (Key with z modified and a ciphertext that fails re-encryptio)
- re-encryption: without the last polynomial of c1: W FN mlkem_512_test tcId 158 (Bit flipped ciphertext); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 42 (Key with z modified and a ciphertext that fails re-encryptio)
- re-encryption: compares 32 bytes: W FN mlkem_512_test tcId 154 (Bit flipped ciphertext); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 42 (Key with z modified and a ciphertext that fails re-encryptio)
- re-encryption: with strcmp: W FN mlkem_512_test tcId 1 (); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 42 (Key with z modified and a ciphertext that fails re-encryptio)
- Compress c1 (du): truncates: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Compress c1 (du): rounding +1: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0)
- Compress c1 (du): rounding -1: W FN mlkem_512_test tcId 12 (Test vector based on official round 3 seeds 10); E11 FN mlkem_1024_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Compress c1 (du): no mod 2^d: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E11 FN mlkem_768_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Decompress c1 (du): truncates: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 2 (w = 833 at the first coefficient with that message bit (coef); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 2 (every coefficient of w set: where the message bit is 1, the )
- Decompress c1 (du): rounding +1: E11 FN mlkem_1024_semi_expanded_decaps_rounding_test tcId 3 (w = 833 at a coefficient in lane 7 of 8 (coefficient 103); C); E12 FN mlkem_768_semi_expanded_decaps_every_w_test tcId 2 (every coefficient of w set: where the message bit is 1, the )
- Decompress c1 (du): rounding -1: E12 FN mlkem_768_semi_expanded_decaps_every_w_test tcId 14 (every coefficient of w set: where the message bit is 1, the )
- Compress c2 (dv): truncates: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Compress c2 (dv): rounding +1: W FN mlkem_512_test tcId 15 (Test vector based on official round 3 seeds 13); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Compress c2 (dv): rounding -1: W FN mlkem_512_test tcId 8 (Test vector based on official round 3 seeds 6); E12 FN mlkem_1024_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Compress c2 (dv): no mod 2^d: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Decompress c2 (dv): truncates: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 4 (w = 833 at a coefficient in lane 15 of 16 (coefficient 31); ); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 2 (every coefficient of w set: where the message bit is 1, the )
- Decompress c2 (dv): rounding +1: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 26 (every coefficient of w on the boundary nearest to q/4: 833 w); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 14 (every coefficient of w set: where the message bit is 1, the )
- Decompress c2 (dv): rounding -1: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 23 (w = 2497 at a coefficient in lane 7 of 8 (coefficient 39); C); E12 FN mlkem_768_semi_expanded_decaps_every_w_test tcId 14 (every coefficient of w set: where the message bit is 1, the )
- Compress message (d=1): truncates: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Compress message (d=1): rounding +1: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 18 (w = 832 at the first coefficient with that message bit (coef); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 8 (every coefficient of w set: where the message bit is 1, the )
- Compress message (d=1): rounding -1: E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 22 (w = 2497 at the first coefficient with that message bit (coe); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 8 (every coefficient of w set: where the message bit is 1, the )
- Compress message (d=1): no mod 2^d: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Decompress message (d=1): truncates: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E3 FN mlkem_1024_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_768_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- Decompress message (d=1): rounding +1: W FN mlkem_512_test tcId 3 (Test vector based on official round 3 seeds 1); E3 FN mlkem_768_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_768_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_1024_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- key generation: G(d) without k: W FN mlkem_512_test tcId 1 ()
- matrix: rho‖i‖j: W FN mlkem_512_test tcId 1 (); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- SampleNTT: accepts d = q: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E3 FN mlkem_1024_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_768_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_1024_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- ML-KEM-512: e1 and e2 with eta1: W FN mlkem_512_test tcId 2 (Test vector based on official round 3 seeds 0); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
- round-3 Kyber: W FN mlkem_512_test tcId 1 (); E3 FN mlkem_512_encaps_sparse_modulus_test tcId 1 (Base key of this group, well formed (control)); E2c FN mlkem_512_semi_expanded_decaps_hash_check_test tcId 1 (Base key of this group and a ciphertext made for it (control); E11 FN mlkem_512_semi_expanded_decaps_rounding_test tcId 1 (Base key of this group and a ciphertext made for it (control); E12 FN mlkem_512_semi_expanded_decaps_every_w_test tcId 1 (Base key of this group and a ciphertext made for it (control)
