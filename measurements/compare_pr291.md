Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| List | Mutant | W | P291 | E4 | E10 | E7 | What pull request 291 changes |
|---|---|---|---|---|---|---|---|
| - | reference without fault | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| general | norm: not checked | 127/0/0 | 6/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: <= instead of < | 5/0/0 | 6/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: bound gamma1 | 127/0/0 | 6/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: positive side only | 68/0/0 | 3/0/0 | 202/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: negative side only | 59/0/0 | 3/0/0 | 202/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without the last polynomial | 26/0/0 | 0/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without the first polynomial | 32/0/0 | 0/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without the last 4 coefficients | 4/0/0 | 0/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without the last 8 coefficients | 7/0/0 | 0/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without the last 16 coefficients | 13/0/0 | 0/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without the last coefficient | 4/0/0 | 0/0/0 | 12/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without the first coefficient | 3/0/0 | 0/0/0 | 12/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 0 of 16 | 6/0/0 | 0/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 5 of 16 | 10/0/0 | 0/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 10 of 16 | 9/0/0 | 1/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 15 of 16 | 11/0/0 | 2/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 0 of 8 | 14/0/0 | 1/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 3 of 8 | 18/0/0 | 1/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 7 of 8 | 15/0/0 | 2/0/0 | 58/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 0 of 4 | 32/0/0 | 2/0/0 | 106/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | norm: without lane 3 of 4 | 33/0/0 | 3/0/0 | 106/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | hint: r0 >= 0 instead of > 0 | 0/3/0 | 0/0/0 | 0/0/0 | 3/3/0 | 0/0/0 | already detected by Wycheproof |
| general | hint: no wrap-around upwards | 0/144/0 | 0/6/0 | 0/185/0 | 0/16/0 | 0/15/0 | already detected by Wycheproof |
| general | hint: no wrap-around downwards | 0/141/0 | 0/8/0 | 0/196/0 | 0/13/0 | 0/18/0 | already detected by Wycheproof |
| general | hint: always adds | 0/223/0 | 0/9/0 | 0/259/0 | 0/18/0 | 0/24/0 | already detected by Wycheproof |
| general | hint: order not checked | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | hint: padding not checked | 3/0/0 | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | already detected by Wycheproof |
| general | hint: bounds not checked | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | c~: compares only 16 bytes | 96/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | c~: compares only 31 bytes | 51/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| general | context: length 256 as 0 | 6/0/0 | 6/0/0 | 0/0/0 | 6/0/0 | 3/0/0 | already detected by Wycheproof |
| general | context: ignored | 0/6/0 | 0/3/0 | 0/0/0 | 3/6/0 | 9/5/0 | already detected by Wycheproof |
| general | pure: separator 1 | 0/227/0 | 0/9/0 | 0/259/0 | 3/18/0 | 0/0/0 | already detected by Wycheproof |
| general | pre-hash: separator 0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 9/24/0 | **still only ours** |
| general | pre-hash: no OID | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 9/24/0 | **still only ours** |
| general | pre-hash: OID without DER | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 9/24/0 | **still only ours** |
| general | pre-hash: SHAKE128 with 128 bits | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 3/2/0 | **still only ours** |
| general | pre-hash: message not hashed | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 3/24/0 | **still only ours** |
| fine | norm: without z[0][0] | 2/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without z[0][1] | 1/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without z[0][15] | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| fine | norm: without z[0][16] | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| fine | norm: without z[0][100] | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| fine | norm: without z[0][240] | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| fine | norm: without z[0][255] | 3/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without z[1][0] | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| fine | norm: without z[1][100] | 0/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| fine | norm: without z[1][255] | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| fine | norm: without z[last][0] | 1/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without z[last][15] | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| fine | norm: without z[last][100] | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| fine | norm: without z[last][240] | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| fine | norm: without z[last][254] | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| fine | norm: without z[last][255] | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| fine | norm: without register 0 of z[0] | 4/0/0 | 0/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without register 7 of z[0] | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| fine | norm: without register 15 of z[0] | 6/0/0 | 0/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without register 0 of z[1] | 1/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without register 7 of z[1] | 2/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without register 15 of z[1] | 2/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without register 0 of z[last] | 3/0/0 | 0/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without register 7 of z[last] | 1/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| fine | norm: without register 15 of z[last] | 2/0/0 | 0/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| lenient | lenient: exact bound of z | 5/0/0 | 6/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| lenient | lenient: unordered hints | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| lenient | lenient: non-zero padding in the hints | 3/0/0 | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | already detected by Wycheproof |
| lenient | lenient: hint counters that go backwards | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| lenient | lenient: challenge compared on 31 bytes | 51/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| lenient | lenient: context of 256 as 0 | 6/0/0 | 6/0/0 | 0/0/0 | 6/0/0 | 3/0/0 | already detected by Wycheproof |
| lenient | lenient: context ignored | 0/0/0 | 0/0/0 | 0/0/0 | 3/0/0 | 9/0/0 | **still only ours** |
| lenient | lenient: separator 1 in pure | 0/0/0 | 0/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | **still only ours** |
| lenient | lenient: separator 0 in pre-hash | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 9/0/0 | **still only ours** |
| lenient | lenient: pre-hash without OID | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 9/0/0 | **still only ours** |
| lenient | lenient: OID without DER | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 9/0/0 | **still only ours** |
| lenient | lenient: SHAKE128 with 128 bits | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 3/0/0 | **still only ours** |
| lenient | lenient: message not hashed | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 3/0/0 | **still only ours** |
| real | real: no norm check on z | 127/0/0 | 6/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| real | real: UseHint rounds up at r0 = 0 | 0/3/0 | 0/0/0 | 0/0/0 | 3/3/0 | 0/0/0 | already detected by Wycheproof |
| real | real: UseHint does not adjust at r0 = 0 | 3/3/0 | 0/0/0 | 0/0/0 | 3/3/0 | 0/0/0 | already detected by Wycheproof |
| real | real: z bound with 2·gamma1 | 127/0/0 | 6/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| real | real: counter of the last row not bounded | 2/0/6 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| real | real: repeated hint indices | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| real | real: contexts of 254 and 255 rejected | 0/3/0 | 0/0/0 | 0/0/0 | 0/3/0 | 0/0/0 | already detected by Wycheproof |
| real | real: empty message rejected | 0/9/0 | 0/0/0 | 0/0/0 | 0/3/0 | 0/0/0 | already detected by Wycheproof |
| real | real: message cut at 16 MiB | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| real | real: SHA-3 with a wrong result | 0/227/0 | 0/9/0 | 0/259/0 | 0/18/0 | 0/24/0 | already detected by Wycheproof |
| new | norm inclusive from polynomial 1 | 0/0/0 | 6/0/0 | 212/0/0 | 0/0/0 | 0/0/0 | new in Wycheproof; ours already detected it |
| new | norm inclusive only in z[0] | 5/0/0 | 0/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| new | norm inclusive only in z[1] | 0/0/0 | 2/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | new in Wycheproof; ours already detected it |
| new | norm inclusive only in z[2] | 0/0/0 | 3/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | new in Wycheproof; ours already detected it |
| new | norm inclusive only in z[3] | 0/0/0 | 1/0/0 | 68/0/0 | 0/0/0 | 0/0/0 | new in Wycheproof; ours already detected it |
| new | norm inclusive only in z[last] | 0/0/0 | 0/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| new | norm inclusive only in lane 0 of 16 | 2/0/0 | 0/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| new | norm inclusive only in lane 7 of 16 | 0/0/0 | 0/0/0 | 34/0/0 | 0/0/0 | 0/0/0 | **still only ours** |
| new | norm inclusive only in lane 15 of 16 | 3/0/0 | 2/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | already detected by Wycheproof |
| new | context: only the length 256 is rejected | 0/0/0 | 6/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | new in Wycheproof; ours already detected it |
| new | context: only bit 8 of the length is checked | 0/0/0 | 3/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | new in Wycheproof; ours already detected it |

Vectors (excluding "acceptable"): W 631, P291 21, E4 663, E10 54, E7 126
Mutants: 97. **still only ours**: 21; NOBODY: 7; already detected by Wycheproof: 63; new in Wycheproof; ours already detected it: 6
