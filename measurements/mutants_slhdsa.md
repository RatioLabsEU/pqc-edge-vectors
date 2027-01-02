Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| Mutant | Fault it represents | A (ACVP) | E1 | E7 | Detected by |
|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| signature: accepts extra bytes | only checks that the signature is not short | 72/0/0 | 12/0/0 | 0/0/0 | both |
| root: not compared | does not compare the computed root with PK.root | 288/0/0 | 440/0/0 | 504/0/0 | both |
| root: compares n-1 bytes | comparison that leaves out the last byte | 0/0/0 | 12/0/0 | 0/0/0 | ours only |
| root: compares 8 bytes | truncated comparison of the root | 0/0/0 | 12/0/0 | 0/0/0 | ours only |
| indices: idx_tree at 32 bits (when extracted) | tree index stored in a 32-bit integer | 0/72/0 | 0/132/0 | 0/120/0 | both |
| indices: idx_tree not masked | does not clear the surplus bits of idx_tree | 0/26/0 | 0/59/0 | 0/60/0 | both |
| indices: idx_leaf not masked | does not clear the surplus bits of idx_leaf | 0/58/0 | 0/107/0 | 0/101/0 | both |
| indices: leaf of the upper layers not masked | uses the whole idx_tree as the leaf in the upper layers | 0/72/0 | 0/132/0 | 0/120/0 | both |
| H_msg: without PK.root | message digest without the public root | 0/72/0 | 0/132/0 | 0/120/0 | both |
| H_msg: SHA-256 in categories 3 and 5 | uses SHA-256 where the standard requires SHA-512 | 0/24/0 | 0/44/0 | 0/28/0 | both |
| H_msg: MGF1 counter from 1 | MGF1 counter wrongly initialised | 0/36/0 | 0/66/0 | 0/60/0 | both |
| T and H: SHA-256 in categories 3 and 5 | the variant from before the standard ("sha2 simple" for everything) | 0/24/0 | 0/44/0 | 0/28/0 | both |
| address: tree at 32 bits | tree field of the address truncated to 32 bits | 0/72/0 | 0/132/0 | 0/120/0 | both |
| address: sign extension of the tree | tree index treated as a signed integer | 0/2/0 | 0/5/0 | 0/1/0 | both |
| address: layer always 0 | does not set the layer in the address | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: public key without key pair | WOTS_PK address without the leaf index | 0/72/0 | 0/132/0 | 0/120/0 | both |
| FORS: roots without key pair | FORS_ROOTS address without the leaf index | 0/66/0 | 0/110/0 | 0/113/0 | both |
| WOTS+: checksum not shifted | the 4-bit shift of the checksum is missing | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: checksum with w instead of w-1 | checksum computed wrongly | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: nibbles swapped | order of the base-16 digits | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: one extra step in every chain | off by one in the length of the chain | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: at least one step | loop that does not allow zero steps (digit 15) | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: full chain with one step less | off by one only when the digit is 0 | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: chain index always 0 | does not set the chain index in the address | 0/72/0 | 0/132/0 | 0/120/0 | both |
| WOTS+: step address from 0 | numbers the steps from 0 and not from the digit | 0/72/0 | 0/132/0 | 0/120/0 | both |
| XMSS: node always on the left | ignores whether the leaf is a left or a right one | 0/72/0 | 0/132/0 | 0/120/0 | both |
| XMSS: uses the next bit | decides the side with the wrong bit | 0/72/0 | 0/132/0 | 0/120/0 | both |
| XMSS: index not halved | does not reduce the index when going up a level | 0/72/0 | 0/132/0 | 0/120/0 | both |
| XMSS: height k instead of k+1 | off by one in the height of the address | 0/72/0 | 0/132/0 | 0/120/0 | both |
| FORS: index bits reversed | bit order reversed; not the order of SPHINCS+ 3.1 (that is fors_sphincs31, in the real round) | 0/72/0 | 0/132/0 | 0/120/0 | both |
| FORS: no tree offset | leaf index without adding i·2^a | 0/72/0 | 0/132/0 | 0/120/0 | both |
| context: 256 as 0 | does not reject a context longer than 255 bytes | 0/0/0 | 12/0/0 | 12/0/0 | ours only |
| context: ignored | verifies as if the context were empty | 0/44/0 | 12/36/0 | 48/20/0 | both |
| pure: no prefix | exposes the internal interface as the public one (a known real defect) | 0/24/0 | 12/132/0 | 0/0/0 | both |
| pure: separator 1 | uses the pre-hash separator in a pure signature | 0/24/0 | 12/132/0 | 0/0/0 | both |
| pre-hash: separator 0 | uses the separator of pure signatures | 0/24/0 | 0/0/0 | 48/120/0 | both |
| pre-hash: no OID | M' without the identifier of the hash function | 0/24/0 | 0/0/0 | 48/120/0 | both |
| pre-hash: OID without DER | OID without tag or length | 0/24/0 | 0/0/0 | 48/120/0 | both |
| pre-hash: AlgorithmIdentifier with NULL | uses the whole X.509 identifier | 0/24/0 | 0/0/0 | 48/120/0 | both |
| pre-hash: SHAKE with half the output | wrong output length of the XOF | 0/3/0 | 0/0/0 | 24/32/0 | both |
| pre-hash: message not hashed | M' with the message instead of the digest | 0/24/0 | 0/0/0 | 12/120/0 | both |
| pre-hash: as a pure signature of the digest | verifies the digest through the pure interface | 0/24/0 | 0/0/0 | 12/120/0 | both |
| message: only the first 64 bytes | does not process more than one block of the message | 0/70/0 | 0/24/0 | 0/76/0 | both |
| message: only the first 200 bytes | fixed-size buffer | 0/60/0 | 0/24/0 | 0/16/0 | both |

Vectors per collection (excluding "acceptable"): A 504, E1 668, E7 648. Parameter sets: all 12
Mutants: 44. A only: 0; ours only: 3; both: 41; nobody: 0
