Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| Mutant | Fault it represents | W | E4 | E7 | E10 | E13 | Detected by |
|---|---|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| norm: not checked | the ||z|| check is missing (the defect of the AVX2 verifier) | 127/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: <= instead of < | accepts the exact value of the bound | 5/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: bound gamma1 | uses gamma1 instead of gamma1 - beta | 127/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: positive side only | does not check the negative side | 68/0/0 | 202/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: negative side only | does not check the positive side | 59/0/0 | 202/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without the last polynomial | loop that stops one polynomial early | 26/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without the first polynomial | loop that starts at 1 | 32/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without the last 4 coefficients | tail of the vector loop not processed (4) | 4/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without the last 8 coefficients | tail not processed (8) | 7/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without the last 16 coefficients | tail not processed (16) | 13/0/0 | 192/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without the last coefficient | off by one at the end | 4/0/0 | 12/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without the first coefficient | off by one at the start | 3/0/0 | 12/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 0 of 16 | one lane of a 16-lane register is not checked | 6/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 5 of 16 | one lane of a 16-lane register is not checked | 10/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 10 of 16 | one lane of a 16-lane register is not checked | 9/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 15 of 16 | one lane of a 16-lane register is not checked | 11/0/0 | 24/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 0 of 8 | one lane of an 8-lane register is not checked | 14/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 3 of 8 | one lane of an 8-lane register is not checked | 18/0/0 | 48/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 7 of 8 | one lane of an 8-lane register is not checked | 15/0/0 | 58/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 0 of 4 | one lane of a 4-lane register is not checked | 32/0/0 | 106/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without lane 3 of 4 | one lane of a 4-lane register is not checked | 33/0/0 | 106/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| hint: r0 >= 0 instead of > 0 | UseHint decides wrongly when r0 = 0 | 0/3/0 | 0/0/0 | 0/0/0 | 3/3/0 | 0/0/0 | both |
| hint: no wrap-around upwards | UseHint does not reduce m-1 + 1 to 0 | 0/144/0 | 0/185/0 | 0/15/0 | 0/16/0 | 0/186/0 | both |
| hint: no wrap-around downwards | UseHint does not reduce 0 - 1 to m-1 | 0/141/0 | 0/196/0 | 0/18/0 | 0/13/0 | 0/188/0 | both |
| hint: always adds | UseHint ignores the sign of r0 | 0/223/0 | 0/259/0 | 0/24/0 | 0/18/0 | 0/304/0 | both |
| hint: order not checked | accepts repeated or unordered indices | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| hint: padding not checked | accepts non-zero bytes after the indices | 3/0/0 | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | both |
| hint: bounds not checked | accepts counters that go backwards | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| c~: compares only 16 bytes | truncated comparison of the challenge | 96/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| c~: compares only 31 bytes | comparison that leaves out the last byte | 51/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| context: length 256 as 0 | does not reject a context longer than 255 bytes | 6/0/0 | 0/0/0 | 3/0/0 | 6/0/0 | 0/0/0 | both |
| context: ignored | verifies as if the context were empty | 0/6/0 | 0/0/0 | 9/5/0 | 3/6/0 | 0/0/0 | both |
| pure: separator 1 | uses the pre-hash domain separator in a pure signature | 0/227/0 | 0/259/0 | 0/0/0 | 3/18/0 | 0/304/0 | both |
| pre-hash: separator 0 | uses the separator of pure signatures | 0/0/0 | 0/0/0 | 9/24/0 | 0/0/0 | 0/0/0 | ours only |
| pre-hash: no OID | M' without the identifier of the hash function | 0/0/0 | 0/0/0 | 9/24/0 | 0/0/0 | 0/0/0 | ours only |
| pre-hash: OID without DER | OID without tag or length | 0/0/0 | 0/0/0 | 9/24/0 | 0/0/0 | 0/0/0 | ours only |
| pre-hash: SHAKE128 with 128 bits | wrong output length of the XOF | 0/0/0 | 0/0/0 | 3/2/0 | 0/0/0 | 0/0/0 | ours only |
| pre-hash: message not hashed | M' with the message instead of the digest | 0/0/0 | 0/0/0 | 3/24/0 | 0/0/0 | 0/0/0 | ours only |

Vectors per collection (excluding "acceptable"): W 631, E4 663, E7 126, E10 54, E13 304
Mutants: 38. W only: 4; ours only: 5; both: 29; nobody: 0
