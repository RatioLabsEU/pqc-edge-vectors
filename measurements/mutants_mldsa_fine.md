Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| Mutant | Fault it represents | W | E4 | E7 | E10 | E13 | Detected by |
|---|---|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| norm: without z[0][0] | a single position not checked | 2/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without z[0][1] | a single position not checked | 1/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without z[0][15] | a single position not checked | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | ours only |
| norm: without z[0][16] | a single position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| norm: without z[0][100] | a single position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| norm: without z[0][240] | a single position not checked | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | ours only |
| norm: without z[0][255] | a single position not checked | 3/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without z[1][0] | a single position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| norm: without z[1][100] | a single position not checked | 0/0/0 | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | ours only |
| norm: without z[1][255] | a single position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| norm: without z[last][0] | a single position not checked | 1/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without z[last][15] | a single position not checked | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | ours only |
| norm: without z[last][100] | a single position not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| norm: without z[last][240] | a single position not checked | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | ours only |
| norm: without z[last][254] | a single position not checked | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | ours only |
| norm: without z[last][255] | a single position not checked | 0/0/0 | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | ours only |
| norm: without register 0 of z[0] | a whole 16-coefficient register not checked | 4/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without register 7 of z[0] | a whole 16-coefficient register not checked | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| norm: without register 15 of z[0] | a whole 16-coefficient register not checked | 6/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without register 0 of z[1] | a whole 16-coefficient register not checked | 1/0/0 | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without register 7 of z[1] | a whole 16-coefficient register not checked | 2/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| norm: without register 15 of z[1] | a whole 16-coefficient register not checked | 2/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| norm: without register 0 of z[last] | a whole 16-coefficient register not checked | 3/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| norm: without register 7 of z[last] | a whole 16-coefficient register not checked | 1/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| norm: without register 15 of z[last] | a whole 16-coefficient register not checked | 2/0/0 | 96/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |

Vectors per collection (excluding "acceptable"): W 631, E4 663, E7 126, E10 54, E13 304
Mutants: 25. W only: 3; ours only: 7; both: 9; nobody: 6
