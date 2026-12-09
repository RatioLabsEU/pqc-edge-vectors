Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| Mutant | Fault it represents | W | E4 | E7 | E10 | E13 | Detected by |
|---|---|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| lenient: exact bound of z | also accepts: a coefficient equal to gamma1 - beta | 5/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| lenient: unordered hints | also accepts: repeated or unordered hint indices | 6/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| lenient: non-zero padding in the hints | also accepts: non-zero bytes left over | 3/0/0 | 0/0/0 | 0/0/0 | 6/0/0 | 0/0/0 | both |
| lenient: hint counters that go backwards | also accepts: a counter smaller than the previous one | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| lenient: challenge compared on 31 bytes | also accepts: the last byte of the challenge altered | 51/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| lenient: context of 256 as 0 | also accepts: a long context with its length reduced modulo 256 | 6/0/0 | 0/0/0 | 3/0/0 | 6/0/0 | 0/0/0 | both |
| lenient: context ignored | also accepts: a signature made with another context | 0/0/0 | 0/0/0 | 9/0/0 | 3/0/0 | 0/0/0 | ours only |
| lenient: separator 1 in pure | also accepts: a pure signature with the pre-hash separator | 0/0/0 | 0/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | ours only |
| lenient: separator 0 in pre-hash | also accepts: a pre-hash signature with the separator of pure signatures | 0/0/0 | 0/0/0 | 9/0/0 | 0/0/0 | 0/0/0 | ours only |
| lenient: pre-hash without OID | also accepts: M' without identifier | 0/0/0 | 0/0/0 | 9/0/0 | 0/0/0 | 0/0/0 | ours only |
| lenient: OID without DER | also accepts: OID without tag or length | 0/0/0 | 0/0/0 | 9/0/0 | 0/0/0 | 0/0/0 | ours only |
| lenient: SHAKE128 with 128 bits | also accepts: XOF with another output length | 0/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | 0/0/0 | ours only |
| lenient: message not hashed | also accepts: M' with the message in clear | 0/0/0 | 0/0/0 | 3/0/0 | 0/0/0 | 0/0/0 | ours only |

Vectors per collection (excluding "acceptable"): W 631, E4 663, E7 126, E10 54, E13 304
Mutants: 13. W only: 3; ours only: 7; both: 3; nobody: 0
