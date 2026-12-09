Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| Mutant | Fault it represents | A (ACVP) | E1 | E7 | Detected by |
|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| lenient: extra bytes in the signature | also accepts: a signature with bytes appended at the end | 72/0/0 | 12/0/0 | 0/0/0 | both |
| lenient: context of 256 as 0 | also accepts: a long context with its length reduced modulo 256 | 0/0/0 | 12/0/0 | 12/0/0 | ours only |
| lenient: context ignored | also accepts: a signature made with another context | 0/0/0 | 12/0/0 | 48/0/0 | ours only |
| lenient: internal signature as pure | also accepts: a signature from the internal interface, without prefix | 0/0/0 | 12/0/0 | 0/0/0 | ours only |
| lenient: separator 1 in pure | also accepts: a pure signature with the pre-hash separator | 0/0/0 | 12/0/0 | 0/0/0 | ours only |
| lenient: separator 0 in pre-hash | also accepts: a pre-hash signature with the separator of pure signatures | 0/0/0 | 0/0/0 | 48/0/0 | ours only |
| lenient: pre-hash without OID | also accepts: M' without identifier | 0/0/0 | 0/0/0 | 48/0/0 | ours only |
| lenient: OID without DER | also accepts: OID without tag or length | 0/0/0 | 0/0/0 | 48/0/0 | ours only |
| lenient: AlgorithmIdentifier with NULL | also accepts: the whole X.509 identifier | 0/0/0 | 0/0/0 | 48/0/0 | ours only |
| lenient: SHAKE with half the output | also accepts: XOF with another output length | 0/0/0 | 0/0/0 | 24/0/0 | ours only |
| lenient: message not hashed | also accepts: M' with the message in clear | 0/0/0 | 0/0/0 | 12/0/0 | ours only |
| lenient: pure signature of the digest | also accepts: a pure signature made over the digest | 0/0/0 | 0/0/0 | 12/0/0 | ours only |

Vectors per collection (excluding "acceptable"): A 504, E1 548, E7 648. Parameter sets: all 12
Mutants: 12. A only: 0; ours only: 11; both: 1; nobody: 0
