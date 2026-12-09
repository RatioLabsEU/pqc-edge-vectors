| Parameter set | Vectors | Signature bytes | "Acceptable" | Mutants detected | Smallest set that detects the same | Its bytes | Saving |
|---|---|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 108 | 832752 | 3 | 51 of 56 | 13 | 102129 | 88 % |
| SLH-DSA-SHAKE-128s | 108 | 832752 | 3 | 50 of 56 | 13 | 102129 | 88 % |
| SLH-DSA-SHA2-128f | 108 | 1811344 | 3 | 51 of 56 | 14 | 239233 | 87 % |
| SLH-DSA-SHAKE-128f | 108 | 1811344 | 3 | 50 of 56 | 13 | 222145 | 88 % |
| SLH-DSA-SHA2-192s | 109 | 1735992 | 11 | 53 of 56 | 13 | 210913 | 88 % |
| SLH-DSA-SHAKE-192s | 109 | 1735992 | 11 | 50 of 56 | 13 | 210913 | 88 % |
| SLH-DSA-SHA2-192f | 109 | 3816072 | 11 | 53 of 56 | 14 | 499297 | 87 % |
| SLH-DSA-SHAKE-192f | 109 | 3816072 | 11 | 50 of 56 | 14 | 499297 | 87 % |
| SLH-DSA-SHA2-256s | 109 | 3187776 | 13 | 51 of 56 | 13 | 387297 | 88 % |
| SLH-DSA-SHAKE-256s | 109 | 3187776 | 13 | 48 of 56 | 13 | 387297 | 88 % |
| SLH-DSA-SHA2-256f | 109 | 5334624 | 13 | 52 of 56 | 14 | 697985 | 87 % |
| SLH-DSA-SHAKE-256f | 109 | 5334624 | 13 | 50 of 56 | 14 | 697985 | 87 % |
| **Total** | 1304 | 33437120 | | | 161 | 4256620 | 87 % |

Vectors chosen in SLH-DSA-SHA2-128s:
- E7 9: context of 255 bytes (the maximum)
- E1 11: signature made with the internal interface directly over M (no domain separator, no contex
- E1 9: context of 256 bytes; the signature is what a verifier that stores the context length in o
- E1 17: signature made with domain separator 1 over the bare message: M' = 01 || 00 || M
- E7 41: SHAKE128 with 128 bits of output instead of 256
- E1 14: signature one byte long (a zero byte appended)
- E1 7: signature for the empty context, verified with a context of one zero byte
- E7 4: domain separator 0 instead of 1: M' = 00 || 00 || OID || PH(M)
- E7 5: OID missing: M' = 01 || 00 || PH(M)
- E7 6: OID without its DER tag and length (9 bytes instead of 11)
- E7 7: AlgorithmIdentifier with NULL parameters instead of the bare OID: M' = 01 || 00 || 30 0d O
- E7 15: message not hashed: M' = 01 || 00 || OID || M
- E7 16: pure SLH-DSA signature of the digest: M' = 00 || 00 || PH(M)
