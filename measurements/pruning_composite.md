| Algorithm | Vectors with a fixed result | Mutants the file detects | Vectors that suffice |
|---|---|---|---|
| MLDSA44-RSA2048-PSS-SHA256 | 51 | 43 of 54 | 27 |
| MLDSA44-RSA2048-PKCS15-SHA256 | 49 | 43 of 54 | 27 |
| MLDSA44-Ed25519-SHA512 | 45 | 41 of 54 | 25 |
| MLDSA44-ECDSA-P256-SHA256 | 48 | 41 of 54 | 25 |
| MLDSA65-RSA3072-PSS-SHA512 | 51 | 43 of 54 | 27 |
| MLDSA65-RSA3072-PKCS15-SHA512 | 49 | 43 of 54 | 27 |
| MLDSA65-RSA4096-PSS-SHA512 | 51 | 43 of 54 | 27 |
| MLDSA65-RSA4096-PKCS15-SHA512 | 49 | 43 of 54 | 27 |
| MLDSA65-ECDSA-P256-SHA512 | 48 | 41 of 54 | 25 |
| MLDSA65-ECDSA-P384-SHA512 | 48 | 41 of 54 | 25 |
| MLDSA65-ECDSA-brainpoolP256r1-SHA512 | 48 | 41 of 54 | 25 |
| MLDSA65-Ed25519-SHA512 | 45 | 41 of 54 | 25 |
| MLDSA87-ECDSA-P384-SHA512 | 48 | 41 of 54 | 25 |
| MLDSA87-ECDSA-brainpoolP384r1-SHA512 | 48 | 41 of 54 | 25 |
| MLDSA87-Ed448-SHAKE256 | 48 | 44 of 54 | 28 |
| MLDSA87-RSA3072-PSS-SHA512 | 51 | 43 of 54 | 27 |
| MLDSA87-RSA4096-PSS-SHA512 | 51 | 43 of 54 | 27 |
| MLDSA87-ECDSA-P521-SHA512 | 48 | 41 of 54 | 25 |

Total: 876 vectors with a fixed result; 469 (54 %) suffice to detect the same 54 mutants.

Example, MLDSA44-ECDSA-P256-SHA256 (in the order the cover picks them; in parentheses, the new mutants each one detects):

- tcId 3 (valid, 13): context of 255 bytes
- tcId 22 (invalid, 4): ML-DSA half made with the empty ML-DSA context over M' (not with the Label)
- tcId 28 (invalid, 2): traditional half is a signature of M itself
- tcId 7 (invalid, 1): Prefix with its last character changed (...2024)
- tcId 8 (invalid, 1): no Prefix: M' = Label || len(ctx) || ctx || PH(M)
- tcId 9 (invalid, 1): Label of MLDSA65-ECDSA-P256-SHA512
- tcId 10 (invalid, 1): Label without 'COMPSIG-' in M' (the ML-DSA context is the right Label)
- tcId 11 (invalid, 1): no Label in M': Prefix || len(ctx) || ctx || PH(M)
- tcId 12 (invalid, 1): no len(ctx) byte in M'
- tcId 13 (invalid, 1): message not hashed: M' ends with M and not with PH(M)
- tcId 14 (invalid, 1): pre-hash with SHA512 instead of SHA256
- tcId 15 (invalid, 1): pre-hash with SHA384 instead of SHA256
- tcId 17 (invalid, 1): signature made with the empty context, verified with context 'a'
- tcId 20 (invalid, 1): context of 256 bytes; the signature was made with its length byte wrapped to 0
- tcId 21 (invalid, 1): context of 256 bytes; the signature was made for its first 255 bytes
- tcId 24 (invalid, 1): ML-DSA half is a stand-alone ML-DSA signature of M with the empty context
- tcId 25 (invalid, 1): ML-DSA half is a stand-alone ML-DSA signature of M with the Label as context
- tcId 26 (invalid, 1): ML-DSA half made with the internal interface directly over M' (no domain separator, no context)
- tcId 27 (invalid, 1): ML-DSA half is a HashML-DSA signature (SHA-512) of M' with the Label as context
- tcId 29 (invalid, 1): traditional half is a signature of PH(M)
- tcId 33 (invalid, 1): only the ML-DSA half
- tcId 35 (invalid, 1): the two halves in the other order
- tcId 45 (invalid, 1): ECDSA half with s + n in place of s
- tcId 47 (invalid, 1): ECDSA half as raw r || s of fixed length (not an Ecdsa-Sig-Value)
- tcId 48 (invalid, 1): ECDSA half made with SHA-512 as the ECDSA hash
