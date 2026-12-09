Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR), summed over the 18 algorithms.

| Class | Mutant | RFC | E8 | Algorithms where E8 detects it | Detected by |
|---|---|---|---|---|---|
| - | reference without a fault | 0/0/0 | 0/0/0 | - | control correct |
| always | M': no prefix | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | M': prefix ...2024 | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | M': no label | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | M': label without COMPSIG- | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | M': no context length byte | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | M': message not hashed | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | M': context ignored | 0/18/0 | 18/36/0 | 18 of 18 | both |
| always | ML-DSA with the empty context instead of the label | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | ML-DSA with the application context | 0/36/0 | 36/115/0 | 18 of 18 | both |
| always | ML-DSA over M and not over M' | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | traditional over M and not over M' | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | traditional over PH(M) | 0/36/0 | 18/115/0 | 18 of 18 | both |
| always | halves in the other order | 0/36/0 | 18/115/0 | 18 of 18 | both |
| lenient | also accepts no prefix | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts the prefix ...2024 | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts the label of another algorithm | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts the label without COMPSIG- | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts no label | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts no length byte | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts the message not hashed | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts a SHA-256 pre-hash | 0/0/0 | 15/0/0 | 15 of 18 | E8 only |
| lenient | also accepts a SHA-384 pre-hash | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts a SHA-512 pre-hash | 0/0/0 | 4/0/0 | 4 of 18 | E8 only |
| lenient | also accepts 32 bytes of SHAKE256 | 0/0/0 | 1/0/0 | 1 of 18 | E8 only |
| lenient | also accepts 114 bytes of SHAKE256 | 0/0/0 | 1/0/0 | 1 of 18 | E8 only |
| lenient | also accepts the empty context | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | 256-byte context: length wrapped to 0 | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | 256-byte context: uses the first 255 | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | ML-DSA: also accepts the empty context | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | ML-DSA: also accepts the application context | 0/0/0 | 36/0/0 | 18 of 18 | E8 only |
| lenient | ML-DSA: also accepts a stand-alone signature of M, empty context | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | ML-DSA: also accepts a stand-alone signature of M with the label | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | ML-DSA: also accepts the internal interface | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | ML-DSA: also accepts HashML-DSA | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | traditional: also accepts a signature of M | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | traditional: also accepts a signature of PH(M) | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | traditional: also accepts a signature of SHA-512(M') | 0/0/0 | 2/0/0 | 2 of 18 | E8 only |
| lenient | traditional: also accepts a signature of SHAKE256(M', 64) | 0/0/0 | 1/0/0 | 1 of 18 | E8 only |
| lenient | one verifying half is enough | 0/0/0 | 416/0/0 | 18 of 18 | E8 only |
| lenient | only the ML-DSA half is checked | 0/0/0 | 272/0/0 | 18 of 18 | E8 only |
| lenient | only the traditional half is checked | 0/0/0 | 162/0/0 | 18 of 18 | E8 only |
| lenient | no traditional half: taken as valid | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| lenient | also accepts the halves in the other order | 0/0/0 | 18/0/0 | 18 of 18 | E8 only |
| traditional | ECDSA: r and s not range-checked | 0/0/0 | 14/0/0 | 7 of 18 | E8 only |
| traditional | ECDSA: also accepts raw r || s | 0/0/0 | 7/0/0 | 7 of 18 | E8 only |
| traditional | ECDSA: also accepts SHA-256, SHA-384 and SHA-512 | 0/0/0 | 7/0/0 | 7 of 18 | E8 only |
| traditional | EdDSA: S not checked to be canonical | 0/0/0 | 3/0/0 | 3 of 18 | E8 only |
| traditional | EdDSA: ignores what follows the signature | 0/0/0 | 3/0/0 | 3 of 18 | E8 only |
| traditional | RSA: accepts PSS and PKCS1-v1_5 | 0/0/0 | 8/0/0 | 8 of 18 | E8 only |
| traditional | RSA-PSS: any salt length | 0/0/0 | 20/0/0 | 5 of 18 | E8 only |
| traditional | RSA: also accepts SHA-256, SHA-384 and SHA-512 | 0/0/0 | 11/0/0 | 8 of 18 | E8 only |
| traditional | RSA-PKCS1: padding not fully checked | 0/0/0 | 3/0/0 | 3 of 18 | E8 only |
| traditional | RSA: signature not range-checked | 0/0/0 | 8/0/0 | 8 of 18 | E8 only |
| traditional | RSA: signature length not checked | 0/0/0 | 24/0/0 | 8 of 18 | E8 only |

Vectors with a fixed result: RFC 36, E8 876
Mutants of class "always": 13. both: 13
Mutants of class "lenient": 30. E8 only: 30
Mutants of class "traditional": 11. E8 only: 11

First E8 vector that detects each mutant (in the first algorithm where it happens):

- M': no prefix: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 8 no Prefix: M' = Label || len(ctx) || ctx || PH(M)
- M': prefix ...2024: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 7 Prefix with its last character changed (...2024)
- M': no label: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 11 no Label in M': Prefix || len(ctx) || ctx || PH(M)
- M': label without COMPSIG-: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 10 Label without 'COMPSIG-' in M' (the ML-DSA context is the right Label)
- M': no context length byte: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 12 no len(ctx) byte in M'
- M': message not hashed: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 13 message not hashed: M' ends with M and not with PH(M)
- M': context ignored: MLDSA44-RSA2048-PSS-SHA256, FN tcId 3 context of 255 bytes; FP tcId 17 signature made with the empty context, verified with context 'a'
- ML-DSA with the empty context instead of the label: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 22 ML-DSA half made with the empty ML-DSA context over M' (not with the L
- ML-DSA with the application context: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 22 ML-DSA half made with the empty ML-DSA context over M' (not with the L
- ML-DSA over M and not over M': MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 25 ML-DSA half is a stand-alone ML-DSA signature of M with the Label as c
- traditional over M and not over M': MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 28 traditional half is a signature of M itself
- traditional over PH(M): MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 29 traditional half is a signature of PH(M)
- halves in the other order: MLDSA44-RSA2048-PSS-SHA256, FN tcId 1 baseline: non-empty message, empty context; FP tcId 35 the two halves in the other order
- also accepts no prefix: MLDSA44-RSA2048-PSS-SHA256, FP tcId 8 no Prefix: M' = Label || len(ctx) || ctx || PH(M)
- also accepts the prefix ...2024: MLDSA44-RSA2048-PSS-SHA256, FP tcId 7 Prefix with its last character changed (...2024)
- also accepts the label of another algorithm: MLDSA44-RSA2048-PSS-SHA256, FP tcId 9 Label of MLDSA44-RSA2048-PKCS15-SHA256
- also accepts the label without COMPSIG-: MLDSA44-RSA2048-PSS-SHA256, FP tcId 10 Label without 'COMPSIG-' in M' (the ML-DSA context is the right Label)
- also accepts no label: MLDSA44-RSA2048-PSS-SHA256, FP tcId 11 no Label in M': Prefix || len(ctx) || ctx || PH(M)
- also accepts no length byte: MLDSA44-RSA2048-PSS-SHA256, FP tcId 12 no len(ctx) byte in M'
- also accepts the message not hashed: MLDSA44-RSA2048-PSS-SHA256, FP tcId 13 message not hashed: M' ends with M and not with PH(M)
- also accepts a SHA-256 pre-hash: MLDSA44-Ed25519-SHA512, FP tcId 14 pre-hash with SHA256 instead of SHA512
- also accepts a SHA-384 pre-hash: MLDSA44-RSA2048-PSS-SHA256, FP tcId 15 pre-hash with SHA384 instead of SHA256
- also accepts a SHA-512 pre-hash: MLDSA44-RSA2048-PSS-SHA256, FP tcId 14 pre-hash with SHA512 instead of SHA256
- also accepts 32 bytes of SHAKE256: MLDSA87-Ed448-SHAKE256, FP tcId 17 pre-hash with 32 bytes of SHAKE256 instead of 64
- also accepts 114 bytes of SHAKE256: MLDSA87-Ed448-SHAKE256, FP tcId 18 pre-hash with 114 bytes of SHAKE256 instead of 64
- also accepts the empty context: MLDSA44-RSA2048-PSS-SHA256, FP tcId 17 signature made with the empty context, verified with context 'a'
- 256-byte context: length wrapped to 0: MLDSA44-RSA2048-PSS-SHA256, FP tcId 20 context of 256 bytes; the signature was made with its length byte wrap
- 256-byte context: uses the first 255: MLDSA44-RSA2048-PSS-SHA256, FP tcId 21 context of 256 bytes; the signature was made for its first 255 bytes
- ML-DSA: also accepts the empty context: MLDSA44-RSA2048-PSS-SHA256, FP tcId 22 ML-DSA half made with the empty ML-DSA context over M' (not with the L
- ML-DSA: also accepts the application context: MLDSA44-RSA2048-PSS-SHA256, FP tcId 22 ML-DSA half made with the empty ML-DSA context over M' (not with the L
- ML-DSA: also accepts a stand-alone signature of M, empty context: MLDSA44-RSA2048-PSS-SHA256, FP tcId 24 ML-DSA half is a stand-alone ML-DSA signature of M with the empty cont
- ML-DSA: also accepts a stand-alone signature of M with the label: MLDSA44-RSA2048-PSS-SHA256, FP tcId 25 ML-DSA half is a stand-alone ML-DSA signature of M with the Label as c
- ML-DSA: also accepts the internal interface: MLDSA44-RSA2048-PSS-SHA256, FP tcId 26 ML-DSA half made with the internal interface directly over M' (no doma
- ML-DSA: also accepts HashML-DSA: MLDSA44-RSA2048-PSS-SHA256, FP tcId 27 ML-DSA half is a HashML-DSA signature (SHA-512) of M' with the Label a
- traditional: also accepts a signature of M: MLDSA44-RSA2048-PSS-SHA256, FP tcId 28 traditional half is a signature of M itself
- traditional: also accepts a signature of PH(M): MLDSA44-RSA2048-PSS-SHA256, FP tcId 29 traditional half is a signature of PH(M)
- traditional: also accepts a signature of SHA-512(M'): MLDSA44-Ed25519-SHA512, FP tcId 45 Ed25519 half is a pure Ed25519 signature of SHA-512(M') (pre-hash done
- traditional: also accepts a signature of SHAKE256(M', 64): MLDSA87-Ed448-SHAKE256, FP tcId 48 Ed448 half is a pure Ed448 signature of SHAKE256(M', 64) (pre-hash don
- one verifying half is enough: MLDSA44-RSA2048-PSS-SHA256, FP tcId 22 ML-DSA half made with the empty ML-DSA context over M' (not with the L
- only the ML-DSA half is checked: MLDSA44-RSA2048-PSS-SHA256, FP tcId 28 traditional half is a signature of M itself
- only the traditional half is checked: MLDSA44-RSA2048-PSS-SHA256, FP tcId 22 ML-DSA half made with the empty ML-DSA context over M' (not with the L
- no traditional half: taken as valid: MLDSA44-RSA2048-PSS-SHA256, FP tcId 33 only the ML-DSA half
- also accepts the halves in the other order: MLDSA44-RSA2048-PSS-SHA256, FP tcId 35 the two halves in the other order
- ECDSA: r and s not range-checked: MLDSA44-ECDSA-P256-SHA256, FP tcId 45 ECDSA half with s + n in place of s
- ECDSA: also accepts raw r || s: MLDSA44-ECDSA-P256-SHA256, FP tcId 47 ECDSA half as raw r || s of fixed length (not an Ecdsa-Sig-Value)
- ECDSA: also accepts SHA-256, SHA-384 and SHA-512: MLDSA44-ECDSA-P256-SHA256, FP tcId 48 ECDSA half made with SHA-512 as the ECDSA hash
- EdDSA: S not checked to be canonical: MLDSA44-Ed25519-SHA512, FP tcId 42 EdDSA half with S + L in place of S (not canonical; RFC 8032 requires 
- EdDSA: ignores what follows the signature: MLDSA44-Ed25519-SHA512, FP tcId 43 EdDSA half followed by one zero byte
- RSA: accepts PSS and PKCS1-v1_5: MLDSA44-RSA2048-PSS-SHA256, FP tcId 47 RSASSA-PKCS1-v1_5 half (SHA256) where RSASSA-PSS is required
- RSA-PSS: any salt length: MLDSA44-RSA2048-PSS-SHA256, FP tcId 42 RSASSA-PSS half with a salt of 0 bytes instead of 32
- RSA: also accepts SHA-256, SHA-384 and SHA-512: MLDSA44-RSA2048-PSS-SHA256, FP tcId 46 RSASSA-PSS half with SHA512 as hash and MGF1 hash instead of SHA256
- RSA-PKCS1: padding not fully checked: MLDSA44-RSA2048-PKCS15-SHA256, FP tcId 46 RSASSA-PKCS1-v1_5 half with only 8 bytes of padding and zeros after th
- RSA: signature not range-checked: MLDSA44-RSA2048-PSS-SHA256, FP tcId 48 RSA half with s + n in place of s (same length, out of range)
- RSA: signature length not checked: MLDSA44-RSA2048-PSS-SHA256, FP tcId 38 one zero byte between the two halves
