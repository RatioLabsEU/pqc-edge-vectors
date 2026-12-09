Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| Mutant | Fault it represents | W | E4 | E7 | E10 | E13 | Detected by |
|---|---|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| real: no norm check on z | [R-MLDSA-01 · pq-crystals/dilithium#113; RUSTSEC-2026-0586, RUSTSEC-2026-0593; pqc-field-notes 2026-mldsa-avx2-verifier] AVX2 verifier without ||z|| < gamma1 - beta (Alg. 8, line 13): liboqs 0.12-0.15, PQClean avx2, pqcrypto-mldsa 0.1.2, oqs 0.11.0 | 127/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| real: UseHint rounds up at r0 = 0 | [R-MLDSA-02 · pq-crystals bba9534 / RUSTSEC-2026-0125] AVX2 UseHint adds 1 when h = 1 and r0 = 0 (Alg. 40, line 4): pq-crystals and its copies, libcrux <= 0.0.8 | 0/3/0 | 0/0/0 | 0/0/0 | 3/3/0 | 0/0/0 | both |
| real: UseHint does not adjust at r0 = 0 | [R-MLDSA-11 · C2SP/wycheproof#234] UseHint returns r1 when h = 1 and r0 = 0 (Alg. 40, line 4): the tink-go defect that motivated the use_hint(1, 0) vectors | 3/3/0 | 0/0/0 | 0/0/0 | 3/3/0 | 0/0/0 | both |
| real: z bound with 2·gamma1 | [R-MLDSA-03 · RUSTSEC-2026-0077] bound 2·gamma1 - beta (2 << e instead of 1 << e): no decoded z exceeds it; libcrux-ml-dsa <= 0.0.7 | 127/0/0 | 404/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | both |
| real: counter of the last row not bounded | [R-MLDSA-04 · RUSTSEC-2026-0076] HintBitUnpack does not bound the counter of the last row by omega (Alg. 21, line 4): read past the signature and panic; libcrux-ml-dsa <= 0.0.7 | 2/0/6 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| real: repeated hint indices | [R-MLDSA-05 · CVE-2026-24850] "<=" instead of "<" between hint indices (Alg. 21, line 9): RustCrypto ml-dsa up to 0.1.0-rc.3 (regression from commit b01c3b7) | 3/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | W only |
| real: contexts of 254 and 255 rejected | [R-MLDSA-07 · backbone-hq/pqcrypto-rust#1] compares the length of the prefix (context + 2) with 255: rejects valid signatures with a context of 254 or 255 bytes (Alg. 3, line 1); pqcrypto 1.0.0 from PyPI | 0/3/0 | 0/0/0 | 0/0/0 | 0/3/0 | 0/0/0 | both |
| real: empty message rejected | [R-MLDSA-08 · emmansun/gmsm#680] verification returns false for an empty message; gmsm v0.45.4 | 0/9/0 | 0/0/0 | 0/0/0 | 0/3/0 | 0/0/0 | both |
| real: message cut at 16 MiB | [R-MLDSA-09 · CVE-2025-15469] one-shot "openssl dgst" silently truncates the input to 16 MB; OpenSSL 3.5.0-3.5.4 and 3.6.0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | NOBODY |
| real: SHA-3 with a wrong result | [R-MLDSA-10 · RUSTSEC-2025-0133] unverified fallback of vxarq_u64 on aarch64: corrupted SHA-3 (modelled as its effect); libcrux 0.0.3 | 0/227/0 | 0/259/0 | 0/24/0 | 0/18/0 | 0/304/0 | both |

Vectors per collection (excluding "acceptable"): W 631, E4 663, E7 126, E10 54, E13 304
Mutants: 10. W only: 2; ours only: 0; both: 7; nobody: 1

## Vector classes that detect each real defect

- **real: no norm check on z**: 
  - W · invalid · InfinityNormViolation · "violate index # in the negative direction": 65
  - W · invalid · InfinityNormViolation · "violate index # in the positive direction": 57
  - W · invalid · InfinityNormViolation,BoundaryCondition · "index # is exactly -(gamma# - tau*eta)": 3
  - W · invalid · InfinityNormViolation,BoundaryCondition · "index # is exactly gamma# - tau*eta": 2
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = +(gamma# - beta), exactly at the bound (lane # of #, # of #, # of #); the rest of the signature is c": 192
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = -(gamma# - beta), exactly at the bound (lane # of #, # of #, # of #); the rest of the signature is c": 192
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = +(gamma# - beta), exactly at the bound, in a polynomial that is neither the first nor the last (lane": 10
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = -(gamma# - beta), exactly at the bound, in a polynomial that is neither the first nor the last (lane": 10
- **real: UseHint rounds up at r0 = 0**: 
  - W · valid · ValidSignature,BoundaryCondition,ZeroPublicKey · "signature that calls use_hint(#, #)": 3
  - E10 · valid · ValidSignature,UseHintZeroR0 · "valid signature whose verification calls UseHint(#, r) with r# = #; the signer committed to r# - # there, whic": 3
  - E10 · invalid · UseHintZeroR0 · "signature whose verification calls UseHint(#, r) with r# = #; the signer committed to r# + # there (polynomial": 3
- **real: UseHint does not adjust at r0 = 0**: 
  - W · valid · ValidSignature,BoundaryCondition,ZeroPublicKey · "signature that calls use_hint(#, #)": 3
  - W · invalid · InvalidSignature,BoundaryCondition,ZeroPublicKey · "invalid signature that calls use_hint(#, #)": 3
  - E10 · valid · ValidSignature,UseHintZeroR0 · "valid signature whose verification calls UseHint(#, r) with r# = #; the signer committed to r# - # there, whic": 3
  - E10 · invalid · UseHintZeroR0 · "signature whose verification calls UseHint(#, r) with r# = #; the signer committed to r# there, as if the hint": 3
- **real: z bound with 2·gamma1**: 
  - W · invalid · InfinityNormViolation · "violate index # in the negative direction": 65
  - W · invalid · InfinityNormViolation · "violate index # in the positive direction": 57
  - W · invalid · InfinityNormViolation,BoundaryCondition · "index # is exactly -(gamma# - tau*eta)": 3
  - W · invalid · InfinityNormViolation,BoundaryCondition · "index # is exactly gamma# - tau*eta": 2
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = +(gamma# - beta), exactly at the bound (lane # of #, # of #, # of #); the rest of the signature is c": 192
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = -(gamma# - beta), exactly at the bound (lane # of #, # of #, # of #); the rest of the signature is c": 192
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = +(gamma# - beta), exactly at the bound, in a polynomial that is neither the first nor the last (lane": 10
  - E4 · invalid · InfinityNormViolation,BoundaryCondition · "z[#][#] = -(gamma# - beta), exactly at the bound, in a polynomial that is neither the first nor the last (lane": 10
- **real: counter of the last row not bounded**: 
  - W · invalid · InvalidHintsEncoding · "invalid: crafted hint section with last limit=#, strictly increasing indices read past hint section causing bu" · ERR: 3
  - W · invalid · InvalidHintsEncoding · "invalid: crafted hint section with last limit=ω+k+#=#, reads one byte past hint section" · ERR: 3
  - W · invalid · InvalidHintsEncoding · "invalid: signature with ω+# hints, encoded so the extra hint overlaps with limits[#]": 2
- **real: repeated hint indices**: 
  - W · invalid · InvalidHintsEncoding · "signature with a repeated hint": 3
- **real: contexts of 254 and 255 rejected**: 
  - W · valid · ValidSignature · "longest context": 3
  - E10 · valid · ValidSignature · "context of # bytes": 3
- **real: empty message rejected**: 
  - W · valid · BoundaryCondition · "sampleNTT samples the value # during matrix A expansion": 3
  - W · valid · BoundaryCondition · "sampleNTT samples the value q-# during matrix A expansion": 3
  - W · valid · BoundaryCondition · "sampleNTT encounters the value q (rejected) during matrix A expansion": 3
  - E10 · valid · ValidSignature · "empty message, empty context": 3
- **real: message cut at 16 MiB**: none
- **real: SHA-3 with a wrong result**: 
  - W · valid · ValidSignature,ManySteps · "signature that takes # iteration(s)": 101
  - W · valid · ValidSignature,InvalidPrivateKey · "private key with s# vector out of range": 6
  - W · valid · BoundaryCondition · "decompose coefficient mod #*gamma# = gamma#+# during verification": 6
  - W · valid · ValidSignature · "baseline": 3
  - W · valid · ValidSignature · "empty provided context": 3
  - W · valid · ValidSignature · "non-empty context": 3
  - W · valid · ValidSignature · "longest context": 3
  - W · valid · ValidSignature,ManySteps · "sample_in_ball requires # SHAKE blocks": 3
  - W · valid · ValidSignature,ManySteps · "sample_in_ball requires # SHAKE bytes": 3
  - W · valid · ValidSignature,BoundaryCondition · "z_max below the limit": 3
  - W · valid · ValidSignature,BoundaryCondition · "z_max above the limit": 3
  - W · valid · ValidSignature,BoundaryCondition · "r#_max below the limit": 3
  - W · valid · ValidSignature,BoundaryCondition · "r#_max above the limit": 3
  - W · valid · ValidSignature,BoundaryCondition · "h_ones below the limit": 3
  - ... and 51 more classes

## Our vector classes and the real defects they detect

| Family | Result | Flags | Comment (digits = #) | Vectors | Real defects it detects |
|---|---|---|---|---|---|
| E10 | invalid | ContextMismatch | signature for a context of one zero byte, verified with the empty context | 3 | **none** |
| E10 | invalid | ContextMismatch | signature for the empty context over the message 'abc' // M, verified with context 'abc' and message M | 3 | **none** |
| E10 | invalid | ContextMismatch | signature made with the empty context, verified with context 'a' | 3 | **none** |
| E10 | invalid | DomainSeparation | HashML-DSA signature (SHA-# pre-hash, empty context) presented as a pure ML-DSA signature | 3 | **none** |
| E10 | invalid | DomainSeparation | signature made with domain separator # over the bare message: M' = # // # // M | 3 | **none** |
| E10 | invalid | DomainSeparation | signature made with the internal interface directly over M (no domain separator, no context length) | 3 | **none** |
| E10 | invalid | HintPadding | valid signature with the first padding byte of the hint section (position #, right after the last hint index)  | 3 | **none** |
| E10 | invalid | HintPadding | valid signature with the last padding byte of the hint section (position omega - #) set to # | 3 | **none** |
| E10 | invalid | InvalidContext | context of # bytes; the signature was made with its length byte wrapped to # | 6 | **none** |
| E10 | invalid | UseHintZeroR0 | signature whose verification calls UseHint(#, r) with r# = #; the signer committed to r# + # there (polynomial | 3 | R-MLDSA-02 |
| E10 | invalid | UseHintZeroR0 | signature whose verification calls UseHint(#, r) with r# = #; the signer committed to r# there, as if the hint | 3 | R-MLDSA-11 |
| E10 | valid | ValidSignature | baseline: non-empty message, empty context | 3 | R-MLDSA-10 |
| E10 | valid | ValidSignature | context of # bytes | 3 | R-MLDSA-07, R-MLDSA-10 |
| E10 | valid | ValidSignature | empty message, empty context | 3 | R-MLDSA-08, R-MLDSA-10 |
| E10 | valid | ValidSignature | the same signature read as a context of # byte(s) and the rest moved into the message | 6 | R-MLDSA-10 |
| E10 | valid | ValidSignature,UseHintZeroR0 | valid signature whose verification calls UseHint(#, r) with r# = #; the signer committed to r# - # there, whic | 3 | R-MLDSA-02, R-MLDSA-11, R-MLDSA-10 |
| E13 | valid | ValidSignature,DecomposeEdge | w' = # * #*gamma# + gamma# + # = #, the bottom of interval #: Decompose gives r# = #, r# = -gamma# + # at coef | 142 | R-MLDSA-10 |
| E13 | valid | ValidSignature,DecomposeEdge | w' = # * #*gamma# + gamma# = #, the top of interval #: Decompose gives r# = #, r# = +gamma# at coefficient # o | 144 | R-MLDSA-10 |
| E13 | valid | ValidSignature,DecomposeEdge | w' = # * #*gamma# + gamma# = #, the top of interval #: Decompose gives r# = #, r# = +gamma#; the next value is | 6 | R-MLDSA-10 |
| E13 | valid | ValidSignature,DecomposeEdge | w' = # at coefficient # of polynomial #, hint # there (UseHint gives #) | 3 | R-MLDSA-10 |
| E13 | valid | ValidSignature,DecomposeEdge,DecomposeWrap | w' = q - # = #, the last value: Decompose gives r# = #, r# = -# (the special case r - r# = q - #) at coefficie | 3 | R-MLDSA-10 |
| E13 | valid | ValidSignature,DecomposeEdge,DecomposeWrap | w' = q - gamma# = #, the first value of the special case r - r# = q - #: Decompose gives r# = #, r# = -gamma#  | 6 | R-MLDSA-10 |
| E4 | invalid | InfinityNormViolation,BoundaryCondition | z[#][#] = +(gamma# - beta), exactly at the bound (lane # of #, # of #, # of #); the rest of the signature is c | 192 | R-MLDSA-01, R-MLDSA-03 |
| E4 | invalid | InfinityNormViolation,BoundaryCondition | z[#][#] = +(gamma# - beta), exactly at the bound, in a polynomial that is neither the first nor the last (lane | 10 | R-MLDSA-01, R-MLDSA-03 |
| E4 | invalid | InfinityNormViolation,BoundaryCondition | z[#][#] = -(gamma# - beta), exactly at the bound (lane # of #, # of #, # of #); the rest of the signature is c | 192 | R-MLDSA-01, R-MLDSA-03 |
| E4 | invalid | InfinityNormViolation,BoundaryCondition | z[#][#] = -(gamma# - beta), exactly at the bound, in a polynomial that is neither the first nor the last (lane | 10 | R-MLDSA-01, R-MLDSA-03 |
| E4 | valid | ValidSignature,BoundaryCondition | z[#][#] = +(gamma# - beta - #), the largest value allowed (lane # of #, # of #, # of #) | 96 | R-MLDSA-10 |
| E4 | valid | ValidSignature,BoundaryCondition | z[#][#] = +(gamma# - beta - #), the largest value allowed, in a polynomial that is neither the first nor the l | 10 | R-MLDSA-10 |
| E4 | valid | ValidSignature,BoundaryCondition | z[#][#] = -(gamma# - beta - #), the largest value allowed (lane # of #, # of #, # of #) | 96 | R-MLDSA-10 |
| E4 | valid | ValidSignature,UseHintWrapAround | UseHint wraps around: # -> # at h[#][#] (lane # of #) | 9 | R-MLDSA-10 |
| E4 | valid | ValidSignature,UseHintWrapAround | UseHint wraps around: # -> # at h[#][#] (lane # of #); # -> # at h[#][#] (lane # of #) | 13 | R-MLDSA-10 |
| E4 | valid | ValidSignature,UseHintWrapAround | UseHint wraps around: # -> # at h[#][#] (lane # of #); # -> # at h[#][#] (lane # of #); # -> # at h[#][#] (lan | 35 | R-MLDSA-10 |
| E7 | invalid | ContextMismatch | signature for a context of one zero byte, verified with the empty context | 3 | **none** |
| E7 | invalid | ContextMismatch | signature made with context 'a', verified with the empty context | 3 | **none** |
| E7 | invalid | ContextMismatch | signature made with the empty context, verified with context 'a' | 9 | **none** |
| E7 | invalid | DomainSeparation | domain separator # instead of #: M' = # // # // OID // PH(M) | 9 | **none** |
| E7 | invalid | DomainSeparation | pure ML-DSA signature of the digest: M' = # // # // PH(M) | 3 | **none** |
| E7 | invalid | DomainSeparation | pure ML-DSA signature of the same message presented as HashML-DSA | 9 | **none** |
| E7 | invalid | DomainSeparation | signature of the digest through the internal interface: M' = PH(M) | 3 | **none** |
| E7 | invalid | InvalidContext | context of # bytes; signature made over the first # bytes | 3 | **none** |
| E7 | invalid | InvalidContext | context of # bytes; signature made with the length byte wrapped to # | 3 | **none** |
| E7 | invalid | PrehashEncoding | AlgorithmIdentifier with NULL parameters instead of the bare OID: M' = # // # // # #d OID # # // PH(M) | 9 | **none** |
| E7 | invalid | PrehashEncoding | OID missing: M' = # // # // PH(M) | 9 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHA-# with the SHA#-# digest | 3 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHA-# with the SHA#-#/# digest | 3 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHA-# with the SHA-# digest | 3 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHAKE# with # bits of SHAKE# | 3 | **none** |
| E7 | invalid | PrehashEncoding | OID without its DER tag and length (# bytes instead of #) | 9 | **none** |
| E7 | invalid | PrehashEncoding | SHA-# digest truncated to # bytes | 3 | **none** |
| E7 | invalid | PrehashEncoding | message not hashed: M' = # // # // OID // M | 3 | **none** |
| E7 | invalid | PrehashEncoding | signature made with SHA#-# (same digest length) presented as SHA#-# | 3 | **none** |
| E7 | invalid | PrehashEncoding | signature made with SHA#-# presented as SHA#-# | 3 | **none** |
| E7 | invalid | XofOutputLength | SHAKE# with # bits of output instead of # | 6 | **none** |
| E7 | valid | ValidSignature | baseline: non-empty message, empty context | 5 | R-MLDSA-10 |
| E7 | valid | ValidSignature,BoundaryCondition | context of # bytes (the maximum) | 4 | R-MLDSA-10 |
| E7 | valid | ValidSignature,BoundaryCondition | context of one zero byte | 1 | R-MLDSA-10 |
| E7 | valid | ValidSignature,EmptyMessage | empty message, empty context | 5 | R-MLDSA-10 |
| E7 | valid | ValidSignature,OtherApprovedHash | baseline: non-empty message, empty context | 9 | R-MLDSA-10 |
