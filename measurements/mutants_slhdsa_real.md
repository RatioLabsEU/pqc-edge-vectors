Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).

| Mutant | Fault it represents | A (ACVP) | E1 | E7 | Detected by |
|---|---|---|---|---|---|
| reference without fault | control: must give 0 everywhere | 0/0/0 | 0/0/0 | 0/0/0 | control OK |
| real: SPHINCS+ 3.1 under the SLH-DSA name | [R-SLHDSA-01 · pqc-field-notes 2026-slhdsa-interoperability] FORS indices in the order of SPHINCS+ 3.1 (Alg. 17, line 1) and without the prefix of the external interface (Alg. 24, line 4): libbitcoinpqc fc08c052 | 0/64/0 | 2/132/0 | 0/104/0 | both |
| real: internal interface as the public one | [R-SLHDSA-02 · PQMagic#15] verifies M without 0x00 || |ctx| || ctx and without a context parameter (Alg. 24, line 4): PQMagic 42f5b6e6 | 0/24/0 | 12/132/0 | 0/0/0 | both |
| real: empty message rejected | [R-SLHDSA-03 · pqc-field-notes 2026-mldsa-signing-and-slhdsa] verification returns false for an empty message; gmsm v0.45.4 | 0/0/0 | 0/24/0 | 0/0/0 | ours only |

Vectors per collection (excluding "acceptable"): A 504, E1 668, E7 648. Parameter sets: all 12
Mutants: 3. A only: 0; ours only: 1; both: 2; nobody: 0

## Vector classes that detect each real defect

- **real: SPHINCS+ 3.1 under the SLH-DSA name**: 
  - A · valid · pure · "valid signature and message - signature should verify successfully": 24
  - A · valid · hash · "valid signature and message - signature should verify successfully": 20
  - A · valid · internal · "valid signature and message - signature should verify successfully": 20
  - E7 · valid · ValidSignature,OtherApprovedHash · "baseline: non-empty message, empty context": 30
  - E7 · valid · ValidSignature · "baseline: non-empty message, empty context": 28
  - E7 · valid · ValidSignature,EmptyMessage · "empty message, empty context": 28
  - E7 · valid · ValidSignature,BoundaryCondition · "context of # bytes (the maximum)": 14
  - E1 · valid · ValidSignature,ZeroByteInRoot · "PK.root starts with a zero byte": 12
  - E1 · valid · ValidSignature · "baseline: non-empty message, empty context": 12
  - E1 · valid · ValidSignature,EmptyMessage · "empty message, empty context": 12
  - E1 · valid · ValidSignature,EmptyMessage · "empty message, context of # bytes": 12
  - E1 · valid · ValidSignature,BoundaryCondition · "context of # bytes (the maximum)": 12
  - E1 · valid · ValidSignature,BoundaryCondition · "context of one zero byte": 12
  - E1 · valid · ValidSignature,LongMessage · "message of # bytes (more than one block of every hash function used)": 12
  - ... and 6 more classes
- **real: internal interface as the public one**: 
  - A · valid · pure · "valid signature and message - signature should verify successfully": 24
  - E1 · valid · ValidSignature,ZeroByteInRoot · "PK.root starts with a zero byte": 12
  - E1 · valid · ValidSignature · "baseline: non-empty message, empty context": 12
  - E1 · valid · ValidSignature,EmptyMessage · "empty message, empty context": 12
  - E1 · valid · ValidSignature,EmptyMessage · "empty message, context of # bytes": 12
  - E1 · valid · ValidSignature,BoundaryCondition · "context of # bytes (the maximum)": 12
  - E1 · valid · ValidSignature,BoundaryCondition · "context of one zero byte": 12
  - E1 · invalid · DomainSeparation · "signature made with the internal interface directly over M (no domain separator, no context length)": 12
  - E1 · valid · ValidSignature,LongMessage · "message of # bytes (more than one block of every hash function used)": 12
  - E1 · valid · ValidSignature,IndexBoundary · "message chosen so that H_msg gives idx_leaf = # (the first leaf of the bottom tree)": 12
  - E1 · valid · ValidSignature,IndexBoundary · "message chosen so that H_msg gives idx_leaf = #^h' - # (the last leaf of the bottom tree)": 12
  - E1 · valid · ValidSignature,IndexBoundary · "message chosen so that H_msg gives the top bit of idx_tree set and every unused bit of the digest bytes set to": 12
  - E1 · valid · ValidSignature,IndexBoundary · "message chosen so that H_msg gives the top # bits of idx_tree all zero": 12
- **real: empty message rejected**: 
  - E1 · valid · ValidSignature,EmptyMessage · "empty message, empty context": 12
  - E1 · valid · ValidSignature,EmptyMessage · "empty message, context of # bytes": 12

## Our vector classes and the real defects they detect

| Collection | Result | Flags | Comment (digits = #) | Vectors | Real defects it detects |
|---|---|---|---|---|---|
| E1 | invalid | ContextMismatch | signature for a context of one zero byte, verified with the empty context | 12 | **none** |
| E1 | invalid | ContextMismatch | signature for the empty context over the message 'abc' // M, verified with context 'abc' and message M | 12 | **none** |
| E1 | invalid | ContextMismatch | signature for the empty context, verified with a context of one zero byte | 12 | **none** |
| E1 | invalid | DomainSeparation | HashSLH-DSA signature (SHA-# pre-hash, empty context) presented as a pure SLH-DSA signature | 12 | **none** |
| E1 | invalid | DomainSeparation | signature made with domain separator # over the bare message: M' = # // # // M | 12 | **none** |
| E1 | invalid | DomainSeparation | signature made with the internal interface directly over M (no domain separator, no context length) | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | invalid | IncorrectPublicKeyLength | public key one byte long (a zero byte appended) | 12 | **none** |
| E1 | invalid | IncorrectPublicKeyLength | public key one byte short | 12 | **none** |
| E1 | invalid | IncorrectSignatureLength | empty signature | 12 | **none** |
| E1 | invalid | IncorrectSignatureLength | signature one byte long (a zero byte appended) | 12 | **none** |
| E1 | invalid | IncorrectSignatureLength | signature one byte short | 12 | **none** |
| E1 | invalid | IncorrectSignatureLength | signature truncated to R (n bytes) | 12 | **none** |
| E1 | invalid | InvalidContext | context of # bytes; the signature is valid for its first # bytes, what a verifier that truncates the context w | 12 | **none** |
| E1 | invalid | InvalidContext | context of # bytes; the signature is what a verifier that stores the context length in one byte (# becomes #)  | 12 | **none** |
| E1 | invalid | ModifiedPublicKey | one bit flipped in PK.root | 12 | **none** |
| E1 | invalid | ModifiedPublicKey | one bit flipped in PK.seed | 12 | **none** |
| E1 | invalid | ModifiedPublicKey | public key with the highest bit of byte # of PK.root flipped | 8 | **none** |
| E1 | invalid | ModifiedPublicKey | public key with the highest bit of the first byte of PK.root flipped | 12 | **none** |
| E1 | invalid | ModifiedPublicKey | public key with the highest bit of the first byte of PK.seed flipped | 12 | **none** |
| E1 | invalid | ModifiedSignature | one bit flipped in: FORS tree #, authentication node # | 24 | **none** |
| E1 | invalid | ModifiedSignature | one bit flipped in: FORS tree #, secret value | 24 | **none** |
| E1 | invalid | ModifiedSignature | one bit flipped in: R | 12 | **none** |
| E1 | invalid | ModifiedSignature | one bit flipped in: hypertree layer #, WOTS+ chain # | 72 | **none** |
| E1 | invalid | ModifiedSignature | one bit flipped in: hypertree layer #, authentication node # | 72 | **none** |
| E1 | invalid | PartialRootComparison | computed root equal to PK.root in its first # byte only | 12 | **none** |
| E1 | invalid | PartialRootComparison | computed root equal to PK.root in its first # bytes only | 24 | **none** |
| E1 | invalid | PartialRootComparison | computed root equal to PK.root in its last # byte only | 12 | **none** |
| E1 | invalid | PartialRootComparison | computed root equal to PK.root in its last # bytes only | 24 | **none** |
| E1 | invalid | RootChangedInKey | signed with the first byte of PK.root changed in the key: the computed root differs from PK.root in that byte  | 12 | **none** |
| E1 | invalid | RootChangedInKey | signed with the last byte of PK.root changed in the key: the computed root differs from PK.root in that byte o | 12 | **none** |
| E1 | invalid | ZeroByteInRoot | PK.root and the computed root both start with a zero byte and differ in every comparison of whole bytes after  | 12 | **none** |
| E1 | valid | ValidSignature | baseline: non-empty message, empty context | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,BoundaryCondition | context of # bytes (the maximum) | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,BoundaryCondition | context of one zero byte | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,EmptyMessage | empty message, context of # bytes | 12 | R-SLHDSA-01, R-SLHDSA-02, R-SLHDSA-03 |
| E1 | valid | ValidSignature,EmptyMessage | empty message, empty context | 12 | R-SLHDSA-01, R-SLHDSA-02, R-SLHDSA-03 |
| E1 | valid | ValidSignature,IndexBoundary | message chosen so that H_msg gives idx_leaf = # (the first leaf of the bottom tree) | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,IndexBoundary | message chosen so that H_msg gives idx_leaf = #^h' - # (the last leaf of the bottom tree) | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,IndexBoundary | message chosen so that H_msg gives the top # bits of idx_tree all zero | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,IndexBoundary | message chosen so that H_msg gives the top bit of idx_tree set and every unused bit of the digest bytes set to | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,LongMessage | message of # bytes (more than one block of every hash function used) | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E1 | valid | ValidSignature,ZeroByteInRoot | PK.root starts with a zero byte | 12 | R-SLHDSA-01, R-SLHDSA-02 |
| E7 | invalid | ContextMismatch | signature for a context of one zero byte, verified with the empty context | 12 | **none** |
| E7 | invalid | ContextMismatch | signature made with context 'a', verified with the empty context | 12 | **none** |
| E7 | invalid | ContextMismatch | signature made with the empty context, verified with context 'a' | 48 | **none** |
| E7 | invalid | DomainSeparation | domain separator # instead of #: M' = # // # // OID // PH(M) | 48 | **none** |
| E7 | invalid | DomainSeparation | pure SLH-DSA signature of the digest: M' = # // # // PH(M) | 12 | **none** |
| E7 | invalid | DomainSeparation | pure SLH-DSA signature of the same message presented as HashSLH-DSA | 48 | **none** |
| E7 | invalid | DomainSeparation | signature of the digest through the internal interface: M' = PH(M) | 12 | **none** |
| E7 | invalid | InvalidContext | context of # bytes; signature made over the first # bytes | 12 | **none** |
| E7 | invalid | InvalidContext | context of # bytes; signature made with the length byte wrapped to # | 12 | **none** |
| E7 | invalid | PrehashEncoding | AlgorithmIdentifier with NULL parameters instead of the bare OID: M' = # // # // # #d OID # # // PH(M) | 48 | **none** |
| E7 | invalid | PrehashEncoding | OID missing: M' = # // # // PH(M) | 48 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHA-# with the SHA#-# digest | 12 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHA-# with the SHA#-#/# digest | 12 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHA-# with the SHA-# digest | 12 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHAKE# with # bits of SHAKE# | 24 | **none** |
| E7 | invalid | PrehashEncoding | OID of SHAKE# with the SHA-# digest | 12 | **none** |
| E7 | invalid | PrehashEncoding | OID without its DER tag and length (# bytes instead of #) | 48 | **none** |
| E7 | invalid | PrehashEncoding | SHA-# digest truncated to # bytes | 12 | **none** |
| E7 | invalid | PrehashEncoding | message not hashed: M' = # // # // OID // M | 12 | **none** |
| E7 | invalid | PrehashEncoding | signature made with SHA#-# (same digest length) presented as SHA#-# | 12 | **none** |
| E7 | invalid | PrehashEncoding | signature made with SHA#-# presented as SHA#-# | 12 | **none** |
| E7 | invalid | XofOutputLength | SHAKE# with # bits of output instead of # | 48 | **none** |
| E7 | valid | ValidSignature | baseline: non-empty message, empty context | 32 | R-SLHDSA-01 |
| E7 | valid | ValidSignature,BoundaryCondition | context of # bytes (the maximum) | 16 | R-SLHDSA-01 |
| E7 | valid | ValidSignature,BoundaryCondition | context of one zero byte | 4 | R-SLHDSA-01 |
| E7 | valid | ValidSignature,EmptyMessage | empty message, empty context | 32 | R-SLHDSA-01 |
| E7 | valid | ValidSignature,OtherApprovedHash | baseline: non-empty message, empty context | 36 | R-SLHDSA-01 |
