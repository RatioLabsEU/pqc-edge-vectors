# PQC edge vectors · RatioLabs

Test vectors for edge cases of post-quantum algorithms, in the [Wycheproof](https://github.com/C2SP/wycheproof) JSON
format, with the generators that produce them. They cover ML-KEM, ML-DSA, SLH-DSA, composite ML-DSA signatures,
LMS/HSS, XMSS and X-Wing.

The public vector sets (Wycheproof, NIST ACVP and the test data that libraries ship) are the first thing to run.
These vectors are for what comes after: boundaries and negative cases that, by our measurements, those sets do not
reach. Each family says what the public vectors already cover and what it adds.

Every vector here is produced by a script in this repository. The expected result of each one comes from the text of
a standard; the README of its family says which clauses.

## Article

The vectors, the measurements and the runs are described in Part 3 of PQC Field Notes, "What do the public
post-quantum test vectors miss?", published on 9 December 2026.

- Article: https://ratiolabs.eu/research/pqc-field-notes-part-3/
- Also on Medium: https://medium.com/@ratiolabsEU/what-do-the-public-post-quantum-test-vectors-miss-bede9898d19a

The notes and tests of the earlier parts are in
[RatioLabsEU/pqc-field-notes](https://github.com/RatioLabsEU/pqc-field-notes).

## Families

6,752 vectors in 154 files. The family codes are the ones we used while working; they are not consecutive.

| Family | Algorithm | What it covers | Files | Vectors |
|---|---|---|---|---|
| [E1](vectors/e1/) | SLH-DSA (FIPS 205) | Verification and signing: context, domain separation, lengths, tree indices at their limits, the comparison of the root | 48 | 800 |
| [E2c](vectors/e2c/) | ML-KEM (FIPS 203) | Decapsulation: the hash check of the key and implicit rejection | 3 | 138 |
| [E3](vectors/e3/) | ML-KEM | Encapsulation: the modulus check with few coefficients out of range | 3 | 543 |
| [E4](vectors/e4/) | ML-DSA (FIPS 204) | Verification: the norm of `z` position by position | 3 | 663 |
| [E5](vectors/e5/) | ML-KEM and ML-DSA private keys in PKCS #8 (RFC 9935, RFC 9881) | Import: the seed, expanded and both forms; a seed and an expanded key that do not match; wrong sizes, tags and order; the identifier of another parameter set | 6 | 171 |
| [E7](vectors/e7/) | HashML-DSA and HashSLH-DSA | The pre-hash variants: identifier, domain separation, context | 30 | 1,230 |
| [E8](vectors/e8/) | Composite ML-DSA (RFC 10073) | Verification of the two components and of their encoding | 18 | 923 |
| [E9](vectors/e9/) | LMS and HSS (RFC 8554, RFC 9858) | Verification: leaf index, typecodes, levels, lengths, the LM-OTS checksum | 21 | 1,356 |
| [E10](vectors/e10/) | ML-DSA | Pure ML-DSA: domain separation, context, `UseHint` with `r0 = 0`, padding of the hint section | 3 | 54 |
| [E11](vectors/e11/) | ML-KEM | Decapsulation: the rounding boundaries of the message (`Compress_1`) | 3 | 81 |
| [E12](vectors/e12/) | ML-KEM | Decapsulation: every value of a coefficient of `w`, 0 to 3328 | 3 | 45 |
| [E13](vectors/e13/) | ML-DSA | Verification: the boundaries of `Decompose` | 3 | 304 |
| [E14](vectors/e14/) | X-Wing (Internet-Draft) | The X25519 half and the combiner | 2 | 48 |
| [E15](vectors/e15/) | XMSS and XMSS^MT (RFC 8391, SP 800-208) | Verification: the key identifier, the index at its limits, lengths, the WOTS+ checksum | 8 | 396 |

## What is in the repository

| Directory | Content |
|---|---|
| [`vectors/`](vectors/) | The vector files, one directory per family, each with a README |
| [`generators/`](generators/) | The reference implementations, the generator of each family and the self-tests |
| [`schemas/`](schemas/) | The JSON schemas of the families that Wycheproof has no schema for |
| [`measurements/`](measurements/) | What the public vectors exercise, the defects that have existed, and the injected-fault measurements |
| [`cross-checks/`](cross-checks/) | The adapters and scripts that run the vectors against other implementations, with the logs of our runs |
| [`wycheproof/`](wycheproof/) | What is needed to rebuild, from this repository, the vectors proposed to [C2SP/wycheproof](https://github.com/C2SP/wycheproof) |
| [`regenerate.sh`](regenerate.sh), [`selftest.sh`](selftest.sh) | Regenerate every file and compare it with `SHA256SUMS`; run the self-tests of the reference implementations ([`selftest.log`](selftest.log) is our run) |

## Format

Each file follows the Wycheproof layout: `algorithm`, `schema`, `header`, `notes`, and `testGroups` with their
`tests`. Every test has a `result` and a list of `flags` explained in `notes`.

- E2c, E3, E4, E10, E11, E12 and E13 use schemas that Wycheproof already has for ML-KEM and ML-DSA.
- The other families use the schemas in [`schemas/`](schemas/), which refer to Wycheproof's `common.json`.
- Every test group names its `source` as `github/RatioLabsEU/pqc-edge-vectors`.

### Results

- `valid` and `invalid`: the text of the standard fixes the result. The comment of an invalid vector says which
  clause makes it invalid.
- `acceptable`: the text leaves the case to the implementation, or two readings of it give different results. The
  note of the flag says why. An implementation may accept or reject. Where the vector gives an output, such as a
  shared secret, returning a different one is a failure.

## How the vectors are checked

1. Each algorithm has a reference implementation in [`generators/`](generators/), written from the text of the
   standard, with a self-test against the vectors of the standard itself or against public vectors
   ([`selftest.sh`](selftest.sh) runs the seven self-tests; [`selftest.log`](selftest.log)).
2. Every vector is checked with that reference before it is written.
3. The files are then run against independent implementations. The README of each family lists which ones, in
   which versions, and what each did. Runs under emulation are labelled.
4. The ML-KEM and ML-DSA files (E2c, E3, E4, E10, E11, E12, E13) were also run through the test programs published
   in [RatioLabsEU/pqc-field-notes](https://github.com/RatioLabsEU/pqc-field-notes) (`tests/`), without changing
   them: they read the vectors from a directory, and we put these files there under the names they expect. That adds
   the smaller packages in Python, Rust, Go, JavaScript, Zig and Java, older released versions, and builds for ARM64,
   32-bit ARM, RISC-V, s390x, PowerPC and LoongArch, all of those under emulation. The results that differ from the
   expected ones are the defects described in the notes of that repository, in the versions that have them, and one
   more: libsodium 1.0.22, in E11 and E12.

## What these vectors have found, and what they have not

Stated as it is, because it decides how much to expect from them:

- **Two observations of our own.** libsodium 1.0.22 decodes one coefficient value wrongly in ML-KEM-768 decapsulation
  (E11, E12); its maintainer fixed it one day after we found it, and we had not reported it. And two
  libraries and the reference implementation of the RFC accept an XMSS signature whose index is out of range (E15);
  we see no security effect.
- **Other behaviour that the logs record.** In LMS (E9): wolfSSL does not accept 23
  valid multi-level signatures, two packages panic on malformed input, and one accepts a public key with a byte
  appended. The README of E9 gives the details.
- **Defects of others, already fixed, that the vectors detect in released versions**: listed in the README of each
  family, with the public source of each.
- **Private keys in PKCS #8 (E5): no defect of our own.** Three libraries load some key that is not one of the
  encodings of the RFCs; each has a known reason, a change already proposed in its own repository or a choice
  written in its code. The README of E5 gives the details.
- **Several families found nothing**, and some classes of vectors detect no defect that has ever existed. The
  READMEs say which.
- **Of 27 documented defects that have existed**, the public vectors and these detect 18 in common, the public
  vectors alone 3, these alone 5, and neither 1 ([`measurements/REAL_DEFECTS.md`](measurements/REAL_DEFECTS.md)).
- **They complement the public vectors; they do not replace them.** In a test with 48 defects injected by a party
  that had not seen any of these vectors, the public vectors detected 40, these detected 31, and both together 45.
  The test showed a gap in both sets (the last byte of the hint padding in ML-DSA); with the vectors added for it,
  these detect 33 and both together 46.

## Reproducing

```
bash regenerate.sh
```

regenerates every family from scratch in a new directory and compares each file with [`SHA256SUMS`](SHA256SUMS).
It needs Python 3.10 or later and nothing else. The generators are deterministic: every key and every random value
comes from SHAKE-256 of a fixed label.

## How this was done

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI
tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.

## Contact

info@ratiolabs.eu

## License

Apache License, Version 2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu)
