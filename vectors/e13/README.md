# ML-DSA verification: the edges of Decompose

In verification, UseHint works on the coefficients of w′ = A·z − c·t1·2^d (FIPS 204, Algorithm 8, line 10) through
Decompose (Algorithm 36), which splits r into r1·2γ2 + r0 with r0 in (−γ2, γ2], and gives r1 = 0 and r0 − 1 in the
special case r − r0 = q − 1. Implementations replace the division by a multiplication and a shift; a wrong constant or
comparison shows only at the edges. In each of these signatures one coefficient of w′ is exactly on an edge. All
vectors are valid, for an ordinary public key. Wycheproof schema `mldsa_verify_schema.json`.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mldsa_44_verify_decompose_test.json` | 177 | 177 | 0 | 0 |
| `mldsa_65_verify_decompose_test.json` | 63 | 63 | 0 | 0 |
| `mldsa_87_verify_decompose_test.json` | 64 | 64 | 0 | 0 |
| Total | 304 | 304 | 0 | 0 |

The edges are the top of each interval (r0 = +γ2), the bottom of each interval after the first (r0 = −γ2 + 1), the
first value of the special case (r = q − γ2), the last value (r = q − 1), and zero: 90 in ML-DSA-44, 34 in ML-DSA-65
and ML-DSA-87. Every edge has a vector. Most have two, with the hint of that coefficient at 0 and at 1; 3, 5 and 4
edges have one. Flags: `DecomposeEdge` on all, `DecomposeWrap` on the three vectors per file in the special case.

## What the public vectors already cover, and what these add

The Wycheproof verification files (commit `c0cfeee06548`) reach 3 of the 90 edges of ML-DSA-44, 5 of 34 of ML-DSA-65
and 4 of 34 of ML-DSA-87, counting zero. E4 reaches 2 of 90, 2 of 34 and 3 of 34; E10 reaches none. E13 reaches all of
them (`measurements/coverage_decompose.txt` and `coverage_decompose_own.txt`).

In the study with faults injected into our own reference implementation, E13 detects the UseHint faults of the general
round. It detects no documented real defect except a corrupted SHA-3, which any valid signature detects.

## Expected results

Every signature verifies by Algorithm 8 with a public key made by ML-DSA.KeyGen_internal, so every vector is
**valid**. The verifier cannot tell how the signature was made. A verifier that rounds wrongly at the edge computes
another w1 and rejects the signature.

## How the vectors were made

Generator `generators/gen_e13_mldsa_decompose.py`, on `generators/mldsa_ref.py`. The signer holds the private key and
follows Algorithm 7, except that it does not restart when the low bits or c·t0 are large. Counters are tried until some
coefficient of w′ falls exactly on an edge and the whole signature verifies by Algorithm 8. Any coefficient will do,
which keeps the cost low: 11 to 29 ms per counter; 140,000, 50,000 and 40,000 counters for the three sets. The step
`search` records the hits in `generators/e13_hits.json`; the step `generate` rebuilds each signature from it and checks
the edge, the hint and the verification. Standard library only; deterministic (SHAKE-256 of a fixed label).
`generators/selftest_mldsa.py` checks the reference against the public Wycheproof vectors.

    python3 generators/gen_e13_mldsa_decompose.py generate vectors/e13

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/harnesses`](../../cross-checks/harnesses/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

In these runs E13 is merged with E4 and E10 into one verification file per parameter set: 416, 302 and 303 vectors,
of which 177, 63 and 64 are E13. The x86_64 runs are on two machines: "AVX2", an AMD Ryzen 5 5500U with AVX2 and
without AVX-512, and "AVX-512", an Intel Xeon Platinum 8573C. Every other target is emulated.

No implementation rejects any E13 vector:

| Implementations, as the logs print them | Where |
|---|---|
| wolfSSL `511ea63482eb` (automatic, without AVX-512, without AVX2); OpenSSL `354f1cf64842`, AWS-LC `784feabf5fe3` and BoringSSL `12cb59022ae9`, also with AVX-512, AVX2 and AVX masked off through `OPENSSL_ia32cap`; SymCrypt `286762b7730e`; liboqs 0.16.0 `5a1a854b0dc9` (optimised and portable); PQClean `0586a824fc0d` (clean); Botan `3a5a820fa54e`; Go `crypto/mldsa` (go1.27.3); CIRCL `31be93db4772`; Bouncy Castle 1.87; RustCrypto `ml-dsa` 0.1.2 (`8d3230a53453`); `libcrux-ml-dsa` 0.0.12 (`24330863b3d1`; auto, portable, AVX2) | AVX2 and AVX-512 |
| liboqs 0.12.0 to 0.16.0, AVX2 and portable builds; PQClean `0586a824fc0d`, clean and AVX2 | AVX2 and AVX-512 |
| OpenJDK 24.0.2, 25.0.5.1, 26.0.2.1 and 27.0.1.1, each with default flags, interpreter only and everything compiled | AVX2 and AVX-512 |
| pqcrypto (Dart) 0.4.4; noqtis 0.2.2; `@theqrl/mldsa87` 2.2.0 (ML-DSA-87 only) | AVX2 and AVX-512 |
| SwiftDilithium 3.6.0; pqcrypto_compat v0.3.4 (PHP) | AVX-512 |
| pqcrypto 1.0.0 and dilithium-py 1.5.1 (PyPI); the Zig standard library 0.17.1 and 0.16.0; leancrypto 1.9.1 (default build and build without assembly, three interfaces); the ML-DSA verifier of the Linux kernel at v7.0, v7.3.5 and v7.4-rc3; cryptoxide 0.6.7, purecrypto 0.10.6 and macula-mldsa 0.3.0; gmsm v0.45.4 (assembly and purego); tink-go v2.9.0; liboqs 0.16.0 `f822b059350a` (portable) and pq-crystals `dilithium/ref` `d35ba3fe5449` | AVX2 |
| libsodium main branch `49110d93e038`, printed as 1.0.23 (ML-DSA-44 only) | AVX2 |
| wolfSSL `f10bbcc7a15e` in nine builds; liboqs 0.16.0 `f822b059350a` and mldsa-native `187df7a6adc8`, with and without NEON; OpenSSL `354f1cf64842`, with and without assembly; pq-crystals `dilithium/ref` `d35ba3fe5449`, with and without NEON; Go `crypto/mldsa` (go1.27.4) and CIRCL `31be93db4772` | 32-bit ARM, emulated on AVX2 |
| PQClean `0586a824fc0d` (aarch64); liboqs 0.12.0 to 0.16.0; RustCrypto `ml-dsa` 0.1.2 and `libcrux-ml-dsa` 0.0.12 (auto, portable, NEON); OpenSSL `354f1cf64842`, AWS-LC `784feabf5fe3` and BoringSSL `12cb59022ae9`, with assembly; gmsm v0.45.4 (assembly and purego); leancrypto 1.9.1; Zig 0.17.1 | ARM64, emulated on AVX2 and AVX-512 |
| PQClean `0586a824fc0d` (clean); liboqs 0.12.0 to 0.16.0; gmsm v0.45.4 (assembly and purego); leancrypto 1.9.1; Zig 0.17.1 | RISC-V 64, emulated on AVX2 and AVX-512 |
| PQClean `0586a824fc0d` (clean); liboqs 0.12.0 to 0.16.0; gmsm v0.45.4 (assembly and purego); Zig 0.17.1 | s390x, emulated on AVX2 and AVX-512 |
| gmsm v0.45.4: assembly with `-cpu power10` and `-cpu power9`, purego with `-cpu power8` | ppc64le, emulated on AVX2 and AVX-512 |
| gmsm v0.45.4 (assembly and purego) | LoongArch 64, emulated on AVX2 and AVX-512 |

Logs for this table: `major-libraries.log`, `mldsa-avx2-verifier.log`, `openjdk.log`, `small-packages.log`,
`processor-paths.log` and `other-architectures.log` in `harnesses/logs/` (AVX2) and `harnesses/logs-avx512/`
(AVX-512); `python.log`, `zig-std.log`, `c-libraries.log`, `rust-go.log` and `arm32.log` in `harnesses/logs/`; and
`libsodium/logs/run_libsodium.log`.

Runs without a result, and vectors not run:

- gmsm v0.45.4, assembly build on ppc64le with `-cpu power8` (emulated, both machines): stops with an illegal
  instruction (SIGILL) before any result (`other-architectures.log`).
- On the AVX2 machine SwiftDilithium and pqcrypto_compat did not run: the Swift toolchain did not start, and `php` and
  `composer` were not found (`small-packages.log`).
- OpenJDK and the Linux kernel verifier count 6 vectors per set as not applicable, and tink-go 6 as without interface;
  the logs do not name them. No E13 vector has a context; the merged files have six vectors with one, E10 vectors 5,
  6, 9, 13, 14 and 15.
- liboqs and PQClean count 2 invalid vectors per set as not applicable and run every valid vector (272, 156 and 153),
  E13 included.

The other failures in these logs are in E4 and E10: liboqs 0.12.0 to 0.15.0 (AVX2 build) and PQClean AVX2 accept every
invalid E4 vector and fail E10 vectors 10 and 11; gmsm v0.45.4 rejects E10 vector 8, and pqcrypto 1.0.0 E10 vector 9.

Earlier runs on earlier versions of these files, whose logs are not in this repository, are not counted here.

## Defects these vectors detect in released software

None. No implementation run rejects any vector of E13.

## Limits

- Every target other than x86_64 was run under emulation.
- Only valid vectors: a verifier that accepts too much is not tested here. Each edge is reached at one or two
  coefficient positions, wherever the search found it, not at every position.
- Verification only. The edges of Power2Round (key generation) are not in E13; the public seed vectors reach
  t0 = +4096 in 5, 7 and 7 seeds and t0 = −4095 in 2, 7 and 9 seeds of ML-DSA-44, -65 and -87.
