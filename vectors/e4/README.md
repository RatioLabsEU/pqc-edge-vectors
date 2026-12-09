# ML-DSA verification: the norm of z by vector lane

These vectors test the norm check of ML-DSA verification, FIPS 204, Algorithm 8, line 13: a signature is valid only if
‖z‖∞ < γ1 − β. One coefficient of z is exactly at the bound (invalid) or one step inside it (valid), at positions
chosen so that every lane of a 4, 8 or 16 lane register is reached at the start and at the tail of a polynomial. The
rest of each signature is consistent. Another group has valid signatures in which UseHint (Algorithm 40) wraps around.
Wycheproof schema `mldsa_verify_schema.json`; one key per parameter set.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mldsa_44_verify_lanes_test.json` | 221 | 89 | 132 | 0 |
| `mldsa_65_verify_lanes_test.json` | 221 | 87 | 134 | 0 |
| `mldsa_87_verify_lanes_test.json` | 221 | 83 | 138 | 0 |
| Total | 663 | 259 | 404 | 0 |

| Group | Result | Vectors (44 / 65 / 87) | Content |
|---|---|---|---|
| 1 | invalid | 128 | One coefficient of z equal to +(γ1 − β) or −(γ1 − β), at each of the first 16 and last 16 positions of the first and of the last polynomial of z |
| 2 | valid | 64 | The same positions with ±(γ1 − β − 1), the largest value allowed, the sign alternating |
| 3 | valid | 23 / 20 / 14 | Deterministic signatures in which UseHint wraps (m − 1 to 0, and 0 to m − 1) at a coefficient in each of the 16 lanes of a 16 lane register; all 32 pairs of direction and lane are in each file |
| 4 | 2 invalid, 1 valid per polynomial | 6 / 9 / 15 | The polynomials between the first and the last: coefficient 100 at +(γ1 − β) and coefficient 7 at −(γ1 − β) (invalid); coefficient 100 at +(γ1 − β − 1) (valid) |

## What the public vectors already cover, and what these add

The Wycheproof vectors (commit `c0cfeee06548`) violate the norm at ten random positions per polynomial, with a random
value above the bound, and put the exact bound only at the first and the last coefficient of the first polynomial.
Measured by injecting faults into our own reference implementation:

- Broad faults (a polynomial, a tail, or a lane of 4, 8 or 16 not checked; the bound moved; one sign only): Wycheproof
  detects all of them. E4 adds more vectors per fault (12 to 404 against 3 to 127), not more faults.
- Narrow faults: among Wycheproof, C2SP/wycheproof pull request 291 (third-party work, not merged when compared), E4,
  E10 and E7, only E4 detects the norm skipped at position 15 or 240 of the first polynomial, 100 of the second, or
  15, 240, 254 or 255 of the last, and a comparison ≤ instead of < only in the last polynomial or only in lane 7 of 16.
  Group 4 follows an idea of that pull request (credited in the generator).
- No documented real ML-DSA defect depends on a lane, a register or a position. The two real defects E4 detects (no
  norm check; a bound of 2γ1 − β) remove the check as a whole, and Wycheproof detects them too. Group 3 detects no real
  defect, and not the two real UseHint defects at r0 = 0 (Wycheproof and E10 detect those).
- Of 24 ML-DSA faults written without sight of the vectors, none is detected only by E4.

## Expected results

- **invalid** (flags `InfinityNormViolation`, `BoundaryCondition`): one coefficient has |z| = γ1 − β, so the condition
  of Algorithm 8, line 13 fails. The generator also runs each invalid vector through a verifier without the norm
  check, which must accept it: the norm is the only reason to reject.
- **valid**: every |z| ≤ γ1 − β − 1 and the signature verifies by Algorithm 8. In group 3, UseHint gives
  (r1 ± 1) mod m with m = (q − 1)/(2γ2), wrapping between m − 1 and 0.

## How the vectors were made

Generator `generators/gen_e4_mldsa_lanes.py`, on the pure-Python reference `generators/mldsa_ref.py`. Groups 1, 2 and
4: a signer with the real private key; the mask y comes from SHAKE-256 of a fixed label, the chosen coefficient of y
is set to the target, and the attempt is kept only when c·s1 is 0 at that position (so z = y there) and the other
checks of Algorithm 7 pass. No forgery and no special public key; about 100 to 250 attempts per signature. Group 3:
deterministic signatures (rnd = 0) of numbered messages, kept when they add a direction and lane. Every vector is
checked with the reference verifier before it is written; adding group 4 left groups 1 to 3 byte for byte the same.
`generators/selftest_mldsa.py` checks the reference against Wycheproof: no discrepancy on its 631 verification vectors.

    python3 generators/gen_e4_mldsa_lanes.py vectors/e4

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/harnesses`](../../cross-checks/harnesses/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

In these runs E4 is merged with E10 and E13 into one verification file per parameter set: 416, 302 and 303 vectors,
of which 221 per set are E4. The x86_64 runs are on two machines: "AVX2", an AMD Ryzen 5 5500U with AVX2 and without
AVX-512, and "AVX-512", an Intel Xeon Platinum 8573C. Every other target is emulated.

No E4 vector gives a wrong result in these implementations:

| Implementations, as the logs print them | Where |
|---|---|
| wolfSSL `511ea63482eb` (automatic, without AVX-512, without AVX2); OpenSSL `354f1cf64842`, AWS-LC `784feabf5fe3` and BoringSSL `12cb59022ae9`, also with AVX-512, AVX2 and AVX masked off through `OPENSSL_ia32cap`; SymCrypt `286762b7730e`; liboqs 0.16.0 `5a1a854b0dc9` (optimised and portable); PQClean `0586a824fc0d` (clean); Botan `3a5a820fa54e`; Go `crypto/mldsa` (go1.27.3); CIRCL `31be93db4772`; Bouncy Castle 1.87; RustCrypto `ml-dsa` 0.1.2 (`8d3230a53453`); `libcrux-ml-dsa` 0.0.12 (`24330863b3d1`; auto, portable, AVX2) | AVX2 and AVX-512 |
| liboqs 0.12.0 to 0.16.0, portable builds; liboqs 0.16.0, AVX2 build; PQClean `0586a824fc0d`, clean | AVX2 and AVX-512 |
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

Discrepancies in E4:

| Implementation | Where | Result |
|---|---|---|
| liboqs 0.12.0, 0.13.0, 0.14.0 and 0.15.0, AVX2 build; PQClean `0586a824fc0d`, AVX2 | AVX2 and AVX-512 | Accept every invalid E4 vector: 132, 134 and 138 per set |

Log for this table: `mldsa-avx2-verifier.log` in `harnesses/logs/` and `harnesses/logs-avx512/`.

Runs without a result, and vectors not run:

- gmsm v0.45.4, assembly build on ppc64le with `-cpu power8` (emulated, both machines): stops with an illegal
  instruction (SIGILL) before any result (`other-architectures.log`).
- On the AVX2 machine SwiftDilithium and pqcrypto_compat did not run: the Swift toolchain did not start, and `php` and
  `composer` were not found (`small-packages.log`).
- OpenJDK and the Linux kernel verifier count 6 vectors per set as not applicable, and tink-go 6 as without interface;
  the logs do not name them. No E4 vector has a context; the merged files have six vectors with one, E10 vectors 5, 6,
  9, 13, 14 and 15.
- liboqs and PQClean count 2 invalid vectors per set as not applicable. They are not E4 vectors: in the AVX2 builds of
  liboqs 0.12.0 to 0.15.0 and PQClean every invalid E4 vector appears as accepted.

Earlier runs on earlier versions of these files, whose logs are not in this repository, are not counted here.

## Defects these vectors detect in released software

- AVX2 verifier of pq-crystals without the norm check: pq-crystals/dilithium issue 113, RUSTSEC-2026-0586 and
  RUSTSEC-2026-0593. Their defect, fixed in pq-crystals commit `d35ba3f` and in liboqs 0.16.0. Run: liboqs 0.12.0 to
  0.15.0 (AVX2 build) and PQClean AVX2 at `0586a824fc0d` accept every invalid vector of E4 (132, 134 and 138); the
  AVX2 build of liboqs 0.16.0 accepts none. The public vectors detect it too.
- RUSTSEC-2026-0077, `libcrux-ml-dsa` 0.0.7 and earlier: the bound is 2γ1 − β (cryspen/libcrux pull request 1347).
  Detected in the fault model only; the affected versions were not run. The public vectors detect it too.

## Limits

- Positions 16 to 239 of the first and last polynomial are not covered; the middle polynomials only at 7 and 100. The
  norm skipped only at z[0][16], z[0][100], z[1][0], z[1][255] or z[l−1][100], or only in the middle register of
  z[0], is detected by no collection compared.
- No hint encoding, length or c̃ comparison cases (the public vectors cover them); no ω hints placed by position.
- No ARM hardware: every ARM run is under emulation, NEON code included.
- Apart from the 24 written blind, the injected faults were chosen by the authors of these vectors.
