# ML-KEM decapsulation: the hash check of the decapsulation key

ML-KEM decapsulation with an expanded decapsulation key (Wycheproof schema `mlkem_semi_expanded_decaps_test_schema.json`).
The vectors exercise the hash check of FIPS 203, Section 7.3 (the H(ek) stored in the key must equal the hash of the
encapsulation key stored next to it) and implicit rejection (Algorithm 18) with a key whose `z` was changed.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mlkem_512_semi_expanded_decaps_hash_check_test.json` | 46 | 8 | 38 | 0 |
| `mlkem_768_semi_expanded_decaps_hash_check_test.json` | 46 | 8 | 38 | 0 |
| `mlkem_1024_semi_expanded_decaps_hash_check_test.json` | 46 | 8 | 38 | 0 |
| Total | 138 | 24 | 114 | 0 |

| Vectors per file | Result | Content |
|---|---|---|
| 2 | valid | The base key with a ciphertext made for it; the same key with two bits of `z` flipped |
| 32 | invalid | One bit flipped in each of the 32 bytes of the stored hash (flag `InvalidDecapsulationKey`) |
| 6 | invalid | One bit flipped in the embedded encapsulation key, stored hash unchanged: last byte of the first polynomial of t, middle and last byte of t, first byte, byte 16 and last byte of rho |
| 6 | valid | Implicit rejection with the key whose `z` was changed: one bit flipped in the first and in the last byte of u and of v, all zeros, all `0xff` (flag `ImplicitRejection`) |

H(ek) of each base key has a zero byte among its first 16 bytes, which a string comparison stops at. Each single-bit
ciphertext still decrypts to the same message, so re-encryption differs from it in that one byte only.

## What the public vectors already cover, and what these add

Wycheproof has two hash-check vectors per set: the first byte of the stored hash changed, and the first byte of the
embedded encapsulation key changed. A check that compares only part of the 32 bytes, or hashes only part of the
embedded key, passes both. Measured by injecting faults into our own reference implementation:

- A hash comparison limited to 16 or 31 bytes, or done as a string comparison, is detected by E2c, not by Wycheproof.
- Of 24 ML-KEM faults written without sight of these vectors, one (a hash comparison of 8 bytes) is detected by E2c
  and not by the public vectors.
- Every documented real ML-KEM defect that E2c detects is detected by Wycheproof as well. The two controls detect none,
  apart from a corrupted SHA-3, which any valid vector detects.

## Expected results

- **invalid**: the hash check of Section 7.3 fails. Every altered embedded key keeps all its coefficients below q (the
  generator checks it), so the hash check is the only reason to reject.
- **valid**, controls: the key passes Section 7.3 and the result is the K of the encapsulation. `z` is not covered by
  the hash and is not used for a well-formed ciphertext.
- **valid**, implicit rejection: the ciphertext fails the comparison of Algorithm 18, line 9, so the result is
  K̄ = J(z ‖ c) (line 7) with the `z` of this key. An import that drops or misreads `z` returns another value.

## How the vectors were made

Generator `generators/gen_e2c_mlkem_decaps_hash.py`, on the pure-Python reference `generators/mlkem_ref.py`. Standard
library only; deterministic (every byte comes from SHAKE-256 of a fixed label). Before writing a vector the generator
checks that the reference accepts or rejects the key as labelled, that the embedded key passes the modulus check, and
that implicit rejection gives J(z ‖ c). `generators/selftest_mlkem.py` checks the reference against the public
Wycheproof vectors; without injected faults it gives no discrepancy on the 1,725 public ML-KEM vectors.

    python3 generators/gen_e2c_mlkem_decaps_hash.py vectors/e2c

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/harnesses`](../../cross-checks/harnesses/), [`cross-checks/mlkem-mldsa-local`](../../cross-checks/mlkem-mldsa-local/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

The logs are from 8 December 2026. "AVX2 machine" is x86_64 with AVX2 and without AVX-512 (AMD Ryzen 5 5500U);
"AVX-512 machine" is x86_64 with AVX-512 (Intel Xeon Platinum 8573C). Other processors run under emulation. "Agree"
means that the 38 invalid keys of each file are rejected and none of the 8 valid vectors fails (another K, or a
refusal).

On x86_64:

| Implementation | Machine | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e`; OpenSSL `354f1cf64842` and AWS-LC `784feabf5fe3`, also with AVX-512, AVX2 and AVX masked off; SymCrypt `286762b7730e`; liboqs 0.16.0 at `f822b059350a` (optimised and portable builds); CIRCL `31be93db4772`; libcrux 0.0.12 at `24330863b3d1` (auto, portable, AVX2); Bouncy Castle 1.87; OpenJDK 24.0.2, 25.0.5.1, 26.0.2.1 and 27.0.1.1 (default, `-Xint`, `-Xcomp`); pqcrypto (Dart) 0.4.4; noqtis 0.2.2 (npm) | Both | Agree |
| leancrypto 1.9.1 (two builds); pqcrypto 1.0.0, keeper-mlkem 1.0.2, kyber-py 1.2.0, mlkem 0.2.0 and pykyber 2.0.0 (PyPI); cryptoxide 0.6.7, purecrypto 0.10.6 and macula 0.3.0 (Rust); gmsm v0.45.4 (assembly and `purego`) and kyber-k2so v1.1.1 (Go); CIRCL `31be93db4772` and libcrux `1d6a3ddd667d` (three modes) through the published test programs called directly; `@noble/post-quantum` 0.7.1; `mlkem` (npm) 3.0.0; OpenSSL 3.5.9 through `node:crypto` (Node v26.14.0) | AVX2 | Agree |
| KyberNET 1.0.3 (NuGet); SwiftKyber 3.5.0 | AVX-512 | Agree |
| BoringSSL `12cb59022ae9`; Go `crypto/mlkem` go1.27.3; RustCrypto `ml-kem` 0.3.4 at `b26db85a9b44` | Both | No public interface for an expanded decapsulation key: E2c not run |
| strongSwan 6.1.0; Go `crypto/mlkem` go1.27.4 and RustCrypto `ml-kem` through the published test programs called directly | AVX2 | No public interface: E2c not run |
| pqcrypto_compat v0.3.4 (PHP) | AVX-512 | No public interface: E2c not run |

On the expanded-key lines of OpenSSL the harness counts 40 failures per set. The detail lines show that all 40 are the
acceptable E11 and E12 vectors, refused with an error; none is an E2c vector. On the AVX2 machine the .NET, Swift and
PHP packages did not run (no .NET SDK, the Swift toolchain did not start, no PHP). These results are in
`cross-checks/harnesses/logs/` (`major-libraries.log`, `c-libraries.log`, `python.log`, `rust-go.log`,
`small-packages.log`, `openjdk.log`), in `cross-checks/harnesses/logs-avx512/` (`major-libraries.log`,
`small-packages.log`, `openjdk.log`) and in `cross-checks/mlkem-mldsa-local/logs/run_mlkem_mldsa_local.log`.

Under emulation:

| Implementation | Target | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e` (nine builds); mlkem-native `ba17fd668ccc` and liboqs 0.16.0 at `f822b059350a` (with and without NEON); CIRCL `31be93db4772` | 32-bit ARM, AVX2 machine | Agree |
| OpenSSL `354f1cf64842` (with and without assembly) | 32-bit ARM, AVX2 machine | Agree. Its 40 failures per set are the acceptable E11 and E12 vectors, refused |
| liboqs 0.13.0, 0.14.0, 0.15.0 and 0.16.0 (`5a1a854b0dc9`) | aarch64, riscv64 and s390x, both machines | Agree |
| AWS-LC `784feabf5fe3`; libcrux `24330863b3d1` (auto, portable, NEON) | aarch64, both machines | Agree |
| gmsm v0.45.4 (assembly and `purego`) | arm64, riscv64, ppc64le, loong64 and s390x, both machines | Agree |
| leancrypto 1.9.1 | aarch64 and riscv64, both machines | Agree |
| OpenSSL `354f1cf64842` | aarch64, both machines | No invalid key accepted. The expanded-key line of each set (E2c, E11 and E12 together) counts 40 failures; the log has no detail lines |
| BoringSSL `12cb59022ae9`; RustCrypto `ml-kem` 0.3.4 | aarch64, both machines | No public interface: E2c not run |
| Go `crypto/mlkem` go1.27.4 | 32-bit ARM, AVX2 machine | No public interface: E2c not run |

These results are in `arm32.log` (AVX2 machine only) and in `processor-paths.log` and `other-architectures.log`, in
both `cross-checks/harnesses/logs/` and `cross-checks/harnesses/logs-avx512/`.

Implementations that accept the 38 invalid keys of each file: they do not compare the hash stored in the key (FIPS
203, Section 7.3). Each is described in a note of pqc-field-notes:

| Implementation | Where | Note |
|---|---|---|
| The Zig standard library 0.17.1 and 0.16.0 | AVX2 machine; 0.17.1 also on aarch64, riscv64 and s390x under emulation, both machines | [`2026-zig-mlkem-dk-hash-check`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-zig-mlkem-dk-hash-check) |
| libsodium 1.0.22 and its `stable` (`1da488cd0f92`) and `master` (`49110d93e038`) branches, ML-KEM-768 only | AVX2 machine | [`2026-own-implementations`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| Nettle, development branch `10d33c60`, ML-KEM-768 and -1024 only | AVX2 machine | [`2026-own-implementations`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| cipherlib (Dart) 0.7.2; quick-mlkem768 0.1.1 (npm, ML-KEM-768 only) | Both | [`2026-own-implementations`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| liboqs 0.12.0 (`f4b96220e4bd`) | aarch64, riscv64 and s390x under emulation, both machines | [`2026-mlkem-input-validation`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mlkem-input-validation) |
| pq-crystals kyber/ref `3edd5af59919` | 32-bit ARM under emulation (with and without NEON) and x86_64, AVX2 machine | [`2026-arm32`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-arm32) |

These results are in `zig-std.log`, `c-libraries.log`, `small-packages.log`, `processor-paths.log`,
`other-architectures.log` and `arm32.log` of `cross-checks/harnesses/`, and in
`cross-checks/libsodium/logs/run_libsodium.log`. The assembly build of gmsm v0.45.4 on ppc64le with `-cpu power8`
stops with an illegal instruction and runs no vector (`other-architectures.log`; pqc-field-notes,
`2026-own-implementations`).

Earlier runs on earlier versions of these files, whose logs are not in this repository, are not counted here.

## Defects these vectors detect in released software

Run with E2c: the implementations of the table above that accept the 38 invalid keys. They are defects or deviations
already described in the notes that the table names; the public vectors detect them too.

Not run with E2c: `mlkem` 2.7.1 and `pqcrypto-mlkem` are in no log, and the wolfSSL releases were run with E11 and E12
only. Each of these defects is modelled by injecting the fault into the reference; E2c detects it, and so does
Wycheproof (`measurements/mutants_mlkem_real.md`):

- `mlkem` (npm) 2.7.1 does not compare the stored hash. We reported it privately on 20 November 2026 after running
  the public Wycheproof vectors; the maintainer fixed it in 2.7.2 and 3.0.0. It is described in our note
  [`2026-mlkem-npm-dk-hash-check`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mlkem-npm-dk-hash-check).
  In the logs, 3.0.0 agrees on every E2c vector.
- CVE-2026-10097, wolfSSL 5.7.0 to 5.9.1 with AVX2: the ML-KEM-1024 re-encryption comparison covers 1,536 of the
  1,568 ciphertext bytes. Fixed by wolfSSL pull request 10430, in 5.9.2.
- CVE-2026-6330, wolfSSL 5.7.4 to 5.9.1 on ARM64 with NEON: incomplete re-encryption comparison.
- wolfSSL pull request 11480, before 5.9.4, built for Intel without AVX2 in use: the implicit-rejection key comes from
  a SHAKE state that was not reset. Fixed in 5.9.4.
- RUSTSEC-2026-0585, `pqcrypto-mlkem` 0.1.1 and earlier: neither the modulus check nor the hash check.

## Limits

- E2c does not reach BoringSSL, Go or RustCrypto (no public interface for an expanded decapsulation key). Older releases were
  run for liboqs (0.12.0 to 0.15.0, under emulation), Zig (0.16.0) and OpenJDK (24 to 26). The wolfSSL releases in
  the logs (5.8.0 to 5.9.4) were run with E11 and E12 only.
- The type checks of Section 7.3 (lengths of ciphertext and key) are not in E2c; the public vectors cover them.
- Apart from the 24 written blind, the injected faults were chosen by the authors of these vectors. The counts above
  are a regression measure, not proof that nothing is missing.
