# ML-KEM decapsulation: every value of w

In decapsulation, FIPS 203, Algorithm 15 computes w (line 6) and takes the message bits as Compress_1(w) (line 7):
1 for 833 ≤ w ≤ 2496, 0 otherwise. E11 puts w on the boundaries where faults were already known. E12 does not assume
where a wrong rounding would be: across the 14 vectors of a file, the coefficients of w take every value from 0 to
3328, so any Compress_1 that differs from the standard at any value gives a wrong result in at least one vector.
Wycheproof schema `mlkem_semi_expanded_decaps_test_schema.json`.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mlkem_512_semi_expanded_decaps_every_w_test.json` | 15 | 1 | 0 | 14 |
| `mlkem_768_semi_expanded_decaps_every_w_test.json` | 15 | 1 | 0 | 14 |
| `mlkem_1024_semi_expanded_decaps_every_w_test.json` | 15 | 1 | 0 | 14 |
| Total | 45 | 3 | 0 | 42 |

Each file has the control (the honest key and a ciphertext made for it) and 14 vectors in which every coefficient of w
is set: where the message bit is 1, to values from 833 to 2496; where it is 0, to values from 0 to 832 or from 2497 to
3328. The comment of each vector gives the first and last value used for each bit.

## What the public vectors already cover, and what these add

In the Wycheproof files (commit `c0cfeee06548`), the 132 accepted decapsulations of each set reach 918, 880 and 747 of
the 3,329 values of w; none of 832, 833, 2496 or 2497. E11 reaches 218, 218 and 198 values, the four boundary values
among them. E12 reaches all 3,329 (`measurements/coverage_compress.txt` and `coverage_compress_own.txt`).

- Of 24 ML-KEM faults written without sight of the vectors (injected into our own reference implementation), three
  (both Compress_1 thresholds shifted, and a Decompress without rounding) are detected by E11 and not by the public
  vectors. E12 detects two of the three: it does not detect the threshold shifted in one lane of 16 only.
- Four real defects are detected only by E11 and E12 among the collections compared (fault model,
  `measurements/mutants_mlkem_real.md`): the Decompress_5 mask and the two rounding constants of wolfSSL, and the
  libsodium rounding.

## Expected results

The ciphertext is an honest encapsulation; the secret vector stored in the key was changed so that w takes the set
values without changing any message bit. The key passes the checks of Section 7.3, so Algorithm 18 gives the K of the
encapsulation; a wrong rounding at any value gives the implicit-rejection value instead. FIPS 203 neither asks nor
forbids a check that the secret vector belongs to the stored encapsulation key. So every vector except the control is
**acceptable**: return K, or refuse the key. Returning any other value is the failure.

## How the vectors were made

Generator `generators/gen_e12_mlkem_decaps_every_w.py`, on `generators/mlkem_ref.py` and the construction of E11: the
first secret polynomial gets a polynomial δ added, with δ·u′[0] chosen so that each coefficient of w takes the wanted
value. Every coefficient stays below q; ek and its hash are untouched. The generator checks every vector with the
reference (Section 7.3 passes, w as set, decapsulation gives K) and that the 14 vectors together cover the 3,329
values. Standard library only; deterministic (SHAKE-256 of a fixed label).

    python3 generators/gen_e12_mlkem_decaps_every_w.py vectors/e12

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/harnesses`](../../cross-checks/harnesses/), [`cross-checks/mlkem-mldsa-local`](../../cross-checks/mlkem-mldsa-local/), [`cross-checks/libsodium`](../../cross-checks/libsodium/), [`cross-checks/wolfssl-x86-older`](../../cross-checks/wolfssl-x86-older/) and [`cross-checks/wolfssl-neon`](../../cross-checks/wolfssl-neon/).

The logs are from 8 December 2026. "AVX2 machine" is x86_64 with AVX2 and without AVX-512 (AMD Ryzen 5 5500U);
"AVX-512 machine" is x86_64 with AVX-512 (Intel Xeon Platinum 8573C). Other processors run under emulation. The test
programs know only valid and invalid, so every vector is written as valid. Their detail lines tell a refusal of the
key (`(error)`, or `(the library rejects it)` on 32-bit ARM), which is allowed, from another secret
(`(different result)`), which is the failure. A tcId below is that of the file; the logs of `harnesses` and
`libsodium` add 60000 to it.

On x86_64:

| Implementation | Machine | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e`; AWS-LC `784feabf5fe3`, also with AVX-512, AVX2 and AVX masked off; SymCrypt `286762b7730e`; liboqs 0.16.0 at `f822b059350a` (optimised and portable builds); CIRCL `31be93db4772`; libcrux 0.0.12 at `24330863b3d1` (auto, portable, AVX2); Bouncy Castle 1.87; OpenJDK 24.0.2, 25.0.5.1, 26.0.2.1 and 27.0.1.1 (default, `-Xint`, `-Xcomp`); pqcrypto 0.4.4 and cipherlib 0.7.2 (Dart); noqtis 0.2.2 and quick-mlkem768 0.1.1 (npm; the second, ML-KEM-768 only) | Both | Return K in all 15 vectors of each file |
| libsodium `stable` (`1da488cd0f92`) and `master` (`49110d93e038`), ML-KEM-768 only; leancrypto 1.9.1 (two builds); Nettle `10d33c60`, ML-KEM-768 and -1024 only; Zig 0.17.1 and 0.16.0; pqcrypto 1.0.0, keeper-mlkem 1.0.2, kyber-py 1.2.0, mlkem 0.2.0 and pykyber 2.0.0 (PyPI); cryptoxide 0.6.7, purecrypto 0.10.6 and macula 0.3.0 (Rust); gmsm v0.45.4 (assembly and `purego`) and kyber-k2so v1.1.1 (Go); CIRCL and libcrux `1d6a3ddd667d` (three modes) through the published test programs called directly; `@noble/post-quantum` 0.7.1; `mlkem` (npm) 3.0.0 | AVX2 | Return K in all 15 |
| KyberNET 1.0.3 (NuGet); SwiftKyber 3.5.0 | AVX-512 | Return K in all 15 |
| OpenSSL `354f1cf64842`, also with AVX-512, AVX2 and AVX masked off | Both | Refuses the key in the 14 acceptable vectors of each file (`(error)`); returns K for the control; never returns another secret |
| libsodium 1.0.22, ML-KEM-768 only | AVX2 | Another secret in 1 of 15: tcId 8, the vector that contains w = 2497 |
| BoringSSL `12cb59022ae9`; Go `crypto/mlkem` go1.27.3; RustCrypto `ml-kem` 0.3.4 at `b26db85a9b44` | Both | No public interface for an expanded decapsulation key: E12 not run |
| strongSwan 6.1.0; Go `crypto/mlkem` go1.27.4 and RustCrypto `ml-kem` through the published test programs called directly | AVX2 | No public interface: E12 not run |
| pqcrypto_compat v0.3.4 (PHP) | AVX-512 | No public interface: E12 not run |

On the AVX2 machine the .NET, Swift and PHP packages did not run (no .NET SDK, the Swift toolchain did not start, no
PHP). These results are in `cross-checks/harnesses/logs/` (`major-libraries.log`, `c-libraries.log`, `zig-std.log`,
`python.log`, `rust-go.log`, `small-packages.log`, `openjdk.log`), in `cross-checks/harnesses/logs-avx512/`
(`major-libraries.log`, `small-packages.log`, `openjdk.log`), in `cross-checks/libsodium/logs/run_libsodium.log` and in
`cross-checks/mlkem-mldsa-local/logs/run_mlkem_mldsa_local.log`.

Released wolfSSL, built with `--enable-intelasm` and run on both machines (same result on every vector), and built for
ARM64 with its NEON assembly and run under emulation (`qemu-aarch64 -cpu max`, set in `run_wolfssl_neon.sh`). Vectors that give another secret:

| Version (commit) | Target | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|---|
| 5.8.0 (`b077c81eb635`), 5.8.2 (`decea12e2238`), 5.8.4 (`59f4fa568615`), 5.9.0 (`922d04b3568c`), 5.9.1 (`1d363f3adceb`) | x86_64, both machines | 3 of 15: tcId 2, 14 and 15 | 2 of 15: tcId 2 and 14 | 3 of 15: tcId 2, 8 and 14 |
| 5.9.2 (`ac01707f552c`) | x86_64, both machines | 3 of 15: tcId 2, 14 and 15 | 2 of 15: tcId 2 and 14 | 2 of 15: tcId 2 and 14 |
| 5.9.4 (`3c5eead44904`) | x86_64, both machines | None | None | None |
| 5.9.1 (`1d363f3adceb`), 5.9.2 (`ac01707f552c`) | aarch64 with NEON, emulated | 2 of 15: tcId 2 and 15 | 3 of 15: tcId 2, 14 and 15 | 2 of 15: tcId 2 and 14 |
| 5.9.4 (`3c5eead44904`) | aarch64 with NEON, emulated | None | None | None |

No wolfSSL release refused a key. In the three NEON builds the log counts 8 `mlkem_*_neon` symbols and shows
`mlkem_to_msg_neon` running. These results are in `cross-checks/wolfssl-x86-older/logs/` (one log per machine)
and `cross-checks/wolfssl-neon/logs/run_wolfssl_neon.log`.

Other implementations under emulation:

| Implementation | Target | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e` (nine builds); mlkem-native `ba17fd668ccc`, liboqs 0.16.0 at `f822b059350a` and pq-crystals kyber/ref `3edd5af59919` (with and without NEON); CIRCL `31be93db4772` | 32-bit ARM, AVX2 machine | Return K in all 15 |
| OpenSSL `354f1cf64842` (with and without assembly) | 32-bit ARM, AVX2 machine | Refuses the key in the 14 acceptable vectors of each file (`(the library rejects it)`); never returns another secret |
| liboqs 0.12.0, 0.13.0, 0.14.0, 0.15.0 and 0.16.0 (`5a1a854b0dc9`) | aarch64, riscv64 and s390x, both machines | Return K in all 15 |
| AWS-LC `784feabf5fe3`; libcrux `24330863b3d1` (auto, portable, NEON) | aarch64, both machines | Return K in all 15 |
| gmsm v0.45.4 (assembly and `purego`; on ppc64le the assembly with `-cpu power10` and `-cpu power9`, `purego` with `-cpu power8`) | arm64, riscv64, ppc64le, loong64 and s390x, both machines | Return K in all 15 |
| leancrypto 1.9.1 | aarch64 and riscv64, both machines | Return K in all 15 |
| Zig 0.17.1 | aarch64, riscv64 and s390x, both machines | Return K in all 15 |
| OpenSSL `354f1cf64842` | aarch64, both machines | No invalid key accepted. The expanded-key line of each set (E2c, E11 and E12 together) counts 40 failures; the log has no detail lines |
| BoringSSL `12cb59022ae9`; RustCrypto `ml-kem` 0.3.4 | aarch64, both machines | No public interface: E12 not run |
| Go `crypto/mlkem` go1.27.4 | 32-bit ARM, AVX2 machine | No public interface: E12 not run |

The assembly build of gmsm v0.45.4 on ppc64le with `-cpu power8` stops with an illegal instruction (SIGILL) before
any result, on both machines (`other-architectures.log`; pqc-field-notes, `2026-own-implementations`).

These results are in `arm32.log` (AVX2 machine only) and in `processor-paths.log` and `other-architectures.log`, in
both `cross-checks/harnesses/logs/` and `cross-checks/harnesses/logs-avx512/`.

Earlier runs on earlier versions of these files, whose logs are not in this repository, are not counted here.

## Defects these vectors detect in released software

All four are the projects' own defects, fixed by them.
- wolfSSL pull request 11472, AVX2 and AVX-512, before 5.9.4: `mlkem_to_msg` uses −831 instead of −832, so w = 833
  and w = 2496 give bit 0. Fixed in 5.9.4. Run on both machines: 5.8.0 to 5.9.2 give another secret, 5.9.4
  does not.
- wolfSSL pull request 11472, NEON, before 5.9.4: `mlkem_to_msg_neon` has lower limit 883 instead of 833, so w from
  833 to 882 gives bit 0. Fixed in 5.9.4. Checked only under emulation: 5.9.1 and 5.9.2 give another secret, 5.9.4
  does not.
- wolfSSL pull request 10430, AVX2: the `Decompress_5` mask is `0x00fb` instead of `0x00f8`, so bits 2 and 3 of
  coefficient 6 leak into coefficient 7 of each 8 of v (ML-KEM-1024). Fixed in 5.9.2. In ML-KEM-1024, 5.8.0 to 5.9.1
  give another secret for tcId 8, and 5.9.2 does not.
- libsodium 1.0.22, the first release with ML-KEM: `poly_tomsg` gives 1 instead of 0 for w = 2497. We found it with
  the E11 vectors on 4 December 2026 and did not report it; the maintainer fixed it on 5 December 2026
  (commit `769cda104fd5`), and we do not know how it was found. 1.0.22 still has it: in E12 it gives another secret
  in one vector of 15 in ML-KEM-768, the one that contains w = 2497; the builds with the fix, in none.

## Limits

- Every target other than x86_64 was run under emulation.
- One key and one ciphertext per set: every value of w appears, but not every value at every position.
- OpenSSL refuses these keys, so its rounding is not exercised.
