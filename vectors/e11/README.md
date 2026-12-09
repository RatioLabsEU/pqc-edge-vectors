# ML-KEM decapsulation: the rounding boundaries of the message

In decapsulation, FIPS 203, Algorithm 15 computes w (line 6) and takes the message bits as Compress_1(w) (line 7):
1 for 833 ≤ w ≤ 2496, 0 otherwise. With an honest key pair w stays near 0 or 1665, and a wrong constant at 832/833 or
2496/2497 is never seen. Here one coefficient of w, or all of them, is exactly on a boundary, with a key that passes
Section 7.3 (Wycheproof schema `mlkem_semi_expanded_decaps_test_schema.json`).

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mlkem_512_semi_expanded_decaps_rounding_test.json` | 27 | 1 | 0 | 26 |
| `mlkem_768_semi_expanded_decaps_rounding_test.json` | 27 | 1 | 0 | 26 |
| `mlkem_1024_semi_expanded_decaps_rounding_test.json` | 27 | 1 | 0 | 26 |
| Total | 81 | 3 | 0 | 78 |

| Vectors per file | Content |
|---|---|
| 1 | Control: the honest key and a ciphertext made for it (valid) |
| 24 | w = 833, 882, 883 or 2496 (bit 1), or 832 or 2497 (bit 0), each at four places: the first coefficient with that message bit, a coefficient in lane 7 of 8, one in lane 15 of 16, the last coefficient with that bit. In ML-KEM-1024 the lane-7 coefficient also has bits 2 and 3 of the previous coefficient of c2 set, which a faulty Decompress_5 mask needs |
| 1 | Every coefficient on the boundary near q/4 (833 where the bit is 1, 832 where it is 0) |
| 1 | Every coefficient on the boundary near 3q/4 (2496 or 2497) |

## What the public vectors already cover, and what these add

In the Wycheproof files (commit `c0cfeee06548`), the 132 accepted decapsulations of each set reach 918, 880 and 747 of
the 3,329 values of w, none of 832, 833, 2496 or 2497; w never goes further than 266, 277 and 234 from 0 or q/2.
Measured by injecting faults into our own reference implementation:

- Three real wolfSSL defects (below) escaped Wycheproof, E2c and E3; E11 detects all three (a regression result: E11
  was written after them).
- Of 24 ML-KEM faults written without sight of the vectors, three (both Compress_1 thresholds shifted, and a
  Decompress without rounding) are detected by E11 and not by the public vectors; E12 detects two of the three.

## Expected results

The ciphertext is an honest encapsulation; the secret vector stored in the key was changed. The key passes the checks
of Section 7.3 (ciphertext type, key type, hash), so Algorithm 18 gives the same message bits, the same re-encryption
and the K of the encapsulation; a wrong rounding gives the implicit-rejection value. FIPS 203 neither asks nor forbids
a check that the secret vector belongs to the stored encapsulation key. So every vector except the control is
**acceptable**: return K, or refuse the key. Returning any other value is the failure.

## How the vectors were made

Generator `generators/gen_e11_mlkem_decaps_rounding.py`, on `generators/mlkem_ref.py` (checked against Wycheproof by
`generators/selftest_mlkem.py`). The first secret polynomial gets a polynomial δ added, with δ·u′[0] zero except at the
chosen coefficients, where it moves w to the target without changing the message bit. Every coefficient stays below
q; ek and its hash are untouched. The generator checks that each key passes Section 7.3, that w takes the targets and
that decapsulation gives K. Standard library only; deterministic (SHAKE-256 of a fixed label).

    python3 generators/gen_e11_mlkem_decaps_rounding.py vectors/e11

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/harnesses`](../../cross-checks/harnesses/), [`cross-checks/mlkem-mldsa-local`](../../cross-checks/mlkem-mldsa-local/), [`cross-checks/libsodium`](../../cross-checks/libsodium/), [`cross-checks/wolfssl-x86-older`](../../cross-checks/wolfssl-x86-older/) and [`cross-checks/wolfssl-neon`](../../cross-checks/wolfssl-neon/).

The logs are from 8 December 2026. "AVX2 machine" is x86_64 with AVX2 and without AVX-512 (AMD Ryzen 5 5500U);
"AVX-512 machine" is x86_64 with AVX-512 (Intel Xeon Platinum 8573C). Other processors run under emulation. The test
programs know only valid and invalid, so every vector is written as valid. Their detail lines tell a refusal of the
key (`(error)`, or `(the library rejects it)` on 32-bit ARM), which is allowed, from another secret
(`(different result)`), which is the failure. A tcId below is that of the file; the logs of `harnesses` and
`libsodium` add 30000 to it.

On x86_64:

| Implementation | Machine | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e`; AWS-LC `784feabf5fe3`, also with AVX-512, AVX2 and AVX masked off; SymCrypt `286762b7730e`; liboqs 0.16.0 at `f822b059350a` (optimised and portable builds); CIRCL `31be93db4772`; libcrux 0.0.12 at `24330863b3d1` (auto, portable, AVX2); Bouncy Castle 1.87; OpenJDK 24.0.2, 25.0.5.1, 26.0.2.1 and 27.0.1.1 (default, `-Xint`, `-Xcomp`); pqcrypto 0.4.4 and cipherlib 0.7.2 (Dart); noqtis 0.2.2 and quick-mlkem768 0.1.1 (npm; the second, ML-KEM-768 only) | Both | Return K in all 27 vectors of each file |
| libsodium `stable` (`1da488cd0f92`) and `master` (`49110d93e038`), ML-KEM-768 only; leancrypto 1.9.1 (two builds); Nettle `10d33c60`, ML-KEM-768 and -1024 only; Zig 0.17.1 and 0.16.0; pqcrypto 1.0.0, keeper-mlkem 1.0.2, kyber-py 1.2.0, mlkem 0.2.0 and pykyber 2.0.0 (PyPI); cryptoxide 0.6.7, purecrypto 0.10.6 and macula 0.3.0 (Rust); gmsm v0.45.4 (assembly and `purego`) and kyber-k2so v1.1.1 (Go); CIRCL and libcrux `1d6a3ddd667d` (three modes) through the published test programs called directly; `@noble/post-quantum` 0.7.1; `mlkem` (npm) 3.0.0 | AVX2 | Return K in all 27 |
| KyberNET 1.0.3 (NuGet); SwiftKyber 3.5.0 | AVX-512 | Return K in all 27 |
| OpenSSL `354f1cf64842`, also with AVX-512, AVX2 and AVX masked off | Both | Refuses the key in the 26 acceptable vectors of each file (`(error)`); returns K for the control; never returns another secret |
| libsodium 1.0.22, ML-KEM-768 only | AVX2 | Another secret in 5 of 27: tcId 22 to 25 and 27, all with w = 2497 |
| BoringSSL `12cb59022ae9`; Go `crypto/mlkem` go1.27.3; RustCrypto `ml-kem` 0.3.4 at `b26db85a9b44` | Both | No public interface for an expanded decapsulation key: E11 not run |
| strongSwan 6.1.0; Go `crypto/mlkem` go1.27.4 and RustCrypto `ml-kem` through the published test programs called directly | AVX2 | No public interface: E11 not run |
| pqcrypto_compat v0.3.4 (PHP) | AVX-512 | No public interface: E11 not run |

On the AVX2 machine the .NET, Swift and PHP packages did not run (no .NET SDK, the Swift toolchain did not start, no
PHP). These results are in `cross-checks/harnesses/logs/` (`major-libraries.log`, `c-libraries.log`, `zig-std.log`,
`python.log`, `rust-go.log`, `small-packages.log`, `openjdk.log`), in `cross-checks/harnesses/logs-avx512/`
(`major-libraries.log`, `small-packages.log`, `openjdk.log`), in `cross-checks/libsodium/logs/run_libsodium.log` and in
`cross-checks/mlkem-mldsa-local/logs/run_mlkem_mldsa_local.log`.

Released wolfSSL, built with `--enable-intelasm` and run on both machines (same result on every vector), and built for
ARM64 with its NEON assembly and run under emulation (`qemu-aarch64 -cpu max`, set in `run_wolfssl_neon.sh`). Vectors that give another secret:

| Version (commit) | Target | ML-KEM-512 and -768 | ML-KEM-1024 |
|---|---|---|---|
| 5.8.0 (`b077c81eb635`), 5.8.2 (`decea12e2238`), 5.8.4 (`59f4fa568615`), 5.9.0 (`922d04b3568c`), 5.9.1 (`1d363f3adceb`) | x86_64, both machines | 10 of 27: tcId 2 to 5 (w = 833), 14 to 17 (w = 2496), 26 and 27 (every coefficient on a boundary) | 9 of 27: tcId 2 (w = 833), 14 to 17 (w = 2496), 19 and 20 (w = 832 at coefficients 135 and 47), 26 and 27 |
| 5.9.2 (`ac01707f552c`) | x86_64, both machines | The same 10 | 10 of 27: tcId 2 to 5, 14 to 17, 26 and 27 |
| 5.9.4 (`3c5eead44904`) | x86_64, both machines | None | None |
| 5.9.1 (`1d363f3adceb`), 5.9.2 (`ac01707f552c`) | aarch64 with NEON, emulated | 9 of 27: tcId 2 to 5 (w = 833), 6 to 9 (w = 882), 26 | The same 9 |
| 5.9.4 (`3c5eead44904`) | aarch64 with NEON, emulated | None | None |

No wolfSSL release refused a key. In the three NEON builds the log counts 8 `mlkem_*_neon` symbols and shows
`mlkem_to_msg_neon` running. These results are in `cross-checks/wolfssl-x86-older/logs/` (one log per machine)
and `cross-checks/wolfssl-neon/logs/run_wolfssl_neon.log`.

Other implementations under emulation:

| Implementation | Target | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e` (nine builds); mlkem-native `ba17fd668ccc`, liboqs 0.16.0 at `f822b059350a` and pq-crystals kyber/ref `3edd5af59919` (with and without NEON); CIRCL `31be93db4772` | 32-bit ARM, AVX2 machine | Return K in all 27 |
| OpenSSL `354f1cf64842` (with and without assembly) | 32-bit ARM, AVX2 machine | Refuses the key in the 26 acceptable vectors of each file (`(the library rejects it)`); never returns another secret |
| liboqs 0.12.0, 0.13.0, 0.14.0, 0.15.0 and 0.16.0 (`5a1a854b0dc9`) | aarch64, riscv64 and s390x, both machines | Return K in all 27 |
| AWS-LC `784feabf5fe3`; libcrux `24330863b3d1` (auto, portable, NEON) | aarch64, both machines | Return K in all 27 |
| gmsm v0.45.4 (assembly and `purego`; on ppc64le the assembly with `-cpu power10` and `-cpu power9`, `purego` with `-cpu power8`) | arm64, riscv64, ppc64le, loong64 and s390x, both machines | Return K in all 27 |
| leancrypto 1.9.1 | aarch64 and riscv64, both machines | Return K in all 27 |
| Zig 0.17.1 | aarch64, riscv64 and s390x, both machines | Return K in all 27 |
| OpenSSL `354f1cf64842` | aarch64, both machines | No invalid key accepted. The expanded-key line of each set (E2c, E11 and E12 together) counts 40 failures; the log has no detail lines |
| BoringSSL `12cb59022ae9`; RustCrypto `ml-kem` 0.3.4 | aarch64, both machines | No public interface: E11 not run |
| Go `crypto/mlkem` go1.27.4 | 32-bit ARM, AVX2 machine | No public interface: E11 not run |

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
  give another secret for tcId 19 and 20 (w = 832 at coefficients 135 and 47), and 5.9.2 does not.
- libsodium 1.0.22, the first release with ML-KEM: `poly_tomsg` gives 1 instead of 0 for w = 2497. We found it with
  these vectors on 4 December 2026 and did not report it; the maintainer fixed it on 5 December 2026
  (commit `769cda104fd5`), and we do not know how it was found. 1.0.22 still has it: it gives another
  secret in 5 vectors of E11 and 1 of E12, all in ML-KEM-768, the only set libsodium has; builds with the fix, in none.

## Limits

- OpenSSL refuses these keys, so its rounding is not exercised. BoringSSL, Go `crypto/mlkem` and RustCrypto `ml-kem`
  have no public interface for an expanded key.
- Only six chosen values of w are placed (833, 882, 883, 2496, 832 and 2497); E12 covers all 3,329.
