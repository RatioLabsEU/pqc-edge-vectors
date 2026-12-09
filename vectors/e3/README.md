# ML-KEM encapsulation: the modulus check with a few out-of-range coefficients

These vectors test the modulus check of FIPS 203, Section 7.2: an encapsulation key ek whose
ByteEncode12(ByteDecode12(ek)) differs from ek must be rejected. Most invalid keys differ from a valid base key in one
coefficient, or a few, set to 3329 (q) or more, at positions chosen to reach the edges of the blocks that a vectorised
or unrolled check works on. Wycheproof schema `mlkem_encaps_test_schema.json`; one base key per parameter set.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mlkem_512_encaps_sparse_modulus_test.json` | 129 | 1 | 128 | 0 |
| `mlkem_768_encaps_sparse_modulus_test.json` | 181 | 1 | 180 | 0 |
| `mlkem_1024_encaps_sparse_modulus_test.json` | 233 | 1 | 232 | 0 |
| Total | 543 | 3 | 540 | 0 |

| Block | Vectors (512 / 768 / 1024; k = 2 / 3 / 4 polynomials) | Content |
|---|---|---|
| Control | 1 | The base key, valid, with m, the ciphertext and the shared secret |
| A | 66 / 99 / 132 | One coefficient equal to q, at 33 positions of each polynomial: 0 to 4, 7 to 9, 15 to 17, 31 to 33, 63 to 65, 127 to 129, 191, 192, 223, 224, 239, 240, 247, 248, 251 to 255 (the ends, and both sides of power-of-two block edges) |
| B | 15 | One coefficient with another value, 3330, 0xE00, 0xF00, 4094 or 4095, at coefficient 1 of polynomial 0, 128 of polynomial ⌊k/2⌋ and 254 of polynomial k − 1. 0xE00 and 0xF00 have a low byte below that of q, which a byte-by-byte comparison in the wrong order accepts |
| C | 7 / 10 / 13 | Aliases of the base key: one coefficient c replaced by c + q (three per polynomial), and one key with every coefficient below 4096 − q replaced. Reduced modulo q, each is the base key |
| D | 4 | Several at once: coefficients 2 and 3 (they share a byte); coefficient 100 of every polynomial; every coefficient q; every coefficient 4095 |
| E | 4 | Coefficients 100 and 101 of polynomial 0, which share a byte: one is q, the other q − 1 or 0, in both orders |
| F | 32 / 48 / 64 | Diagonal: in every polynomial and every block of 16 coefficients, one coefficient equal to q, in a lane that changes from block to block |

## What the public vectors already cover, and what these add

Wycheproof has two groups for this check: `CCTV/modulus`, with a single bad coefficient, always the first or the last
of a polynomial, value q or 4095; and "Public key not reduced", 100 keys per set, each with roughly a hundred or more
bad coefficients. Neither has the sparse case away from the ends. Measured by injecting faults into our reference:

- A modulus check done byte by byte, or one that skips a register, a lane or two single positions, is detected by E3
  and not by Wycheproof. Lanes 5, 6 and 10 of 16 were reached only by chance before block F was added.
- The documented real defects that E3 detects remove the whole check; any bad coefficient detects them, and so does
  Wycheproof. No documented real defect needs the positions or values of E3.
- Of 24 ML-KEM faults written without sight of the vectors, none is detected only through E3.

## Expected results

- **invalid** (flag `ModulusOverflow`): some coefficient is 3329 or more, so the modulus check of Section 7.2 fails and
  encapsulation must refuse the key. In these vectors `c` and `K` are empty.
- **valid**: the control. With the `m` given, ML-KEM.Encaps_internal (Algorithm 17) gives the `c` and `K` of the file.
- Block C: an implementation that reduces modulo q instead of rejecting returns the `c` and `K` of the control.

## How the vectors were made

Generator `generators/gen_e3_mlkem_encaps.py`, on the pure-Python reference `generators/mlkem_ref.py`. Standard library
only; deterministic (every byte comes from SHAKE-256 of a fixed label). The generator checks that every invalid key has
the right length and fails the modulus check of the reference. `generators/selftest_mlkem.py` checks the reference
against the public Wycheproof vectors; without injected faults it gives no discrepancy on the 1,725 public ML-KEM vectors.

    python3 generators/gen_e3_mlkem_encaps.py vectors/e3

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/harnesses`](../../cross-checks/harnesses/), [`cross-checks/mlkem-mldsa-local`](../../cross-checks/mlkem-mldsa-local/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

The logs are from 8 December 2026. "AVX2 machine" is x86_64 with AVX2 and without AVX-512 (AMD Ryzen 5 5500U);
"AVX-512 machine" is x86_64 with AVX-512 (Intel Xeon Platinum 8573C). Other processors run under emulation. "Agree"
means that every invalid key of the file is rejected and the control does not fail.

On x86_64:

| Implementation | Machine | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e`; OpenSSL `354f1cf64842` and AWS-LC `784feabf5fe3`, also with AVX-512, AVX2 and AVX masked off; SymCrypt `286762b7730e`; liboqs 0.16.0 at `f822b059350a` (optimised and portable builds); CIRCL `31be93db4772`; libcrux 0.0.12 at `24330863b3d1` (auto, portable, AVX2); RustCrypto `ml-kem` 0.3.4 at `b26db85a9b44`; Bouncy Castle 1.87; OpenJDK 24.0.2, 25.0.5.1, 26.0.2.1 and 27.0.1.1 (default, `-Xint`, `-Xcomp`); pqcrypto 0.4.4 and cipherlib 0.7.2 (Dart); noqtis 0.2.2 (npm); quick-mlkem768 0.1.1 (npm, ML-KEM-768 only) | Both | Agree |
| BoringSSL `12cb59022ae9`, also with the three masks; Go `crypto/mlkem` go1.27.3 | Both | Agree on ML-KEM-768 and -1024; ML-KEM-512 not run (BoringSSL: no interface; the Go package has no ML-KEM-512) |
| libsodium 1.0.22 and its `stable` (`1da488cd0f92`) and `master` (`49110d93e038`) branches, ML-KEM-768 only; leancrypto 1.9.1 (two builds); strongSwan 6.1.0; Zig 0.17.1 and 0.16.0; pqcrypto 1.0.0, kyber-py 1.2.0, mlkem 0.2.0 and pykyber 2.0.0 (PyPI); cryptoxide 0.6.7, purecrypto 0.10.6 and macula 0.3.0 (Rust); gmsm v0.45.4 (assembly and `purego`) and kyber-k2so v1.1.1 (Go); CIRCL, libcrux `1d6a3ddd667d` (three modes) and RustCrypto `ml-kem` through the published test programs called directly; `@noble/post-quantum` 0.7.1; `mlkem` (npm) 3.0.0; OpenSSL 3.5.9 through `node:crypto` (Node v26.14.0) | AVX2 | Agree |
| Go `crypto/mlkem` go1.27.4 through the published test programs | AVX2 | Agree on ML-KEM-768 and -1024; ML-KEM-512 not run (the Go package has no ML-KEM-512) |
| KyberNET 1.0.3 (NuGet); pqcrypto_compat v0.3.4 (PHP) | AVX-512 | Agree |
| SwiftKyber 3.5.0 | AVX-512 | Accepts the control and rejects every invalid key; its program checks key acceptance only |

On the AVX2 machine the .NET, Swift and PHP packages did not run (no .NET SDK, the Swift toolchain did not start, no
PHP). These results are in `cross-checks/harnesses/logs/` (`major-libraries.log`, `c-libraries.log`, `zig-std.log`,
`python.log`, `rust-go.log`, `small-packages.log`, `openjdk.log`), in `cross-checks/harnesses/logs-avx512/`
(`major-libraries.log`, `small-packages.log`, `openjdk.log`), in `cross-checks/libsodium/logs/run_libsodium.log` and in
`cross-checks/mlkem-mldsa-local/logs/run_mlkem_mldsa_local.log`.

Under emulation:

| Implementation | Target | Result |
|---|---|---|
| wolfSSL `f10bbcc7a15e` (nine builds); mlkem-native `ba17fd668ccc`, liboqs 0.16.0 at `f822b059350a` and OpenSSL `354f1cf64842` (two builds each); CIRCL `31be93db4772` | 32-bit ARM, AVX2 machine | Agree |
| Go `crypto/mlkem` go1.27.4 | 32-bit ARM, AVX2 machine | Agree on ML-KEM-768 and -1024; ML-KEM-512 not run |
| liboqs 0.15.0 and 0.16.0 (`5a1a854b0dc9`) | aarch64, riscv64 and s390x, both machines | Agree |
| liboqs 0.13.0 and 0.14.0 | aarch64, riscv64 and s390x, both machines | Accept the control and reject every invalid key; for these versions the program checks key acceptance only |
| OpenSSL `354f1cf64842`; AWS-LC `784feabf5fe3`; libcrux `24330863b3d1` (auto, portable, NEON); RustCrypto `ml-kem` 0.3.4 | aarch64, both machines | Agree |
| BoringSSL `12cb59022ae9` | aarch64, both machines | Agree on ML-KEM-768 and -1024; ML-KEM-512 not run (no interface) |
| gmsm v0.45.4 (assembly and `purego`) | arm64, riscv64, ppc64le, loong64 and s390x, both machines | Agree |
| leancrypto 1.9.1 | aarch64 and riscv64, both machines | Agree |
| Zig 0.17.1 | aarch64, riscv64 and s390x, both machines | Agree |

These results are in `arm32.log` (AVX2 machine only) and in `processor-paths.log` and `other-architectures.log`, in
both `cross-checks/harnesses/logs/` and `cross-checks/harnesses/logs-avx512/`.

Implementations that accept every invalid key of the file: they do not perform the modulus check (FIPS 203, Section
7.2), or their check cannot fail. Each is described in a note of pqc-field-notes:

| Implementation | Where | Invalid keys accepted | Note |
|---|---|---|---|
| keeper-mlkem 1.0.2 (PyPI, with CPython 3.13.18) | AVX2 machine | 128, 180 and 232 | [`2026-own-implementations`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| Nettle, development branch `10d33c60`, ML-KEM-768 and -1024 only | AVX2 machine | 180 and 232 | [`2026-own-implementations`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| liboqs 0.12.0 (`f4b96220e4bd`) | aarch64, riscv64 and s390x under emulation, both machines | 128, 180 and 232 | [`2026-mlkem-input-validation`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mlkem-input-validation) |
| pq-crystals kyber/ref `3edd5af59919` | 32-bit ARM under emulation (with and without NEON) and x86_64, AVX2 machine | 128, 180 and 232 | [`2026-arm32`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-arm32) |

These results are in `python.log`, `c-libraries.log`, `processor-paths.log` and `arm32.log` of
`cross-checks/harnesses/`. The assembly build of gmsm v0.45.4 on ppc64le with `-cpu power8` stops with an illegal
instruction and runs no vector (`other-architectures.log`; pqc-field-notes, `2026-own-implementations`).

Earlier runs on earlier versions of these files, whose logs are not in this repository, are not counted here.

## Defects these vectors detect in released software

Run with E3: the implementations of the table above that accept every invalid key. They are defects or deviations
already described in the notes that the table names; the public vectors detect them too.

In the fault model (not run against the affected package), E3 detects RUSTSEC-2026-0585, `pqcrypto-mlkem` 0.1.1 and
earlier, which has no modulus check at all; the public vectors detect it too.

## Limits

- A check that skips one single interior position other than those of blocks A and F passes. Three such faults are
  detected by no collection; one vector per position would take 2,304 vectors over the three sets.
- Only the modulus check; the length check of Section 7.2 is not in E3.
- Older releases were run for liboqs (0.12.0 to 0.15.0, under emulation), Zig (0.16.0) and OpenJDK (24 to 26).
- Apart from the 24 written blind, the injected faults were chosen by the authors of these vectors. The counts above
  are a regression measure, not proof that nothing is missing.
