# ML-KEM and ML-DSA families through the test programs of pqc-field-notes

The ML-KEM families (E2c, E3, E11, E12) and the ML-DSA families (E4, E10, E13) are run through the test programs
published in [RatioLabsEU/pqc-field-notes](https://github.com/RatioLabsEU/pqc-field-notes), directory `tests/`, at
commit `5b0fb83`, without changing them. Those programs were written to run the public Wycheproof vectors. They read
them from `$WORK/wycheproof/testvectors_v1` and do not clone Wycheproof if that directory is already a git
repository. `run_harness.sh` puts there a directory written by `overlay.py`: our files, under the names the programs
expect.

## Files

| File | What it does |
|---|---|
| `overlay.py` | Writes the directory shaped like Wycheproof's `testvectors_v1` from `vectors/`. Python 3, standard library only |
| `run_harness.sh` | Clones pqc-field-notes at the pinned commit into `$WORK`, writes the overlay and runs one test program |
| `run_all.sh` | Runs `run_harness.sh` for several test programs, one after another |
| `summarize.sh` | Prints, from one or more logs, the implementations and every line with a count other than zero |
| `logs/` | The logs of our run (see below) |

What `overlay.py` writes:

| File | Families | tcId offset |
|---|---|---|
| `mlkem_<P>_encaps_test.json` | E3 | 0 |
| `mlkem_<P>_semi_expanded_decaps_test.json` | E2c, E11, E12 | 20000, 30000, 60000 |
| `mldsa_<P>_verify_test.json` | E4, E10, E13 | 40000, 50000, 70000 |

It writes no `mlkem_<P>_test.json` (decapsulation from a seed): no family here is of that kind, and the programs skip
the file when it is missing, so every "seed" count is 0. The comment of each vector starts with its family. The
programs only know valid and invalid, so the acceptable vectors of E11 and E12 are written as valid, and their comment
starts with `E11-ACCEPTABLE` or `E12-ACCEPTABLE`.

## Usage

```
bash run_harness.sh <test program> [arguments of its run.sh]     # e.g. bash run_harness.sh python
bash run_all.sh [<test program>[:arg:arg...] ...]                # no arguments: the eleven listed below
bash summarize.sh "$WORK"/harnesses/logs/*.log
```

`WORK` defaults to `${TMPDIR:-/tmp}/pqc-edge-vectors-work`. Everything is cloned, downloaded and built under
`$WORK/harnesses/work-<test program>`; the logs go to `$WORK/harnesses/logs/<test program>.log`, with paths relative
to `$WORK`. `REBUILD_VECTORS=1` writes the vectors again without rebuilding the libraries.

## Test programs that read these files

| Test program | What it runs (see its README in pqc-field-notes) | Log, AVX2 machine | Log, AVX-512 machine |
|---|---|---|---|
| `python` | PyPI packages: pqcrypto, keeper-mlkem, dilithium-py, kyber-py, mlkem, pykyber | yes | |
| `zig-std` | The Zig standard library, Zig 0.17.1 and 0.16.0 | yes | |
| `c-libraries` | libsodium 1.0.22, leancrypto 1.9.1, the ML-DSA verifier of the Linux kernel, strongSwan 6.1.0, Nettle | yes | |
| `rust-go` | Rust crates (cryptoxide, purecrypto, macula) and Go modules (gmsm, kyber-k2so, tink-go) | yes | |
| `arm32` | 32-bit ARM under emulation: wolfSSL in nine variants, mlkem-native, mldsa-native, pq-crystals, liboqs, OpenSSL, Go and CIRCL | yes | |
| `mldsa-avx2-verifier` | liboqs 0.12.0 to 0.16.0 (AVX2 and portable builds) and PQClean | yes | yes |
| `major-libraries` | wolfSSL, OpenSSL, BoringSSL, AWS-LC, SymCrypt, liboqs, PQClean, Botan, Go, CIRCL, Bouncy Castle, RustCrypto and libcrux; OpenSSL, AWS-LC and BoringSSL also with AVX-512, AVX2 and AVX masked off | yes | yes |
| `small-packages` | Dart, NuGet, npm, Swift and PHP packages | yes, in part | yes |
| `openjdk` | OpenJDK 24 to 27 (`openjdk:24:25:26:27` in `run_all.sh`): default, interpreter only, everything compiled | yes | yes |
| `processor-paths` | ARM64, RISC-V and s390x under emulation: liboqs 0.12.0 to 0.16.0, PQClean, the Rust libraries, OpenSSL, AWS-LC and BoringSSL | yes | yes |
| `other-architectures` | gmsm, leancrypto and the Zig standard library on arm64, riscv64, ppc64le, loong64 and s390x under emulation | yes | yes |

The logs of the machine with AVX2 and without AVX-512 (AMD Ryzen 5 5500U) are in [`logs/`](logs/); those of the
machine with AVX-512 (Intel Xeon Platinum 8573C) are in [`logs-avx512/`](logs-avx512/). All are from 8 December 2026.
The first line of each log gives the machine. On the first machine `small-packages` ran only the Dart and npm
packages: it had no .NET SDK and no PHP, and the Swift toolchain did not start (the log says so).

## Requirements

`git`, `python3` and `tar`, plus what each test program needs; the header of each `run.sh` in pqc-field-notes lists
it. Among them: Python 3 with `venv`, and a CPython 3.13 for keeper-mlkem (its 1.0.2 only has wheels up to that
version; `PYTHON313=/path/to/python3.13 bash run_harness.sh python` if it is not on the PATH); `curl`; `gcc` with
AddressSanitizer, `g++`, `make`, `autoconf`, `automake`, `libtool`, `m4`, `libgmp-dev`, `pkg-config`, `cmake`,
`perl`; Rust (`cargo`, edition 2024) and Go 1.27 or later; a JDK; Node.js and npm; the .NET SDK and PHP with
Composer for those parts of `small-packages`; `qemu-user` and the cross compilers for the emulated targets.

## Time

Building from nothing. First machine: 10 cores, Linux under WSL2. Second machine: 2 cores. The times are those between the first line
and the last line of each log; during the first six on the first machine, other builds were running.

| Test program | First machine | Second machine |
|---|---|---|
| `python` | 1 minute | |
| `zig-std` | 3 minutes | |
| `c-libraries` | 16 minutes | |
| `rust-go` | 5 minutes | |
| `arm32` | 27 minutes (nine cross builds of wolfSSL and two of OpenSSL) | |
| `mldsa-avx2-verifier` | 45 minutes (ten builds of liboqs and PQClean) | 27 minutes |
| `major-libraries` | 9 minutes | 14 minutes |
| `small-packages` | 1 minute | 3 minutes |
| `openjdk` | 5 minutes | 4 minutes |
| `processor-paths` | 19 minutes | 23 minutes |
| `other-architectures` | 18 minutes | 19 minutes |

With the libraries already built (a second run, or `REBUILD_VECTORS=1`), a run is much shorter; we have no log of one.

## How to read the logs

- The first lines give the counts that `overlay.py` wrote. The line `Wycheproof 65ca494727a5` that most programs
  print is the commit pinned in their code; the files they read are ours. `arm32` prints the commit of the overlay
  directory instead (`run_harness.sh` commits it with a fixed date, so the same vectors give the same commit).
- ML-KEM lines: `seed: 0 vectors` (no such family), `encaps` (E3), `expanded dk` (E2c, E11 and E12), each with
  `INVALID ACCEPTED` and `valid fails`. Detail lines are grouped by comment; the first number is how many times the
  line appears (usually once per parameter set).
- `INVALID ACCEPTED ... E2c ...`: the implementation does not check the hash stored in the expanded key (FIPS 203,
  Section 7.3). See `vectors/e2c/README.md`.
- `valid fails ... E11-ACCEPTABLE` or `E12-ACCEPTABLE`: with `(error)` (`(the library rejects it)` in `arm32`), the
  implementation refused the key, which is allowed; with `(different result)` (`(the library gives another result)`
  in `arm32`), it returned another secret, which is the failure.
- ML-DSA lines: `vectors=N INVALID ACCEPTED=N valid rejected=N`, then the detail lines.
- `summarize.sh` keeps the lines with a count other than zero, the headers and what does not build.

## Our run

The logs are in [`logs/`](logs/) and [`logs-avx512/`](logs-avx512/), one per test program. Where a test program ran
on both machines, the two logs give the same counts on every line; they differ in the machine, in the versions
of Go (`other-architectures` only), Rust, Java and Node.js, and in the parts of `small-packages` that the first machine could not run. What they show,
apart from vectors that pass:

| Test program | Implementation | Result |
|---|---|---|
| `python` | pqcrypto 1.0.0 | Rejects one valid E10 vector in each set (the context of 255 bytes). See `vectors/e10/README.md` |
| `python` | keeper-mlkem 1.0.2 (with CPython 3.13.18) | Accepts every invalid E3 key (128, 180 and 232); passes the rest. See pqc-field-notes, `2026-own-implementations` |
| `python` | dilithium-py 1.5.1, kyber-py 1.2.0, mlkem 0.2.0, pykyber 2.0.0 | Pass |
| `zig-std` | Zig 0.17.1 and 0.16.0 | Accept the 38 invalid E2c keys of each set (no check of the stored hash); pass the rest |
| `c-libraries` | libsodium 1.0.22 | Accepts the 38 invalid E2c keys; returns another secret in 5 E11 and 1 E12 vectors of ML-KEM-768. See `vectors/e11/README.md` |
| `c-libraries` | Nettle, development branch `10d33c60` (ML-KEM-768 and -1024 only) | Accepts every invalid E3 key (180 and 232) and the 38 invalid E2c keys of each set |
| `c-libraries` | leancrypto 1.9.1 (two builds), the ML-DSA verifier of the Linux kernel (v7.0, v7.3.5, v7.4-rc3), strongSwan 6.1.0 | Pass. strongSwan has no public interface for an expanded key; the kernel verifier counts 6 vectors per set as not applicable (the log does not name them; six E10 vectors have a context) |
| `rust-go` | gmsm v0.45.4 (assembly and `purego`) | Rejects the valid E10 vector with the empty message, in each set. See `vectors/e10/README.md` |
| `rust-go` | cryptoxide 0.6.7, purecrypto 0.10.6, macula 0.3.0, kyber-k2so v1.1.1, tink-go v2.9.0 | Pass. tink-go counts 6 vectors per set as without interface (the log does not name them). The `CONTROL purecrypto` lines are the program's own control, with a parser that does not validate keys |
| `mldsa-avx2-verifier` | liboqs 0.12.0 to 0.15.0 (AVX2 build) and PQClean AVX2 `0586a824fc0d` | Accept every invalid E4 vector (132, 134 and 138) and E10 vector 11; reject E10 vector 10. See `vectors/e4/README.md` and `vectors/e10/README.md` |
| `mldsa-avx2-verifier` | the portable builds of the same, PQClean clean, liboqs 0.16.0 | Pass |
| `arm32` | wolfSSL in nine variants, mlkem-native, mldsa-native, liboqs, Go and CIRCL | No discrepancy |
| `arm32` | OpenSSL (with and without assembly) | Refuses the 26 E11 and 14 E12 modified keys of each set (allowed); never returns another secret |
| `arm32` | pq-crystals kyber/ref | Accepts every invalid E3 and E2c key (the reference code does not check its inputs), the same lines as its x86_64 run; dilithium/ref passes |
| `major-libraries` | wolfSSL `f10bbcc7a15e` (ML-KEM) and `511ea63482eb` (ML-DSA), AWS-LC `784feabf5fe3`, SymCrypt `286762b7730e`, liboqs 0.16.0 at `5a1a854b0dc9` (ML-DSA) and at `f822b059350a` (ML-KEM), optimised and portable, CIRCL `31be93db4772`, Bouncy Castle 1.87, libcrux (three modes) | No discrepancy: E3, E2c, E11 and E12 in ML-KEM; E4, E10 and E13 in ML-DSA |
| `major-libraries` | OpenSSL `354f1cf64842`, also with AVX-512, AVX2 and AVX masked off | Refuses the 26 E11 and 14 E12 modified keys of each set (allowed); never returns another secret. No other discrepancy |
| `major-libraries` | BoringSSL `12cb59022ae9`, Go 1.27.3, RustCrypto `ml-kem` | No public interface for an expanded decapsulation key, so E2c, E11 and E12 are not run; no discrepancy in E3 or in ML-DSA |
| `major-libraries` | PQClean (ML-DSA clean), Botan `3a5a820fa54e` (ML-DSA) | No discrepancy |
| `small-packages` | cipherlib (Dart) 0.7.2, quick-mlkem768 0.1.1 (npm) | Accept the 38 invalid E2c keys (no check of the stored hash); pass the rest. See `vectors/e2c/README.md` |
| `small-packages` | The other npm packages; on the second machine also KyberNET 1.0.3 (NuGet), SwiftKyber 3.5.0 and SwiftDilithium 3.6.0, pqcrypto_compat v0.3.4 (PHP) | No discrepancy |
| `openjdk` | OpenJDK 24.0.2, 25.0.5.1, 26.0.2.1 and 27.0.1.1, in the three modes | No discrepancy. 6 ML-DSA vectors per set are counted as not applicable (the log does not name them) |
| `processor-paths` | liboqs 0.12.0 on ARM64, RISC-V and s390x | Accepts every invalid E3 key and the 38 invalid E2c keys (no input checks in that version) |
| `processor-paths` | liboqs 0.13.0 to 0.16.0, PQClean, the Rust libraries, AWS-LC and BoringSSL on the emulated targets | No discrepancy |
| `processor-paths` | OpenSSL on ARM64 | No invalid key accepted. The expanded-key line of each set counts 40 failures, the number of E11 and E12 keys that OpenSSL refuses on x86_64; here the log has no detail lines |
| `other-architectures` | gmsm v0.45.4 (assembly and `purego`) | Rejects the valid E10 vector with the empty message, in each set and on every target. On ppc64le with `-cpu power8` the assembly build stops with an illegal instruction (see pqc-field-notes, `2026-own-implementations`) |
| `other-architectures` | The Zig standard library 0.17.1 | Accepts the 38 invalid E2c keys on every target, as on x86_64 |
| `other-architectures` | leancrypto 1.9.1 | No discrepancy |

`mldsa-avx2-verifier` also runs its own signatures with an out-of-bound `z` vector (part 2 of its log); that part does
not read our files. The `arm32` signing tests have no input here: the overlay writes no signing files, and the log shows
the converter failing to find them.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
