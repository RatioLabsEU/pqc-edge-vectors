# ML-DSA verification: domain separation, context, UseHint with r0 = 0, and hint padding

These vectors test pure ML-DSA verification (FIPS 204, Algorithm 3, on top of Algorithm 8). Most invalid vectors are
well-formed signatures made over another encoding than M′ = 0 ‖ |ctx| ‖ ctx ‖ M, which a verifier that tries more
than one encoding would accept. The files also hold an empty message, contexts of 255, 257 and 512 bytes, signatures
whose verification calls UseHint(1, r) with r0 = 0 (Algorithm 40, line 4), and a non-zero byte in the padding of the
hint section (Algorithm 21, lines 16 to 18). Wycheproof schema `mldsa_verify_schema.json`; one key per parameter set.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mldsa_44_verify_domain_test.json` | 18 | 6 | 12 | 0 |
| `mldsa_65_verify_domain_test.json` | 18 | 6 | 12 | 0 |
| `mldsa_87_verify_domain_test.json` | 18 | 6 | 12 | 0 |
| Total | 54 | 18 | 36 | 0 |

| tcId | Result | Flag | Content |
|---|---|---|---|
| 1, 8, 9 | valid | `ValidSignature` | "Hello world" with the empty context; the empty message; a context of 255 bytes |
| 2 to 4 | invalid | `DomainSeparation` | Signed over 01 ‖ 00 ‖ M (pre-hash separator on the bare message); through the internal interface directly over M; a HashML-DSA signature (SHA-512) |
| 5 to 7 | invalid | `ContextMismatch` | Signed with the empty context, verified with "a"; signed with the empty context over "abc" ‖ M, verified with context "abc" and message M; signed with a context of one zero byte, verified with the empty context |
| 10 | valid | `UseHintZeroR0` | UseHint(1, r) with r0 = 0 at one coefficient; the signer committed to r1 − 1, which is what UseHint gives |
| 11, 12 | invalid | `UseHintZeroR0` | The same situation; the signer committed to r1 + 1, or to r1 (as if the hint were ignored) |
| 13, 15 | invalid | `InvalidContext` | Contexts of 257 and 512 bytes; the signature was made with the length byte wrapped to 1 and to 0 |
| 14, 16 | valid | `ValidSignature` | The same two signatures read as a context of 1 byte and of 0 bytes, the rest of the context moved into the message |
| 17, 18 | invalid | `HintPadding` | A valid signature with the last padding byte of the hint section (position ω − 1), or the first one, set to 1 |

## What the public vectors already cover, and what these add

Measured by injecting faults into our own reference implementation, against Wycheproof (commit `c0cfeee06548`):

- Two lenient verifiers, one that ignores the context and one that accepts a pure signature made with the pre-hash
  separator, are detected by E10 and not by Wycheproof.
- Of 24 ML-DSA faults written without sight of the vectors, one (the context cut at its first zero byte) is detected
  only by E10. Another (the last padding byte of the hint section not checked: a loop that stops at ω − 1) was
  detected by no collection; vectors 17 and 18 were added for it, and E10 detects it now.
- Vectors 10 to 12 detect both documented real UseHint defects at r0 = 0, as the use_hint(1, 0) vectors of Wycheproof
  do. Vectors 8 and 9 detect a rejected empty message and rejected contexts of 254 or 255 bytes; Wycheproof detects
  them too. The domain-separation and context classes detect no documented real defect.
- Vectors 13 to 16 follow an idea of C2SP/wycheproof pull request 291 (third-party work, credited in the generator).
  They detect a length check that rejects only 256, or looks only at bit 8; Wycheproof does not, that pull request does.

## Expected results

- `DomainSeparation`, `ContextMismatch`: the verifier builds M′ from the message and context it is given (Algorithm 3);
  the signature was made over another string, so verification fails.
- `InvalidContext`: |ctx| > 255, so Algorithm 3 returns false at line 1.
- `UseHintZeroR0`: with h = 1 and r0 ≤ 0, UseHint returns (r1 − 1) mod m (Algorithm 40, line 4). Only the signature
  that committed to r1 − 1 verifies.
- `HintPadding`: a non-zero byte after the last hint index makes HintBitUnpack return ⊥ (Algorithm 21, lines 16 to 18).
- valid: the empty message and the 255-byte context are allowed inputs; vectors 14 and 16 verify as written.

## How the vectors were made

Function `build_domain` of `generators/gen_e7_hashmldsa.py`, on `generators/mldsa_ref.py`; a run for E7 also writes
`vectors/e10/`. Standard library only; deterministic (key and contexts from SHAKE-256 of a fixed label). No honest
signature reaches UseHint(1, r) with r0 = 0: r0 = 0 is the centre of an interval, and the signer refuses when c·t0
reaches γ2. Vectors 10 to 12 are built with the private key by committing to a chosen w1; `generators/find_usehint_r0.py`
found the counters and coefficients written in the generator. Vectors 17 and 18 are vector 1 with one padding byte
changed from 0 to 1. Every vector is checked with the reference verifier before it is written.

    python3 generators/gen_e7_hashmldsa.py vectors/e7

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/harnesses`](../../cross-checks/harnesses/), [`cross-checks/mlkem-mldsa-local`](../../cross-checks/mlkem-mldsa-local/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

In the `harnesses` and `libsodium` runs E10 is merged with E4 and E13 into one verification file per parameter set:
416, 302 and 303 vectors, of which 18 per set are E10. The `mlkem-mldsa-local` run reads the E10 files alone. The
x86_64 runs are on two machines: "AVX2", an AMD Ryzen 5 5500U with AVX2 and without AVX-512, and "AVX-512", an Intel
Xeon Platinum 8573C. Every other target is emulated.

Every E10 vector is run, and none gives a wrong result, in these implementations:

| Implementations, as the logs print them | Where |
|---|---|
| OpenSSL `354f1cf64842`, AWS-LC `784feabf5fe3` and BoringSSL `12cb59022ae9`, also with AVX-512, AVX2 and AVX masked off through `OPENSSL_ia32cap`; Botan `3a5a820fa54e`; Go `crypto/mldsa` (go1.27.3); CIRCL `31be93db4772`; Bouncy Castle 1.87; RustCrypto `ml-dsa` 0.1.2 (`8d3230a53453`); `libcrux-ml-dsa` 0.0.12 (`24330863b3d1`; auto, portable, AVX2) | AVX2 and AVX-512 |
| pqcrypto (Dart) 0.4.4; noqtis 0.2.2; `@theqrl/mldsa87` 2.2.0 (ML-DSA-87 only) | AVX2 and AVX-512 |
| SwiftDilithium 3.6.0; pqcrypto_compat v0.3.4 (PHP) | AVX-512 |
| The E10 files alone, 18 vectors per set: Go `crypto/mldsa` (go1.27.4); CIRCL `31be93db4772`; RustCrypto `ml-dsa` `c361a24d2360`; libcrux `1d6a3ddd667d` (auto, portable, AVX2) | AVX2 |
| dilithium-py 1.5.1 (PyPI); the Zig standard library 0.17.1 and 0.16.0; leancrypto 1.9.1 (default build and build without assembly, three interfaces); cryptoxide 0.6.7, purecrypto 0.10.6 and macula-mldsa 0.3.0; liboqs 0.16.0 `f822b059350a` (portable) and pq-crystals `dilithium/ref` `d35ba3fe5449` | AVX2 |
| libsodium main branch `49110d93e038`, printed as 1.0.23 (ML-DSA-44 only) | AVX2 |
| liboqs 0.16.0 `f822b059350a` and mldsa-native `187df7a6adc8`, with and without NEON; OpenSSL `354f1cf64842`, with and without assembly; pq-crystals `dilithium/ref` `d35ba3fe5449`, with and without NEON; Go `crypto/mldsa` (go1.27.4) and CIRCL `31be93db4772` | 32-bit ARM, emulated on AVX2 |
| RustCrypto `ml-dsa` 0.1.2 and `libcrux-ml-dsa` 0.0.12 (auto, portable, NEON); OpenSSL `354f1cf64842`, AWS-LC `784feabf5fe3` and BoringSSL `12cb59022ae9`, with assembly; leancrypto 1.9.1; Zig 0.17.1 | ARM64, emulated on AVX2 and AVX-512 |
| leancrypto 1.9.1; Zig 0.17.1 | RISC-V 64, emulated on AVX2 and AVX-512 |
| Zig 0.17.1 | s390x, emulated on AVX2 and AVX-512 |

Logs for this table: `major-libraries.log`, `small-packages.log`, `processor-paths.log` and `other-architectures.log`
in `harnesses/logs/` (AVX2) and `harnesses/logs-avx512/` (AVX-512); `python.log`, `zig-std.log`, `c-libraries.log`,
`rust-go.log` and `arm32.log` in `harnesses/logs/`; `mlkem-mldsa-local/logs/run_mlkem_mldsa_local.log`; and
`libsodium/logs/run_libsodium.log`.

These give no wrong result in E10, and do not run every E10 vector:

| Implementations, as the logs print them | Where | Vectors not run |
|---|---|---|
| liboqs 0.12.0 to 0.16.0, portable builds, and liboqs 0.16.0, AVX2 build; liboqs 0.16.0 `5a1a854b0dc9` (optimised and portable); PQClean `0586a824fc0d`, clean | AVX2 and AVX-512 | Vectors 13 and 15, counted as not applicable: our program leaves out contexts longer than 255 bytes |
| PQClean `0586a824fc0d` (aarch64 on ARM64, clean on RISC-V 64 and s390x); liboqs 0.12.0 to 0.16.0 | ARM64, RISC-V 64 and s390x, emulated on AVX2 and AVX-512 | Vectors 13 and 15, counted as not applicable: our program leaves out contexts longer than 255 bytes |
| wolfSSL `511ea63482eb` (automatic, without AVX-512, without AVX2); SymCrypt `286762b7730e` | AVX2 and AVX-512 | Vectors 13 and 15 (contexts of 257 and 512 bytes): the adapters do not pass them to the library and count them as rejected |
| wolfSSL `f10bbcc7a15e` in nine builds | 32-bit ARM, emulated on AVX2 | Vectors 13 and 15 (contexts of 257 and 512 bytes): the adapter does not pass them to the library and counts them as rejected |
| OpenJDK 24.0.2, 25.0.5.1, 26.0.2.1 and 27.0.1.1, each with default flags, interpreter only and everything compiled | AVX2 and AVX-512 | 6 vectors per set, counted as not applicable |
| The ML-DSA verifier of the Linux kernel at v7.0, v7.3.5 and v7.4-rc3 | AVX2 | 6 vectors per set, counted as not applicable |
| tink-go v2.9.0 | AVX2 | 6 vectors per set, counted as without interface |

Logs for this table: `major-libraries.log`, `mldsa-avx2-verifier.log`, `processor-paths.log` and `openjdk.log` in
`harnesses/logs/` and `harnesses/logs-avx512/`; `arm32.log`, `c-libraries.log` and `rust-go.log` in `harnesses/logs/`.
Except for wolfSSL on 32-bit ARM, the logs do not name these vectors. In the AVX2 builds of liboqs 0.12.0 to 0.15.0
and PQClean every invalid E4 vector appears as accepted, and E13 has no invalid vector, so there the 2 not applicable
are invalid E10 vectors; the other liboqs and PQClean runs give the same counts. The E10 vectors with a non-empty
context are 5, 6, 9, 13, 14 and 15.

**Correction, 17 December 2026.** The first version of this file listed wolfSSL on x86_64 and SymCrypt among the
implementations that run every E10 vector. They do not run vectors 13 and 15: our adapters counted them as rejected
without passing them to the library. wolfSSL takes the length of the context in one byte, so these vectors cannot be
passed to it. SymCrypt takes the length in a `SIZE_T`, gives 255 as its maximum and checks it. Run again with the
check removed from our programs, SymCrypt `286762b7730e`, liboqs 0.16.0 `5a1a854b0dc9` and PQClean `0586a824fc0d`
(clean) reject both vectors in the three sets: script and log in
[`tests/adapter-lengths`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/tests/adapter-lengths) of
RatioLabsEU/pqc-field-notes.

Discrepancies in E10:

| Implementation | Where | Result |
|---|---|---|
| liboqs 0.12.0, 0.13.0, 0.14.0 and 0.15.0, AVX2 build; PQClean `0586a824fc0d`, AVX2 | AVX2 and AVX-512 | Reject valid vector 10 and accept invalid vector 11, in each set; 2 invalid vectors per set counted as not applicable |
| gmsm v0.45.4, assembly and purego | AVX2; ARM64, RISC-V 64, ppc64le, LoongArch 64 and s390x, emulated on AVX2 and AVX-512 | Rejects valid vector 8 (empty message, empty context) in each set |
| pqcrypto 1.0.0 (PyPI) | AVX2 | Rejects valid vector 9 (context of 255 bytes) in each set |

Logs for this table: `mldsa-avx2-verifier.log` and `other-architectures.log` in `harnesses/logs/` and
`harnesses/logs-avx512/`; `rust-go.log` and `python.log` in `harnesses/logs/`.

Runs without a result:

- gmsm v0.45.4, assembly build on ppc64le with `-cpu power8` (emulated, both machines): stops with an illegal
  instruction (SIGILL) before any result (`other-architectures.log`).
- On the AVX2 machine SwiftDilithium and pqcrypto_compat did not run: the Swift toolchain did not start, and `php` and
  `composer` were not found (`small-packages.log`).

Earlier runs on earlier versions of these files, whose logs are not in this repository, are not counted here.

## Defects these vectors detect in released software

- UseHint with h = 1 and r0 = 0 adds 1 instead of subtracting it: AVX2 code of pq-crystals, fixed in its commit
  `bba9534`; RUSTSEC-2026-0125 for `libcrux-ml-dsa` 0.0.8 and earlier with AVX2 (cryspen/libcrux pull request 1398).
  Run: liboqs 0.12.0 to 0.15.0 (AVX2 build) reject vector 10 and accept vector 11, and the AVX2 build of liboqs 0.16.0
  passes; the AVX2 code of PQClean still has it at the commit run, `0586a824fc0d`.
- Run on 8 December 2026: gmsm v0.45.4 rejects vector 8, the empty message, on x86_64 and, under emulation, on ARM64,
  RISC-V 64, ppc64le, LoongArch 64 and s390x (emmansun/gmsm issue 680, fixed in 0.45.5, which was not run);
  `pqcrypto` 1.0.0 on PyPI rejects vector 9 of each file (backbone-hq/pqcrypto-rust issue 1 is about contexts of 254
  and 255 bytes, the case of vector 9). Both are their defects and are public; the public vectors detect them too.
- In the fault model only: UseHint returning r1 unchanged, in tink-go (C2SP/wycheproof pull request 234), detected by
  vectors 10 and 12. tink-go v2.9.0 was run with E10: it fails no vector, and 6 vectors per set have no interface.

## Limits

- Vectors 17 and 18 were added after the test that showed the gap; they have found nothing.
- No hint encoding (order, counters), length or c̃ comparison cases (the public vectors cover them); no message longer
  than 16 MiB (CVE-2025-15469), which no collection has. The domain and context classes rest on plausible faults.
