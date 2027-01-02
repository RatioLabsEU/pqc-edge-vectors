# Cross-checks

The scripts and adapters that run the vectors of this repository against other implementations, with the logs of our
runs. Each directory has a README with the versions, the requirements, the time it takes and how to read the output.

| Directory | Families | What it runs |
|---|---|---|
| [`harnesses/`](harnesses/) | E2c, E3, E11, E12 (ML-KEM); E4, E10, E13 (ML-DSA) | The test programs published in [RatioLabsEU/pqc-field-notes](https://github.com/RatioLabsEU/pqc-field-notes), unchanged, reading these files in the place of the Wycheproof ones |
| [`mlkem-mldsa-local/`](mlkem-mldsa-local/) | E2c, E3, E11, E12, E10 | Go, CIRCL, RustCrypto, libcrux, noble and the npm package `mlkem`, with the published test programs called directly |
| [`libsodium/`](libsodium/) | E2c, E3, E11, E12, E14, E4, E10, E13, E1 | libsodium 1.0.22 and its two branches |
| [`wolfssl-x86-older/`](wolfssl-x86-older/) | E11, E12 | The released versions of wolfSSL from 5.8.0 to 5.9.4, built for x86_64 with its assembly |
| [`wolfssl-neon/`](wolfssl-neon/) | E11, E12 | wolfSSL 5.9.1, 5.9.2 and 5.9.4 built for ARM64 with NEON, under emulation |
| [`slhdsa/`](slhdsa/) | E1, E7 | SLH-DSA, HashSLH-DSA and HashML-DSA: C and C++ libraries, other languages, earlier releases, and a control with a memory checker |
| [`composite/`](composite/) | E8 | The reference of the working group, Bouncy Castle and the OpenSSL composite provider |
| [`lms/`](lms/) | E9 | hash-sigs, Bouncy Castle (1.79 to 1.87), Botan, OpenSSL, pyhsslms, wolfSSL, and Rust and Go packages |
| [`xwing/`](xwing/) | E14 | CIRCL, noble, BoringSSL and RustCrypto |
| [`xmss/`](xmss/) | E15 | Botan, wolfSSL, liboqs, Bouncy Castle (1.87 and main branch), and a control with a memory checker |
| [`pkcs8-private-keys/`](pkcs8-private-keys/) | E5 | OpenSSL, AWS-LC, BoringSSL, wolfSSL, Botan, Bouncy Castle, Go and RustCrypto: each private key is imported and, when it loads, used |
| [`wycheproof-format/`](wycheproof-format/) | all | The format and the schemas of the 154 files, checked with Wycheproof's own tool (`vectorgen fmt --check` and `lint`) |

## Common rules

- Every script is one command, `bash <script>`, and takes no path of ours. It reads the vectors from `../../vectors`
  and downloads and builds everything under `$WORK` (default `${TMPDIR:-/tmp}/pqc-edge-vectors-work`). Nothing is
  installed system-wide and nothing is written in the repository.
- Versions are pinned by commit, by tag checked against its commit, or by checksum, and printed in the output.
- The files in `logs/` are the output of our run of the script next to them, on 8 December 2026 (those of `pkcs8-private-keys/`, on 23 December 2026; those of `wycheproof-format/` and the parts `c`, `languages` and `node` of `slhdsa/`, on 2 January 2027), on an x86_64
  machine with AVX2 and without AVX-512 (AMD Ryzen 5 5500U, Linux under WSL2). The test programs that take the
  processor into account were also run on a machine with AVX-512 (Intel Xeon Platinum 8573C): those logs are in
  `harnesses/logs-avx512/` and `wolfssl-x86-older/logs/`, and `slhdsa/logs/run_slhdsa_languages_csharp_swift.log` is
  from that machine too, the one with the .NET SDK. Paths under `$WORK` are printed as `$WORK/...`.
- Not every log prints its date or its machine. Those of `mlkem-mldsa-local`, `composite` and `lms`, and four of
  `slhdsa` (`run_hashmldsa`, `run_slhdsa_noble`, `run_slhdsa_node`, `run_slhdsa_liboqs_asan`), print no date; those
  of `libsodium`, `wolfssl-neon`, `xwing` and `xmss` do not name the machine. All of them are from the first machine
  and from 8 December 2026: for them, this sentence is the only record of it.
- Runs on ARM are under user-mode emulation, and the READMEs say so.

## Runs without a log here

Some READMEs of the families mention earlier runs, made on earlier versions of the vector files or before the scripts
had this form. Each such mention says that its log is not in this repository. Every other result that the READMEs
give has a log here.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
