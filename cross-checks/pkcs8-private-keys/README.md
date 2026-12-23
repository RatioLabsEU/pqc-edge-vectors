# Private keys in PKCS #8 against other implementations

`run_pkcs8.sh` runs [E5](../../vectors/e5/) against OpenSSL, AWS-LC, BoringSSL, wolfSSL, Botan, Bouncy Castle, Go and
RustCrypto. Each key is imported through the PKCS #8 interface of the library and, when it loads, used. Everything is
downloaded and built under `$WORK/pkcs8-private-keys` (default `${TMPDIR:-/tmp}/pqc-edge-vectors-work`; set `WORK` to
change it). Nothing is installed system-wide and nothing is written in the repository.

```
bash run_pkcs8.sh                 # all parts: openssl awslc boringssl wolfssl botan bouncycastle go rustcrypto
bash run_pkcs8.sh wolfssl botan
```

| Part | Implementation | Version | Adapter |
|---|---|---|---|
| `openssl` | OpenSSL | 4.1.1 (`e6d19b7ea820`) and 3.5.10 (`938b2b47eb2a`), built here | `adapters/imp_openssl.c` |
| `awslc` | AWS-LC | v5.19.0 (`99ba05918ab9`), built here | `adapters/imp_cbs.c` |
| `boringssl` | BoringSSL | main at `887a56d68bde` (22 December 2026), built here | `adapters/imp_cbs.c`, compiled as C++ |
| `wolfssl` | wolfSSL | v5.9.6-stable (`e45c9bb894c6`), built here with `--enable-mldsa --enable-mlkem` | `adapters/imp_wolfssl.c` |
| `botan` | Botan | 3.14.1 (`01af88c039fc`), built here with the `ml_kem` and `ml_dsa` modules only | `adapters/imp_botan.cpp` |
| `bouncycastle` | Bouncy Castle | 1.87, `bcprov-jdk18on` from Maven Central, sha256 `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa` | `adapters/ImpBouncyCastle.java` |
| `go` | Go `crypto/x509` | the `go` on the PATH (we used 1.27.4) | `adapters/imp_go.go` |
| `rustcrypto` | RustCrypto `ml-kem` and `ml-dsa` | 0.3.8 and 0.1.3, with the `Cargo.lock` next to the adapter | `adapters/rust/` |

The versions are the latest released on 23 December 2026, and for BoringSSL, which has no releases, its main branch.
Time: 8 minutes from scratch with 6 jobs.

## Requirements

Linux x86_64, git, curl, python3, gcc and g++ with C++20, make, perl, cmake, ninja, autoconf, automake and libtool,
Go 1.27 or later, a Java runtime and compiler 21 or later (the adapter uses `javax.crypto.KEM`), Rust with cargo.

## How it works

`adapters/to_text.py` writes one line per vector:

    parameterSet|tcId|result|pkcs8|pkFromSeed|pkFromExpanded|basePk|controlPk|flags|comment

`basePk` is the public key of the key that the invalid vectors of the group are made from; they carry no public key
of their own, and it is what a malformed key that loads is used against. `controlPk`, on the valid vectors only, is
the public key of another key: the negative control of the use test.

Each adapter imports the key and prints `parameterSet|tcId|IMPORT|ownPublicKeyHex|USE` (`adapters/common.h` describes
the fields; the C and C++ adapters share its loop):

- import: refused, loaded with the public key that the library gives, loaded without a public key, or parameter set
  not offered;
- use, ML-KEM: encapsulate to each candidate public key with an independent public-key object and decapsulate with
  the loaded key: the same secret, another secret, or a refusal;
- use, ML-DSA: sign a fixed message with the loaded key (empty context) and verify under each candidate public key.

`adapters/compare.py` classifies each vector:

| Result of the vector | What is reported |
|---|---|
| valid | It must load and the use test must pass with the expected public key and fail with the control. Refused at import: the form is not offered. Anything else is printed as `ADAPTER CHECK FAILURE`, and nothing in that parameter set should then be believed |
| acceptable | Refused, or loaded: which half the public key shows, and what the use test gave with each half |
| invalid | Rejected at import; or `INVALID LOADED`, with what happened at use: refused, a wrong result, or usable |

A parameter set whose three valid vectors are all refused is reported as not offered and is not counted. A loaded key
whose public key is that of neither half would be printed as `DISCREPANCY`.

## Our run

[`logs/run_pkcs8.log`](logs/run_pkcs8.log), 23 December 2026, on x86_64 (AMD Ryzen 5 5500U, Linux under WSL2, gcc
13.3.0, Bouncy Castle on Java 21.0.13.1). The log has no `ADAPTER CHECK FAILURE` and no `DISCREPANCY` line. The
results are described in the [README of E5](../../vectors/e5/).

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
