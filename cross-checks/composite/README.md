# Cross-checks of E8 (composite ML-DSA signatures)

`run_composite.sh` runs the 923 vectors of [`vectors/e8`](../../vectors/e8/) against three implementations and prints
what the table "Cross-checks" of [`vectors/e8/README.md`](../../vectors/e8/README.md) reports. Everything is
downloaded and built under `$WORK/composite` (default `${TMPDIR:-/tmp}/pqc-edge-vectors-work`; set `WORK` to change
it). Nothing is installed system-wide and nothing is written in the repository.

```
bash run_composite.sh                                  # all three
bash run_composite.sh reference bouncycastle           # some of them
```

| Part | Implementation | Version |
|---|---|---|
| `reference` | the working group's reference in Python, [lamps-wg/draft-composite-sigs](https://github.com/lamps-wg/draft-composite-sigs), `src/generate_test_vectors.py` | commit `7b2bf64dc4a7`; dilithium-py 1.5.1 (ML-DSA), cryptography 51.0.0 (the traditional half), pyasn1 0.6.5, pyasn1-alt-modules 0.4.10, in a virtual environment |
| `bouncycastle` | Bouncy Castle, JCA interface (`adapters/CompBC.java`) | `bcprov-jdk18on` 1.87 from Maven Central (sha256 pinned) |
| `openssl-provider` | the OpenSSL composite provider, [CompositeCrypto/composite-provider](https://github.com/CompositeCrypto/composite-provider) (`adapters/comp_openssl.c`) | commit `746f205e951a`, on OpenSSL 3.6.0 (tag `openssl-3.6.0`) built here as a shared library (the provider did not build against OpenSSL 4.x when we tried) |

Time: about 11 minutes from scratch in our run (10 cores, shared with other jobs), most of it building OpenSSL 3.6.0.

## Requirements

Linux x86_64, git, curl, python3 with venv (and pip access to PyPI), a JDK (`javac`, `java`), gcc, make, perl, cmake.

## How it works

`adapters/to_text.py` writes one line per vector: `algorithm|OID|tcId|result|public key|message|context|signature|comment`.
Each adapter prints `algorithm|tcId|V` (verifies), `F` (does not verify), `K` (the public key does not load) or `N`
(the implementation does not have the algorithm). The Java and C adapters wrap the raw public key in a
SubjectPublicKeyInfo with the OID of the algorithm. `adapters/compare.py` compares each output with the expected
result: a valid vector must verify; an invalid one must not, and a key that does not load counts as a rejection; for
the acceptable vectors it records what the implementation does.

## Reading the output

One block per implementation, one line per algorithm: `pass` (valid accepted or invalid rejected), `VALID REJECTED`,
`INVALID ACCEPTED`, `not supported`, `NO RESULT`, and for the acceptable vectors `acceptable: accepts`, `rejects` or
`key not loaded`, each acceptable vector listed with its comment. A `TOTAL` line closes each block. The last line
counts, for the vectors with a fixed result, how many implementations agree with the expected result.

Expected: `pass=876` in each `TOTAL` line, no `VALID REJECTED` and no `INVALID ACCEPTED`, and 876 vectors with 3
implementations in agreement.

`logs/run_composite.log` is the output of our run, unedited.

## Notes

- The independence of the traditional half is partial: `cryptography` is built on OpenSSL and the provider runs on
  OpenSSL 3.6.0; Bouncy Castle is separate. The ML-DSA half has three origins (dilithium-py, Bouncy Castle, OpenSSL).
- The provider refuses a 256-byte context when the context is set; the adapter counts that as a rejection.
- Only x86_64.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
