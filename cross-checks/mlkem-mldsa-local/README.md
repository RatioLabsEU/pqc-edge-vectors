# Small cross-checks of the ML-KEM and ML-DSA families

`run_mlkem_mldsa_local.sh` runs E11, E12, E3 with E2c, and E10 against Go, CIRCL, RustCrypto, libcrux,
`@noble/post-quantum` and the npm package `mlkem`, with the test programs published in
[RatioLabsEU/pqc-field-notes](https://github.com/RatioLabsEU/pqc-field-notes) (commit `5b0fb83a779f`), called directly
rather than through their run scripts. Everything
is downloaded and built under `$WORK/mlkem-mldsa-local` (default `${TMPDIR:-/tmp}/pqc-edge-vectors-work`; set `WORK`
to change it). Nothing is installed system-wide and nothing is written in the repository.

```
bash run_mlkem_mldsa_local.sh                 # all parts: e11 e12 e3-e2c e10 node
bash run_mlkem_mldsa_local.sh e11
```

| Part | Vectors | Implementations |
|---|---|---|
| `e11` | [E11](../../vectors/e11/), ML-KEM decapsulation at the rounding boundaries (27 vectors per file, written as valid: K must be returned; the files mark 26 of them acceptable, so a refusal of the key would be allowed, but here it would show as a failure) | Go `crypto/mlkem` (no ML-KEM-512, no expanded key), CIRCL, RustCrypto `ml-kem` (no expanded key), libcrux (auto, portable, AVX2), noble, `mlkem` |
| `e12` | [E12](../../vectors/e12/), ML-KEM decapsulation with every value of w (15 vectors per file, written as valid, as in `e11`) | the same |
| `e3-e2c` | [E3](../../vectors/e3/) (encapsulation) and [E2c](../../vectors/e2c/) (decapsulation, the hash check) | the same |
| `e10` | [E10](../../vectors/e10/), pure ML-DSA verification: domain separation and context | Go `crypto/mldsa`, CIRCL, RustCrypto `ml-dsa`, libcrux (three modes) |
| `node` | E3 through `node:crypto` (the OpenSSL inside Node.js) and noble (`adapters/node_mlkem_encaps.mjs`); E2c the same way (`adapters/node_mlkem_decaps.mjs`). The two adapters know only valid and invalid vectors, so E11 (acceptable vectors) is not run with them | a quick first pass, not part of the tables |

Versions: the `go` on the PATH (we used 1.27.4) with CIRCL `31be93db4772`; RustCrypto `ml-kem` `b26db85a9b44`, `ml-dsa`
`c361a24d2360` and libcrux `1d6a3ddd667d`; `@noble/post-quantum` 0.7.1 with `@noble/hashes` 2.4.0; `mlkem` 3.0.0.
The published `Cargo.toml` files pin other revisions of `ml-dsa` and libcrux; the script sets these two revisions in
its copy, because they are the ones of our run. HashML-DSA with noble is in [`../slhdsa/run_hashmldsa.sh`](../slhdsa/).

Time: about 11 minutes from scratch in a first run whose log is not in this repository (10 cores, shared with other
jobs), most of it building the two Rust programs. The run in `logs/`, with everything built, took 5 seconds.

## Requirements

Linux x86_64, git, curl, python3, Go 1.27 or later (for `crypto/mlkem` and `crypto/mldsa`), rustup and cargo, Node.js
and npm. The Rust programs are built with `RUSTFLAGS="-C target-cpu=native"`.

## How it works

`adapters/to_text_mlkem.py` writes the ML-KEM vectors in the text format of the published ML-KEM programs
(`E|tcId|expected|m|ek|c|K|comment` for encapsulation, `X|tcId|expected|dk|c|K||comment` for decapsulation with the
expanded key), one file per parameter set; the E10 files are converted with the published
`tests/major-libraries/wycheproof_to_text.py`. The programs are the published `tests/major-libraries/go-mlkem`,
`go-mldsa`, `rust-mlkem`, `rust-mldsa`, `tests/noble-mlkem-modulus-check/noble.mjs` and
`tests/mlkem-npm-dk-hash-check/mlkem_npm.mjs`.

## Reading the output

ML-KEM: one line per implementation and parameter set, with three columns: seed decapsulation (not used here: 0
vectors), encapsulation, and decapsulation with the expanded key; each gives the number of vectors, the invalid ones
accepted and the valid ones that fail (another result, or a refusal). "no interface" when the implementation cannot
take that input. ML-DSA: one line per implementation and parameter set with the vectors run, invalid accepted and
valid rejected. Expected: zeros everywhere. The node part prints per file the counts per implementation and lists any
discrepancy.

`logs/run_mlkem_mldsa_local.log` is the output of our run; paths under `$WORK` are printed as `$WORK/...`.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
