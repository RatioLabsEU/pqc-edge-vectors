# X-Wing (E14)

`run_xwing.sh` runs the 48 vectors of E14 against four independent implementations of X-Wing:

| Part | Implementation | Version | Adapter |
|---|---|---|---|
| `go` | Cloudflare CIRCL, `kem/xwing` | Go module `github.com/cloudflare/circl` v1.6.5 (`go-circl/go.mod`) | `go-circl/main.go` |
| `noble` | `@noble/post-quantum`, `hybrid.js` (`ml_kem768_x25519`) | 0.7.1 from npm (`js-noble/package.json`) | `js-noble/xwing_noble.mjs` |
| `boringssl` | BoringSSL, `openssl/xwing.h` | commit `12cb59022ae9`, built by the script (Release, static, with assembly) | `xwing_boringssl.c` |
| `rustcrypto` | RustCrypto `x-wing` | 0.1.1 from crates.io (`rust-rustcrypto/Cargo.lock`), run twice: `DecapsulationKey` ("accept") and `DecapsulationKeyRejectNonContrib` ("reject") | `rust-rustcrypto/src/main.rs` |

The X-Wing of libsodium is run by [`../libsodium/run_libsodium.sh`](../libsodium/), with the same `compare.py`.

`to_text.py` writes the vectors one per line; each adapter prints one line per vector (`D <tcId> <K>` or
`E <tcId> <c>:<K>`, or `ERR:<why>`); `compare.py` compares that with the expected results.

## Usage

```
bash run_xwing.sh [go] [noble] [boringssl] [rustcrypto]      # no arguments: all four
```

`WORK` defaults to `${TMPDIR:-/tmp}/pqc-edge-vectors-work`. Everything is downloaded and built under `$WORK/xwing`,
including the caches of Go, cargo and npm. The output goes to standard output and to `$WORK/xwing/run_xwing.log`, with
paths relative to `$WORK`.

## Requirements

`python3`; Go 1.27.4 or later; Node.js 20.19 or later with `npm`; `git`, `cmake`, `gcc` and `g++` for BoringSSL; Rust
with `cargo` (edition 2024). Go and npm download the pinned modules; cargo builds with `--locked`.

## Time

About 8 minutes in our first run, from nothing (10 cores, Linux under WSL2, with other builds running), most of it the
BoringSSL build. The log in `logs/` is from a later run with everything built, which took under a minute.

## How to read the output

One block per implementation, one line for decapsulation and one for encapsulation, with counts per expected result
(`valid`, `invalid`, `acceptable`) and outcome:

- `valid ok`, `invalid ok`: as expected.
- `acceptable returns K` or `acceptable refuses`: the two behaviours that E14 allows for an all-zero X25519 output.
- Anything else (`INVALID ACCEPTED`, `valid refused`, `DIFFERENT RESULT`, `no result`) is listed below the counts with
  its tcId and comment.
- `reasons the adapter gives`: for every vector that was refused, what the adapter printed, so that a rejection by
  panic or by exception is not taken for an ordinary one. `ERR:size`: the function takes an array of a fixed size and
  the vector cannot be passed; it counts as rejected. `ERR:panic` (CIRCL): the call panicked. `ERR:key` (BoringSSL):
  its parser refused the decapsulation key. `ERR:fail`, `ERR:error` or the text of the exception: the function
  returned an error.

RustCrypto and libsodium cannot be passed any of the eight IncorrectLength vectors, and BoringSSL six of them
(`ERR:size`). CIRCL rejects those eight by panic, as the comments of its `Encapsulate` and `Decapsulate` say it does
for a wrong length.

## Our run

[`logs/run_xwing.log`](logs/run_xwing.log). The five runs agree with all 19 valid and all 11 invalid vectors. On the 18
acceptable vectors: CIRCL and RustCrypto with `DecapsulationKey` return the K given; noble and BoringSSL refuse;
RustCrypto with `DecapsulationKeyRejectNonContrib` refuses in decapsulation and returns the K given in encapsulation.
These are the results in the table of `vectors/e14/README.md`.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
