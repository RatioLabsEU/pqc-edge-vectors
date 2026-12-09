# Cross-checks of E9 (LMS and HSS verification)

These scripts run the 1,356 vectors of [`vectors/e9`](../../vectors/e9/) against independent implementations and
print the figures of the section "Cross-checks" of [`vectors/e9/README.md`](../../vectors/e9/README.md). Each one
is one command. Everything is downloaded and built under `$WORK/lms` (default `${TMPDIR:-/tmp}/pqc-edge-vectors-work`;
set `WORK` to change it). Nothing is installed system-wide and nothing is written in the repository.

| Script | What it runs | Table in `vectors/e9/README.md` | Time (10 cores) |
|---|---|---|---|
| `run_lms.sh` | hash-sigs main branch (`77688282cbfc`) and branch `192` (`d711fa7c8a7a`), Bouncy Castle `bcprov-jdk18on` 1.87, Botan (`3a5a820fa54e`), OpenSSL master (`354f1cf64842`, `enable-lms`), pyhsslms 2.0.0 and 2.0.1 | the first table, and the tables of acceptable vectors | about 6 minutes from scratch, most of it building OpenSSL and Botan, in a first run whose log is not in this repository; 14 s for the run in `logs/`, with the builds in place |
| `run_lms_bouncycastle_old.sh` | Bouncy Castle 1.79 to 1.87, and the old package `org.bouncycastle.pqc.crypto.lms` of 1.86 | "Earlier Bouncy Castle versions" | about 3 minutes |
| `run_lms_more.sh` | wolfSSL 5.9.4 and main branch (`31b69197430f`), RustCrypto `lms-signature` 0.1.0-rc.2, `lms-go` (`d2f2806cebf9`), `hbs-lms` 0.1.1 and 0.2.0-alpha.1 | "Other implementations" | about 8 minutes from scratch, in a first run whose log is not in this repository; 47 s for the run in `logs/`, with the builds in place |

The exact versions (commits, jar and wheel checksums, `Cargo.lock`, `go.sum`) are pinned in the scripts and in
`adapters/`, and printed in the output.

## Requirements

- All: Linux x86_64, bash, git, curl, python3 (3.8 or later).
- `run_lms.sh`: make, gcc, g++ with C++20, perl, `libssl-dev` (hash-sigs takes SHA-256 from the system libcrypto), a
  JDK (`javac`, `java`; we used OpenJDK 21).
- `run_lms_bouncycastle_old.sh`: a JDK.
- `run_lms_more.sh`: gcc, make, autoconf, automake, libtool (wolfSSL), Go 1.22 or later (we used 1.27.4), Rust with
  cargo, Rust 1.85 or later for edition 2024 (we used 1.100.1). The Go and cargo caches go under `$WORK/lms`.

## How it works

`adapters/to_text_lms.py` writes one line per vector: `<id> <expected> <public key> <message> <signature>`. The id is
the file name without `hss_lms_` and `_verify_test.json`, and `#tcId`; the five files of RFC 8554 (SHA-256, m = 32)
are shortened to `w1`, `w2`, `w4`, `w8` and `multi`. Each adapter reads that file and prints `<id> <status>`:

- `valid`: the implementation accepts the signature.
- `invalid`, or `invalid:<detail>`: it rejects it. The detail is an exception class, an error code or `panic`.
  A rejection by exception or panic counts as a rejection; the tables list them apart.
- `keyreject`: the public key could not be imported. That is a rejection, except when the key is well formed (L from
  1 to 9, defined typecodes, the right length): then the implementation does not support that key, and the vector
  counts as "not run".
- `na`: the vector cannot be passed through the implementation's interface (for example an HSS vector with L > 1 to
  an implementation of LMS alone, or a key length that the function does not take). Counted as "not run".

The LMS-only implementations (OpenSSL, `lms-signature`, `lms-go`) get a vector only when the HSS key says L = 1 and
the signature starts with Nspk = 0; the 4-byte prefixes are removed.

## Reading the output

- `run_lms.sh` prints, from `adapters/cross_lms.py`, one row per implementation (valid accepted / rejected, invalid
  rejected / ACCEPTED, acceptable accepted / rejected, not run, crashes or hangs, rejections by exception), then the
  same per file and per flag, the acceptable vectors one by one, every disagreement on a valid or invalid vector, and
  how many implementations agree on each vector. The only disagreements are the 64 invalid vectors that pyhsslms
  2.0.0 accepts.
- `run_lms_bouncycastle_old.sh` and `run_lms_more.sh` print, from `adapters/summarize_lms.py`, one block per version:
  the counts, the invalid vectors accepted and the valid vectors rejected (grouped by flag and comment, then listed
  by id), and the statuses with a detail. For Bouncy Castle it also counts the vectors whose status differs from 1.87.
  For `lms-go` it adds the counts over the files without SHAKE256 (it has no SHAKE256); for `hbs-lms` the counts over
  the five RFC 8554 files, because it uses other typecodes for the SHA-256/192 and SHAKE256 sets.
- The per-vector results are kept in `$WORK/lms/results*/res_<implementation>.txt`.

`logs/` has the output of our run of each script, unedited.

## Notes

- pyhsslms 2.0.1 is taken from PyPI (the wheel, sha256 pinned); `logs/run_lms.log` and the table in
  `vectors/e9/README.md` come from that wheel. An earlier run with the source repository of pyhsslms at commit
  `9c04adaa5eb0`, before 2.0.1 was on PyPI, gave the same per-vector results; its log is not in this repository. The
  files `pyhsslms.py` and `hsslms.py` of the wheel are identical to that commit; `compat.py` differs only in the branch
  for Python 2.
- OpenSSL is built from its master branch with `enable-lms` (LMS is disabled by default) and `no-module`.
- `run_lms_bouncycastle_old.sh` compiles `adapters/LmsBc.java` against each jar; when it does not compile (1.79 to
  1.85, where the classes are only in `org.bouncycastle.pqc.crypto.lms`) it uses `adapters/LmsBcOld.java`, the same
  code with the old imports.
- `hbs-lms` 0.2.0-alpha.1 is built from the same adapter with the version changed in `Cargo.toml` and its own lock
  file (`adapters/rust-hbs/Cargo-hbs-lms-0.2.0-alpha.1.lock`).
- Not run: SymCrypt (LMS only) and liboqs, whose LMS comes from hash-sigs. Only x86_64.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
