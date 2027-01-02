# Cross-checks of E1 (SLH-DSA) and E7 (HashSLH-DSA and HashML-DSA)

These scripts run the SLH-DSA vectors of [`vectors/e1`](../../vectors/e1/) and the pre-hash vectors of
[`vectors/e7`](../../vectors/e7/) against independent implementations. Everything is downloaded and built under
`$WORK/slhdsa` (default `${TMPDIR:-/tmp}/pqc-edge-vectors-work`; set `WORK` to change it). Nothing is installed
system-wide and nothing is written in the repository.

Most of the work is done by the published harness `tests/slh-dsa` of
[RatioLabsEU/pqc-field-notes](https://github.com/RatioLabsEU/pqc-field-notes), which the scripts clone from GitHub at
commit `5b0fb83a779f` and run without changing its code. The harness runs the NIST ACVP vectors and some edge cases
of its own; the scripts put our vectors in the place of those edge cases (files `c/vectors/own_<set>.txt` for the C
part, directory `languages/vectors/own/` for the other languages), which the harness does not regenerate when they
exist. So every library first runs the ACVP vectors as a control, then ours.

| Script | What it runs | Time in our run (10 cores, shared with other jobs) |
|---|---|---|
| `run_slhdsa.sh` | the current versions pinned by the harness: the C and C++ libraries (part `c`), the acceptable HashSLH-DSA vectors (part `c-acceptable`), the other languages (part `languages`), HashSLH-DSA with `@noble/post-quantum` (part `noble`), and a quick pass through `node:crypto` (part `node`) | see below; the parts can run at the same time |
| `run_slhdsa_older.sh` | the C libraries at earlier releases: OpenSSL 3.5.0, wolfSSL 5.9.1, liboqs 0.15.0, Botan 3.6.0, leancrypto 1.7.0 | about 28 minutes on a loaded machine; 9 minutes (514 s) for the run in `logs/`, with the builds in place |
| `run_hashmldsa.sh` | HashML-DSA verification against wolfSSL (`511ea63482eb`) and SymCrypt (`286762b7730e`), and HashML-DSA verification and signing against `@noble/post-quantum` 0.7.1 | about 6 minutes |
| `run_slhdsa_liboqs_asan.sh` | a control with a defect that liboqs fixed in 0.17.0-rc1 (pull request 2587): liboqs 0.16.0 and 0.17.0-rc1 built with AddressSanitizer, on the E1 verification vectors | about 3 minutes |

## run_slhdsa.sh

```
bash run_slhdsa.sh                      # all parts: c c-acceptable languages noble node
bash run_slhdsa.sh c                    # one part
LANGS="go-circl java-bc" bash run_slhdsa.sh languages
```

Each part uses its own working directory for the harness, so parts can run at the same time (we ran them so).

- `c`: sphincsplus (`ef36d20ff358`, the baseline), OpenSSL (`354f1cf64842`), BoringSSL (`12cb59022ae9`), wolfSSL
  (`511ea63482eb`, modes `auto`, `no-avx512`, `no-avx2`), liboqs 0.16.0, Botan (`3a5a820fa54e`), leancrypto 1.9.1, with
  the build options of the harness. Our file per parameter set holds the E1 vectors and the valid and invalid
  HashSLH-DSA vectors (1,592 lines in all). `SIGGEN_SETS` is set to all 12 parameter sets so that our signing vectors
  of every set run; the harness then also signs its own ACVP sigGen vectors with the slow "s" sets. This is the long
  part: about 95 minutes in our first run on a loaded machine, 30 minutes for a second run with the builds kept.
- `c-acceptable`: the 216 acceptable HashSLH-DSA vectors (a pre-hash weaker than the parameter set), written as
  "valid", against the libraries with a pre-hash interface (sphincsplus, wolfSSL, liboqs, leancrypto, BoringSSL). In
  this part "valid rejected" and "refused by policy" are not discrepancies: they record what the library does. It
  copies the builds of part `c` when they exist. About 60 minutes in our run.
- `languages`: for each library, the ACVP sigVer control (harness part `verify`) and then our four files, each put
  in the place of the harness's own cases and run as harness part `own`: `e-verify` (sigVer, valid and invalid),
  `e-acceptable` (the acceptable HashSLH-DSA sigVer vectors written as valid: a rejection there is not a
  discrepancy), `e-sign-f` and `e-sign-s` (sigGen with the "f" and the "s" sets). The slow implementations
  (`python-slhdsa`, `dart-pqcrypto`) run neither the control nor `e-sign-s`; `python-pqcrypto` runs the control but
  not `e-sign-s`. Default list: `rust-slh01 rust-slh02 rust-fips205 rust-purecrypto go-circl go-gmsm go-trailofbits
  java-bc python-pqcrypto python-slhdsa dart-pqcrypto`. `csharp-bc` (needs the .NET 10 SDK) and `swift-sphincs` are
  accepted in `LANGS` and are not in the default list: they were run apart (see Notes). About 75 minutes in our first run (shared machine, builds included), 20 minutes once built.
- `noble`: `adapters/noble_hash.mjs` on the 24 HashSLH-DSA files, with `@noble/post-quantum` 0.7.1 and
  `@noble/hashes` 2.4.0 installed from the `package-lock.json` of the harness. Deterministic signatures are compared
  byte for byte. About 30 minutes (signing with the "s" sets in JavaScript).
- `node`: `adapters/node_crypto_slhdsa_verify.mjs` on the 36 E1 verification files, through the OpenSSL that Node.js
  carries (Node 26.14.0 has OpenSSL 3.5.9). A quick check, not part of the tables.

## Requirements

What the harness needs (see its README): Linux x86_64, git, curl, python3 with venv, gcc, g++ (C++20), cmake, make,
perl, autoconf, automake, libtool; for the other languages rustup and cargo, a JDK, Go 1.27, Node.js and npm (the
Dart SDK is downloaded and checked by the harness). `run_hashmldsa.sh` also needs cmake (SymCrypt). The ASan control
needs gcc with AddressSanitizer.

## Reading the output

The harness prints one line per library, parameter set, kind and interface:

```
OpenSSL 4.2.0-dev              SLH-DSA-SHA2-128s  sigVer external/pure OWN            vectors=45   pass=45  INVALID ACCEPTED=0 valid rejected=0  0.0 s
```

`OWN` lines are our vectors (the comment of each of our lines starts with "OWN E"); `NIST` lines are the ACVP control.
Any discrepancy is listed under the line with its tcId (ours are `E1-v<n>`, `E1-s<n>`, `E7-v<n>`, `E7-s<n>`, the
tcId of the vector file) and its comment. `no interface` counts vectors that the library cannot be given through its
public interface (for example a public key of the wrong length where the key is passed without a length, or a context
where there is no context parameter); `refused by policy` counts pre-hashes that the library refuses because they are
weaker than the parameter set. The other languages print the same per file, with `valid rejected`, `INVALID ACCEPTED`,
`different` (signatures) and `signatures not verifying`.

`run_hashmldsa.sh` prints per library and parameter set: vectors with a fixed result, how many agree, invalid
accepted, valid rejected, and for the acceptable vectors how many the library accepts, rejects or refuses (an argument
error before verifying). `run_slhdsa_liboqs_asan.sh` prints per parameter set either where AddressSanitizer stopped
(the last vector handed to the library and the first frames) or that there was no warning.

`logs/` has the output of our run of each script, and of each part of `run_slhdsa.sh` run separately. The logs of the
parts `c`, `languages` and `node` are from 2 January 2027, with the 48 files of E1; the others are from December 2026,
with its first 24 files. The harness
prints the date and time of each run and the machine load; paths under `$WORK` are printed as `$WORK/...`; nothing
else is edited.

## Notes

- `run_slhdsa_older.sh` changes, in a private copy of the harness under `$WORK`, only the lines that pin the library
  versions, and prints the changed lines. For wolfSSL (commit `1d363f3`, which the script pins as 5.9.1) the log shows
  that the harness's test program does not build (`wolfssl/options.h: No such file or directory`); the harness says so
  and goes on. leancrypto 1.7.0 is reported as "leancrypto 1.9.1" in every line because the
  harness's adapter carries that name. Signing runs on the harness's default sets only (the six "f" sets and the two
  128s sets).
- `run_hashmldsa.sh` builds wolfSSL and SymCrypt as `tests/major-libraries/run.sh` of the same repository does (its
  ML-DSA build of wolfSSL, and SymCrypt without FIPS post-processing).
- The ASan control hands each signature to liboqs in a heap buffer of exactly its length
  (`adapters/slhdsa_liboqs_exact.c`, which includes the published adapter unchanged).
- In a first run of `run_slhdsa_older.sh`, whose log is not in this repository, the harness's build of OpenSSL 3.5.0
  stopped with a compile error (`OPENSSL_API_COMPAT expresses an impossible API compatibility level`). Running the
  script again, which keeps the builds already made, built it; `logs/run_slhdsa_older.log` is a later run, with the builds in place.
- Bouncy Castle C# 2.7.0 and SwiftSPHINCS 3.5.0 were run apart, on a second machine that has the .NET 10 SDK (2 cores,
  Intel Xeon Platinum 8573C): `LANGS="csharp-bc swift-sphincs" bash run_slhdsa.sh languages`, 8 minutes. The log is
  `logs/run_slhdsa_languages_csharp_swift.log`: no discrepancy. Bouncy Castle C# has no interface for the internal
  function nor for a pre-hash other than the one each set fixes; SwiftSPHINCS accepts the 108 acceptable vectors.
- Not run: PQMagic.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
