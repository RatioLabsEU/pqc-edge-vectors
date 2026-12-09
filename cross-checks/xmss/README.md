# XMSS and XMSS^MT (E15)

`run_xmss.sh` runs the 396 vectors of E15 against these implementations:

| Part | Implementation | Version | Parameter sets it can run |
|---|---|---|---|
| `botan` | Botan | commit `3a5a820fa54e` from github.com/randombit/botan, `configure.py --minimized-build` with the `xmss` module | the 4 XMSS sets (no XMSS^MT) |
| `wolfssl` | wolfSSL, its own XMSS code (`--enable-xmss`) | `v5.9.4-stable` (`3c5eead44904`) and its main branch at `e124e612296c` | all 8 |
| `liboqs` | liboqs, `OQS_ENABLE_SIG_STFL_XMSS=ON` | 0.15.0 (`97f6b86`), 0.16.0 (`5a1a854`) and 0.17.0-rc1 (`7a3ace8`) | the 4 XMSS sets and XMSSMT-SHA2_20/2_256 |
| `reference` | The reference implementation of the authors of RFC 8391, [XMSS/xmss-reference](https://github.com/XMSS/xmss-reference) | commit `171ccbd26f09` | all 8, on the valid vectors and the index-alias vectors only (84 vectors) |
| `bc` | Bouncy Castle | 1.87: `bcprov-jdk18on-1.87.jar` from Maven Central, checked against the `.sha1` file published next to it | all 8 |
| `bc-main` | Bouncy Castle, main branch | commit `156bb51` (not released), the sources of its `core` module compiled with `javac` | all 8 |
| `liboqs-asan` | liboqs with AddressSanitizer | 0.15.0 (`97f6b86`) and 0.16.0 | as `liboqs` |

`liboqs-asan` is a control with a defect that liboqs fixed in 0.16.0. Each key and each signature is passed in a
buffer of its exact length.

`to_text.py` writes the vectors one per line (it takes the OID of each parameter set from `generators/xmss_ref.py`);
each adapter prints `<id> valid | invalid[:detail] | keyreject[:detail] | na[:why]`; `compare.py` compares that with
the expected results. The C and C++ adapters read the vectors with `xmss_lines.h`, which allocates every buffer with
exactly its length. `XmssBc.java` is compiled once against the 1.87 jar and once against the classes of the main
branch.

| Adapter | Interface |
|---|---|
| `xmss_botan.cpp` | `XMSS_PublicKey` from the raw key and `PK_Verifier`. Botan takes the parameter set from the OID in the key |
| `xmss_wolfssl.c` | `wc_XmssKey_SetParamStr` with the name of the set under test, `wc_XmssKey_ImportPubRaw`, `wc_XmssKey_Verify` |
| `xmss_liboqs.c` | `OQS_SIG_STFL_new` with the name of the set, `OQS_SIG_STFL_verify`. The public key goes as a pointer without a length, so a key of another length cannot be passed (`na:pklen`) |
| `xmss_reference.c` | `xmss_sign_open` and `xmssmt_sign_open`, which take the parameter set from the OID in the key. The script gives it only the valid vectors and the index-alias vectors; it is not given malformed keys or signatures |
| `XmssBc.java` | `XMSSSigner` and `XMSSMTSigner`, with the parameters of the set under test (`lookupByOID`) and `Builder.withPublicKey` |

## Usage

```
bash run_xmss.sh [botan] [wolfssl] [liboqs] [reference] [bc] [bc-main] [liboqs-asan]      # no arguments: all seven
```

`WORK` defaults to `${TMPDIR:-/tmp}/pqc-edge-vectors-work`. Everything is downloaded and built under `$WORK/xmss`. The
output goes to standard output and to `$WORK/xmss/run_xmss.log`, with paths relative to `$WORK`.

## Requirements

`git`, `curl`, `python3`, `gcc` and `g++` with C++20 and AddressSanitizer, `make`, `cmake`, `autoconf`, `automake`,
`libtool`, and a JDK (`javac` and `java`; we used OpenJDK 21).

## Time

About 70 minutes in our first run, from nothing (10 cores, Linux under WSL2, with other builds running): most of it
the builds of liboqs (each builds the whole library), then Botan, the two wolfSSL builds and the `javac` build of the
Bouncy Castle sources. The vectors themselves run in seconds. The log in `logs/` is from a later run with those builds
in place, which took 2 minutes. Run one part at a time to save time (`bash run_xmss.sh botan`).

## How to read the output

One block per implementation:

- `parameter sets run`: the sets whose vectors were passed, with the number of vectors of each.
- Counts per expected result and outcome: `valid ok`, `invalid ok`, `acceptable accepts`, `acceptable rejects`, and
  the discrepancies `VALID REJECTED` and `INVALID ACCEPTED`, each listed below with its id (`<file>#<tcId>`), flags and
  comment.
- `acceptable, by flag`: what the implementation did with each kind of acceptable vector.
- `not run`: vectors that could not be passed (`na:xmssmt`: Botan has no XMSS^MT; `na:set`: liboqs does not have the
  set; `na:pklen`: liboqs cannot take a key of another length).
- `liboqs-asan` adds `memory-checker reports: N vectors`, grouped by the flag of the vector, the kind of report and
  the first function of liboqs in the stack, and lists those vectors.

## Our run

[`logs/run_xmss.log`](logs/run_xmss.log).

| Implementation | Sets run | Valid accepted | Invalid rejected | Acceptable |
|---|---|---|---|---|
| Botan `3a5a820fa54e` | 4 XMSS | 32 of 32 | 113 of 113 | rejects all 44 |
| wolfSSL 5.9.4 and main branch `e124e612296c` | all 8 | 68 of 68 | 226 of 230 | accepts 78, rejects 20 |
| liboqs 0.16.0 and 0.17.0-rc1 | 4 XMSS and XMSSMT-SHA2_20/2_256 | 41 of 41 | 124 of 128 | accepts 1, rejects 52 |
| liboqs 0.15.0 | the same | 41 of 41 | 119 of 128 | accepts 14, rejects 39 |
| xmss-reference `171ccbd26f09`, 84 vectors | all 8 | 68 of 68 | 4 of 8 | accepts 4, rejects 4 |
| Bouncy Castle 1.87 | all 8 | 34 of 68 | 230 of 230 | accepts 39, rejects 59 |
| Bouncy Castle main branch `156bb51` | all 8 | 68 of 68 | 230 of 230 | accepts 74, rejects 24 |

- The four invalid vectors that wolfSSL, liboqs and the reference implementation accept are the XMSS tree-address
  alias vectors (`LeafIndexAlias`, tcId 34 of each XMSS file). See `vectors/e15/README.md`.
- The 34 valid vectors that Bouncy Castle 1.87 rejects are all the valid vectors of the four 192-bit sets. Its main
  branch accepts them.
- liboqs: 20 vectors whose key has another length cannot be passed (`na:pklen`), and 154 are of sets it does not have.

- liboqs 0.15.0, plain build: besides the four alias vectors it accepts the signature one byte short (tcId 24 of
  each XMSS file, tcId 27 of the XMSS^MT file). It reads one byte past the end of the buffer; the result depends on
  what the memory holds there. Among the acceptable vectors it accepts the 8 with the OID of the other hash function
  and the 5 with a trailing byte, which 0.16.0 rejects.

The control (`liboqs-asan`): 0.15.0 gives a report on 47 vectors, each a `heap-buffer-overflow` on a read: the 26
with a signature of the wrong length (tcId 24 to 28 of each XMSS file, 27 to 32 of the XMSS^MT file), the 11 whose key
has the OID of a set of another height, 9 whose key has the OID of a set of another length, and the XMSS signature
under an XMSS^MT key (tcId 53). The log lists them. 0.16.0 gives none. The run sets `suppress_equal_pcs=0`: without it
AddressSanitizer reports each code location once, and the same run shows 7 vectors.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
