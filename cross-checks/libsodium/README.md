# libsodium

`run_libsodium.sh` runs the families of this repository that libsodium implements, in three builds of libsodium:

| Build | Commit | ML-KEM-768 | X-Wing | ML-DSA-44 | SLH-DSA-SHA2-128s |
|---|---|---|---|---|---|
| 1.0.22 release (`1.0.22-RELEASE`) | `77e1ce5d6dee` | yes | yes | not in this version | not in this version |
| stable branch | `1da488cd0f92` | yes | yes | not in this branch | not in this branch |
| main branch | `49110d93e038` | yes | yes | yes | yes |

The two branch commits are the ones we ran: they have the fix of `poly_tomsg` (libsodium commit `769cda104fd5`), and
the main branch adds ML-DSA-44 and SLH-DSA-SHA2-128s, not yet in a release.

| Family | Vectors | Adapter |
|---|---|---|
| ML-KEM-768: E3, E2c, E11, E12 | 269 | `tests/c-libraries/mlkem_libsodium.c` of [pqc-field-notes](https://github.com/RatioLabsEU/pqc-field-notes) (commit `5b0fb83`), unchanged |
| X-Wing: E14 | 48 | `xwing_libsodium.c`, compared with `../xwing/compare.py` |
| ML-DSA-44: E4, E10, E13 | 416 | `mldsa_libsodium.c`, with `tests/c-libraries/mldsa_harness.h` of pqc-field-notes |
| SLH-DSA-SHA2-128s: E1 | 56 lines | `slhdsa_libsodium.c`, with `tests/slh-dsa/c/slhdsa_harness.h` of pqc-field-notes |

The ML-KEM and ML-DSA vectors are converted as `../harnesses` does: `../harnesses/overlay.py`, then the converters of
`tests/c-libraries`. E1 is converted by `e1_to_text.py` into the format of `tests/slh-dsa/c`.

Before our vectors, ML-DSA-44 and SLH-DSA-SHA2-128s run the public ones: Wycheproof `mldsa_44_verify_test.json`
(commit `c0cfeee06548`) and NIST ACVP (ACVP-Server commit `975de31eb83d`, SLH-DSA keyGen, sigGen and sigVer). A failure
on our vectors would not count if the library failed the public ones.

## Usage

```
bash run_libsodium.sh
```

`WORK` defaults to `${TMPDIR:-/tmp}/pqc-edge-vectors-work`. Everything is cloned and built under `$WORK/libsodium`; the
test programs of pqc-field-notes are cloned into `$WORK/pqc-field-notes`. The output goes to standard output and to
`$WORK/libsodium/run_libsodium.log`, with paths relative to `$WORK`.

## Requirements

`git`, `gcc`, `make`, `autoconf`, `automake`, `libtool` (the branches have no `configure` script), `python3`.

## Time

About 7 minutes on our machine (10 cores, Linux under WSL2, with other work running), most of it the three builds and
the ACVP signing vectors. A second run, with the builds in place, takes under a minute; the log in `logs/` is from
such a run.

## How to read the output

- ML-KEM: one summary line per build, `seed` (0, no family of that kind), `encaps` (E3) and `expanded dk` (E2c, E11,
  E12). The E2c detail lines are left out: libsodium does not check the hash stored in an expanded key, so it accepts
  the 38 invalid E2c keys (`INVALID ACCEPTED=38`; see `vectors/e2c/README.md`). E11 and E12 are written as valid with
  the mark `E11-ACCEPTABLE` or `E12-ACCEPTABLE`: `(different result)` means another secret, which is the failure. The
  `code:` line shows the rounding line of `poly_tomsg` in each build.
- X-Wing: counts per result and outcome. `acceptable refuses` is allowed. libsodium takes fixed-size arrays, so the
  eight IncorrectLength vectors cannot be passed and are counted as rejected (`ERR:size`).
- ML-DSA-44: `vectors=N INVALID ACCEPTED=N valid rejected=N`. `not applicable` counts the Wycheproof vectors that the
  fixed-size interface cannot take.
- SLH-DSA: one line per kind of vector. libsodium signs only with fresh randomness, so every signature is checked by
  verifying it (`random, checked by verifying`). `no interface`: pre-hash, the internal interface, or a length the
  fixed-size interface cannot take.

## Our run

[`logs/run_libsodium.log`](logs/run_libsodium.log):

- ML-KEM-768: 1.0.22 gives another secret in 6 vectors, 5 of E11 and 1 of E12, all with w = 2497. The stable and main
  branches, in none. All three accept the 38 invalid E2c keys and pass E3.
- X-Wing: the three builds give the 19 valid results, reject the 11 invalid vectors and refuse the 18 acceptable ones.
- ML-DSA-44 (main branch): 173 Wycheproof vectors and 416 of ours, no failure.
- SLH-DSA-SHA2-128s (main branch): 34 ACVP vectors with an interface and 48 of ours, no failure.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
