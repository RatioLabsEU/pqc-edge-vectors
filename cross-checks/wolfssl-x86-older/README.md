# Released versions of wolfSSL on x86_64 (E11, E12)

`run_wolfssl_x86_older.sh` runs E11 and E12 (ML-KEM decapsulation, the rounding of the message) against seven released
versions of wolfSSL built for x86_64 with its assembly (`--enable-intelasm`): the six before the fix of wolfSSL pull
request 11472 (`mlkem_to_msg` with −831 instead of −832) and 5.9.4, which has it. Five of the six (5.8.0 to 5.9.1) are also before the
fix of pull request 10430 (the mask of `Decompress_5`, ML-KEM-1024), which is in 5.9.2.

| Version | Tag | Commit |
|---|---|---|
| 5.8.0 | `v5.8.0-stable` | `b077c81eb635` |
| 5.8.2 | `v5.8.2-stable` | `decea12e2238` |
| 5.8.4 | `v5.8.4-stable` | `59f4fa568615` |
| 5.9.0 | `v5.9.0-stable` | `922d04b3568c` |
| 5.9.1 | `v5.9.1-stable` | `1d363f3adceb` |
| 5.9.2 | `v5.9.2-stable` | `ac01707f552c` |
| 5.9.4 | `v5.9.4-stable` | `3c5eead44904` |

The script clones each tag and checks that it points to the commit above. Build: `configure --enable-intelasm
--enable-mlkem --enable-static --disable-shared --disable-examples --disable-crypttests`. wolfSSL chooses its x86_64
code at run time from the CPU flags; the log gives the flags of the machine and the number of `mlkem_*_avx2` functions
linked into the test program. The adapter and the harness are the ones of [`../wolfssl-neon`](../wolfssl-neon/)
(`mlkem_wolfssl.c`, `mlkem_harness.h`).

## Usage

```
bash run_wolfssl_x86_older.sh [tag ...]      # default: the seven tags above
```

`WORK` defaults to `${TMPDIR:-/tmp}/pqc-edge-vectors-work`. Everything is cloned and built under
`$WORK/wolfssl-x86-older`. The output goes to standard output and to
`$WORK/wolfssl-x86-older/run_wolfssl_x86_older.log`, with paths relative to `$WORK`.

## Requirements

Linux x86_64 with AVX2; `git`, `autoconf`, `automake`, `libtool`, `make`, `gcc` (with `nm`), `python3`.

## Time

About 5 minutes on each of our two machines (10 cores and 2 cores): seven builds of wolfSSL; the vectors run in
seconds.

## How to read the output

Every vector is written as valid, because the test program only knows valid and invalid. The E11 and E12 vectors other
than the control are acceptable: an implementation may refuse the key. So:

- `valid fails ... (different result)`: wolfSSL returned another secret. That is the failure.
- `valid fails ... (error)`: wolfSSL refused the key. That is allowed (none in our runs).
- The summary line of each file gives `expanded dk: N vectors, INVALID ACCEPTED=0, valid fails=N`; `seed` and
  `encaps` are 0 (these files have no such vectors).

## Our runs

Two logs, both of 8 December 2026:

- [`logs/run_wolfssl_x86_older_avx2.log`](logs/run_wolfssl_x86_older_avx2.log): a processor with AVX2 and without
  AVX-512 (AMD Ryzen 5 5500U).
- [`logs/run_wolfssl_x86_older_avx512.log`](logs/run_wolfssl_x86_older_avx512.log): a processor with AVX-512 (Intel
  Xeon Platinum 8573C).

The two give the same result on every vector.

Vectors that give another secret, by tcId. No vector was refused.

| Versions | E11, ML-KEM-512 and -768 | E11, ML-KEM-1024 | E12, ML-KEM-512 | E12, ML-KEM-768 | E12, ML-KEM-1024 |
|---|---|---|---|---|---|
| 5.8.0, 5.8.2, 5.8.4, 5.9.0, 5.9.1 | 10: 2 to 5, 14 to 17, 26, 27 | 9: 2, 14 to 17, 19, 20, 26, 27 | 3: 2, 14, 15 | 2: 2, 14 | 3: 2, 8, 14 |
| 5.9.2 | the same 10 | 10: 2 to 5, 14 to 17, 26, 27 | 3: 2, 14, 15 | 2: 2, 14 | 2: 2, 14 |
| 5.9.4 | none | none | none | none | none |

- In E11, vectors 2 to 5 have w = 833 and vectors 14 to 17 have w = 2496; 26 and 27 have every coefficient on a
  boundary. The vectors with w = 882, 883, 832 and 2497 pass in 5.9.2. These are the two values of pull request 11472.
- In ML-KEM-1024 the failing set changes between 5.9.1 and 5.9.2, the release with the fix of pull request 10430: up to
  5.9.1, E11 vectors 19 and 20 (w = 832 at a coefficient in lane 7 of 8 and in lane 15 of 16) and E12 vector 8 fail,
  and E11 vectors 3, 4 and 5 (w = 833 at coefficients in lane 7 of 8) do not.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
