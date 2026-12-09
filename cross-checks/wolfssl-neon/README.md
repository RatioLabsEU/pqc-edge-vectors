# wolfSSL on ARM64 with NEON (E11, E12)

`run_wolfssl_neon.sh` runs E11 and E12 (ML-KEM decapsulation, the rounding of the message) against wolfSSL built for
ARM64 with its NEON assembly, in three released versions: 5.9.1 and 5.9.2, before the fix of wolfSSL pull request
11472 (`mlkem_to_msg_neon` used the lower limit 883 instead of 833), and 5.9.4, after it.

| Version | Tag | Commit |
|---|---|---|
| 5.9.1 | `v5.9.1-stable` | `1d363f3adceb` |
| 5.9.2 | `v5.9.2-stable` | `ac01707f552c` |
| 5.9.4 | `v5.9.4-stable` | `3c5eead44904` |

The script clones each tag and checks that it points to the commit above. Build: `configure --host=aarch64-linux-gnu
--enable-armasm --enable-cryptonly --enable-mlkem --enable-static --disable-shared --disable-examples
--disable-crypttests`, with `aarch64-linux-gnu-gcc`. The test program is linked statically and run with
`qemu-aarch64 -cpu max`. **This is user-mode emulation, not ARM64 hardware.** To show that the NEON code is the one
that runs, the script counts the `mlkem_*_neon` symbols in the binary and the blocks of `mlkem_to_msg_neon` that qemu
translates (`qemu -d in_asm`) while running E11 of ML-KEM-768.

Files: `mlkem_harness.h` (reads the vectors, calls the adapter, counts) and `mlkem_wolfssl.c` (the adapter: the
expanded key goes in with `wc_MlKemKey_DecodePrivateKey`, then `wc_MlKemKey_Decapsulate`).

## Usage

```
bash run_wolfssl_neon.sh [tag ...]      # default: v5.9.1-stable v5.9.2-stable v5.9.4-stable
```

`WORK` defaults to `${TMPDIR:-/tmp}/pqc-edge-vectors-work`. Everything is cloned and built under
`$WORK/wolfssl-neon`. The output goes to standard output and to `$WORK/wolfssl-neon/run_wolfssl_neon.log`, with paths
relative to `$WORK`.

## Requirements

`git`, `autoconf`, `automake`, `libtool`, `make`, `gcc-aarch64-linux-gnu` (with `aarch64-linux-gnu-nm`), `qemu-user`
(`qemu-aarch64`), `file`, `python3`.

## Time

About 11 minutes on our machine (10 cores, Linux under WSL2, with other builds running): three cross builds of
wolfSSL, then the runs under emulation, which take seconds. A second run, with the builds in place, takes under a
minute.

## How to read the output

Every vector is written as valid, because the test program only knows valid and invalid. The E11 and E12 vectors
other than the control are acceptable: an implementation may refuse the key. So:

- `valid fails ... (different result)`: wolfSSL returned another secret. That is the failure.
- `valid fails ... (error)`: wolfSSL refused the key. That is allowed (none in our run).
- The summary line of each file gives `expanded dk: N vectors, INVALID ACCEPTED=0, valid fails=N`; `seed` and
  `encaps` are 0 (these files have no such vectors).

## Our run

[`logs/run_wolfssl_neon.log`](logs/run_wolfssl_neon.log). In the three versions the binary has the 8 `mlkem_*_neon`
functions, and `mlkem_to_msg_neon` runs.

| Version | E11 (81 vectors) | E12 (45 vectors) |
|---|---|---|
| 5.9.1 | 27 give another secret: w = 833 and 882 at the four places, and the all-boundary vector near q/4, in each of the three files | 7 give another secret (2, 3 and 2 in the three files) |
| 5.9.2 | the same 27 | the same 7 |
| 5.9.4 | none | none |

No vector was refused.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
