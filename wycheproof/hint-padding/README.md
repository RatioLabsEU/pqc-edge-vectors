# Hint padding in ML-DSA: one vector per parameter set for C2SP/wycheproof

What is needed to rebuild, from this repository, the three vectors proposed for
`testvectors_v1/mldsa_{44,65,87}_verify_test.json` of [C2SP/wycheproof](https://github.com/C2SP/wycheproof): a valid
signature in which the last padding byte of the hint section (index byte ω − 1) is 1 instead of 0. It is tcId 17 of
each file of [`vectors/e10`](../../vectors/e10/).

| File | What it is |
|---|---|
| `make_envelope.py` | Builds the three `vectorgen add` envelopes from the E10 files and the Wycheproof files they go into. Output of our run: `make_envelope.log` |
| `envelope_mldsa_44.json`, `envelope_mldsa_65.json`, `envelope_mldsa_87.json` | The envelopes: the group template, the test without `tcId`, and no notes (the flag is one Wycheproof already defines) |
| `apply.sh` | Clones Wycheproof at commit `c0cfeee06548`, applies the envelopes with `vectorgen add` and runs the checks of its vectorlint workflow: `vectorgen fmt --check`, `vectorgen lint`, `go test ./...`, twistcheck and schemagen. Output of our run: `apply.log`; the resulting change: `hint-padding.diff` |
| `selftest_merged.py` | Runs every test of the three merged files, old and new, through our reference verifier. Output of our run: `selftest_merged.log` |
| `compare_with_wycheproof.py` | How the vector relates to the hint tests Wycheproof already has, and which measured faults it detects. Output of our run: `compare_with_wycheproof.log` |

## Running

```
python3 make_envelope.py ../../vectors/e10 <wycheproof>/testvectors_v1
bash apply.sh
python3 -B selftest_merged.py <merged testvectors_v1> ../../generators
```

`make_envelope.py` and `selftest_merged.py` need Python 3.10 or later and nothing else. `apply.sh` needs git and
Go 1.27 or later.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
