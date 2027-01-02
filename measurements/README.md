# Measurements

How much the vectors of this repository add to the public ones, measured three ways. The scripts are Python,
standard library only, and deterministic. Each output file next to a script is the output of our own run.

All three inject one fault at a time into our reference implementations (`../generators/`) and run every collection
of vectors through the faulty implementation. A collection detects a fault if some vector gets a result other than
its expected one. `acceptable` vectors do not count, except in E11 and E12, where returning a value other than the
expected shared secret counts.

## 1. What the public vectors exercise

| Script | Output | What it measures |
|---|---|---|
| `coverage_compress.py` | `coverage_compress.txt` (Wycheproof), `coverage_compress_own.txt` (E11 and E12) | The input values that reach each `Compress` and `Decompress` of ML-KEM, and how far `w` goes from 0 and from q/2 in the decapsulations that succeed |
| `coverage_decompose.py` | `coverage_decompose.txt` (Wycheproof), `coverage_decompose_own.txt` (E4, E10 and E13) | How many of the edges of `Decompose` (ML-DSA) the verification vectors of a collection reach |
| `coverage_power2round.py` | `coverage_power2round.txt` | How many of the keys generated from the seeds of the Wycheproof `sign_seed` files reach each of the two edges of `Power2Round` |

## 2. Defects that have existed

[`REAL_DEFECTS.md`](REAL_DEFECTS.md) lists 27 functional defects documented in public sources, each modelled as one
fault. The rounds are `ROUND=real` of `mutants_mlkem.py`, `mutants_mldsa.py` and `mutants_slhdsa.py`.

## 3. Faults written without seeing the vectors

`blind/` holds 48 variants of ML-KEM and of ML-DSA verification, each with one plausible defect, meant to survive
ordinary round-trip tests. In `blind/selftest.txt`, 47 get every honest input of the self-test right and one fails 3
of 108. The descriptions of three of the ML-DSA variants say that they fail with honest inputs of a rare kind; valid
public vectors detect those three (`mutants_blind.md`). They were written from the reference implementations and the standards alone, with no
access to any test vector, public or ours. `blind/selftest.py` checks that the clean variant agrees with the
references and that each faulty one differs from them on some input (`blind/witnesses.py`).
`mutants_blind.py` runs them: output `mutants_blind.md`.

After the first run, two vectors per parameter set were added to E10 for a gap it showed in both collections (the
last byte of the hint padding). `mutants_blind.md` is the run with those vectors: public vectors 40, ours 33, together
46. `mutants_blind_before.md` is the same script on a copy of `vectors/` in which tests 17 and 18 of the three E10
files are removed, that is, the vectors as they were when the variants were written: public vectors 40, ours 31,
together 45.

## 4. Faults written by us

Regression measures: the faults were written by the authors of the vectors, so they say that a vector class is not
redundant, not how many unknown defects it would catch.

| Script | Rounds (`ROUND=`) | Collections compared |
|---|---|---|
| `mutants_mlkem.py` | general, `real` | Wycheproof; E3, E2c, E11, E12 |
| `mutants_mldsa.py` | general, `real`, `fine`, `lenient` | Wycheproof; E4, E7, E10, E13 |
| `compare_pr291.py` | one | The same, plus the vectors of C2SP/wycheproof pull request 291 (work of others, not merged when we ran it) |
| `mutants_slhdsa.py` | general, `real`, `lenient` | NIST ACVP sigVer; E1, E7 |
| `pruning_slhdsa.py` | one | The smallest subset of E1 and E7 that detects the same faults |
| `mutants_lms.py` | general, `lenient` | Botan's test data, NIST ACVP and Mbed TLS test data ([`LMS_PUBLIC_DATA.md`](LMS_PUBLIC_DATA.md)); E9 |
| `mutants_xmss.py` | one | Botan's test data; E15 |
| `xmss_root_changed.py` | one | None: it shows that a root compared only in part can be detected in XMSS, with a signature made with one byte of the root changed in the key (output in `xmss_root_changed.txt`) |
| `mutants_composite.py` | one | E8 (there are no public negative vectors) |
| `pruning_composite.py` | one | The smallest subset of E8 that detects the same faults |

## Running

Each script prints its usage. They take the directory `../vectors` and the public data they compare with: a clone of
[C2SP/wycheproof](https://github.com/C2SP/wycheproof) (our runs used commit `c0cfeee06548`), the NIST ACVP SLH-DSA
and LMS files, Botan's test data and the Mbed TLS test data. The docstring of each script says which files and where
they come from. The slow ones are the SLH-DSA rounds (minutes with 8 processes).
