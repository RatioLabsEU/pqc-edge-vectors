# Public data read by mutants_lms.py

`mutants_lms.py` reads, besides `vectors/e9/`, Botan's test data and a directory of public files that are not part of
this repository. The public data directory, given as the fourth argument, has this layout:

```
acvp/LMS-sigVer-1.0/internalProjection.json
acvp/LMS-sigVer-SP800-208/internalProjection.json
mbedtls/test_suite_lms.data
mbedtls/test_suite_lmots.data
```

| Collection | File | Origin | SHA-256 | Used | Left out |
|---|---|---|---|---|---|
| RB | `src/tests/data/pubkey/hss_lms_verify.vec` | Botan, commit `3a5a820fa54e` | `ae72001ab3fbb3c394689dc67a41d13edeb927a6c3775bec152f1f66342ae9fe` | 5 (test cases 1 and 2 of RFC 8554; the SHA-256/192, SHAKE256/192 and SHAKE256/256 cases of RFC 9858) | 0 |
| RB | `src/tests/data/pubkey/hss_lms_invalid.vec` | Botan, commit `3a5a820fa54e` | `2e27060a58900e337183190cea32bdd8fc8050ff96816f0da6169c449af3e42f` | 3 | 1 (bytes at the end: "acceptable" in our reading) |
| ACVP | `gen-val/json-files/LMS-sigVer-1.0/internalProjection.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/975de31eb83d87039ec88934fdc47d8c312b892d/...` | `298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd` | 8 (LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W1 and M24_H10/N24_W2; 2 valid and 6 invalid) | 0 |
| ACVP | `gen-val/json-files/LMS-sigVer-SP800-208/internalProjection.json` | the same, same commit | `015bb30cb60d4fb24bc69d0cb074965c5fd10d1c70b01d09a5914d4947e2dedf` | 8 (the same sets) | 0 |
| MB | `tests/suites/test_suite_lms.data` | `https://raw.githubusercontent.com/Mbed-TLS/TF-PSA-Crypto/v1.3.0/...` (tag v1.3.0 = commit `1161f3fc92b07e4d9f88a80ea735891de20308a7`) | `6330f5b0d15f0597a9ec30ad87808bde9038c39a27ca89d13f1ebaf327bc7fc4` | 13 (`lms_verify_test`) | 0 |
| MB | `tests/suites/test_suite_lmots.data` | the same | `db76cb53996de311ea95f61fc3e7b6033fef77b2f6b95adcec0ef2d51e665c27` | 6 (`lmots_verify_test`) | 0 |
| MBd | (derived) | the functions `lms_verify_test` and `lmots_verify_test` of the `.function` files of the same tag | — | 10,190 + 3,382 | — |

ACVP (at the pinned commit and at `c719d09ba78c` on its main branch) only has the two SHA-256/192 sets above; the
negatives are its generic mutations ("modify message", "modify signature", "modify signature header"). They are
single-tree LMS: they go through Algorithm 6. Mbed TLS only uses LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W8; its LMS
cases go through Algorithm 6 and its LM-OTS cases through Algorithm 4a.

**Control:** the reference without a fault agrees with the expected result of all 14,936 vectors (RB 8, ACVP 16,
MB 19, MBd 13,572, E9 1,321 without the "acceptable" ones). 0 disagreements.
