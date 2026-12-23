# ML-KEM and ML-DSA private keys in PKCS #8: the three forms, and keys that are not one of them

Import of a private key in PKCS #8 (`OneAsymmetricKey`), for ML-KEM (RFC 9935) and ML-DSA (RFC 9881). Both RFCs
define the private key as a CHOICE of three forms: `seed`, `expandedKey`, or `both`. The vectors give each form
well-formed, the `both` form with two halves that do not match, an expanded key that no seed generates, and encodings
that are not one of the three forms. Schema: [`schemas/private_key_pkcs8_schema.json`](../../schemas/private_key_pkcs8_schema.json).

These are vectors of a key format, not of the primitive: nothing here tests decapsulation, signing or verification
beyond using a key that was loaded.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `mlkem_512_private_key_pkcs8_test.json` | 28 | 3 | 20 | 5 |
| `mlkem_768_private_key_pkcs8_test.json` | 28 | 3 | 20 | 5 |
| `mlkem_1024_private_key_pkcs8_test.json` | 28 | 3 | 20 | 5 |
| `mldsa_44_private_key_pkcs8_test.json` | 29 | 3 | 19 | 7 |
| `mldsa_65_private_key_pkcs8_test.json` | 29 | 3 | 19 | 7 |
| `mldsa_87_private_key_pkcs8_test.json` | 29 | 3 | 19 | 7 |
| Total | 171 | 18 | 117 | 36 |

Each test has `privateKeyPkcs8` (the DER encoding) and, where the key has that half, `publicKeyFromSeed` and
`publicKeyFromExpanded`: the public key that each half gives. A harness that can read the public key of the loaded
key learns from them which half was used.

| Vectors per file | Result | Content |
|---|---|---|
| 3 | valid | The seed form, the expandedKey form, and the both form with the expanded key that the seed generates |
| 4 (ML-KEM), 5 (ML-DSA) | acceptable | The both form with an expanded key that the seed does not generate (flag `SeedExpandedMismatch`): generated from another seed; differing in one part only: `z`, the first coefficient of the secret vector, or the stored H(ek) in ML-KEM; `K`, `tr`, the first coefficient of `s1`, or of `t0` in ML-DSA |
| 1 (ML-KEM), 2 (ML-DSA) | acceptable | The expandedKey form with a key that no seed generates (flag `InconsistentExpandedKey`): the first coefficient of the secret vector changed in ML-KEM, with the stored H(ek) right; one bit of `tr`, or the first coefficient of `t0`, changed in ML-DSA |
| 1 (ML-KEM only) | invalid | The expandedKey form with one bit of the stored H(ek) changed (flag `HashCheck`) |
| 8 | invalid | A component of the wrong size (flag `WrongSize`): the seed one byte short or long, the expanded key one byte short or long, and in the both form a short seed, a short expanded key, an empty seed and an empty expanded key |
| 7 | invalid | Not an encoding of the CHOICE (flag `WrongEncoding`): the seed in a plain OCTET STRING, the expanded key under the tag of the seed, the both form with its components in the other order, with the seed under the tag `[0]`, with only the seed, a byte after the seed form, and a third OCTET STRING in the both form |
| 4 | invalid | The expandedKey form and the both form under the algorithm identifier of each of the two other parameter sets (flag `WrongParameterSet`) |

## What the texts say

Read on 4 December 2026 at rfc-editor.org.

| Case | Text | Result |
|---|---|---|
| One of the three forms, and the halves match | RFC 9881, Section 6, and RFC 9935, Section 6 | valid |
| The both form, and the halves do not match | RFC 9881, Section 8.2, and RFC 9935, Section 8: the recipient SHOULD check that the expanded key is the one the seed generates; "If the check is done and the seed and the expandedKey are not consistent, the recipient MUST reject the private key as malformed". A recipient that does not check still conforms, and the texts do not say which half it then uses | acceptable: refuse it, or load it |
| An expanded key alone that no seed generates | No MUST. Appendix C.4 of both RFCs gives examples and says that only an implementation that regenerates the public key would notice | acceptable |
| An expanded ML-KEM key alone whose stored H(ek) is wrong | FIPS 203, Section 7.3, makes the hash check mandatory before the key is used; RFC 9935, Section 8, recalls it | invalid. An implementation that loads the key and refuses to decapsulate with it meets FIPS 203 |
| Another size or tag, another order, bytes after the key, the identifier of another parameter set | The ASN.1 type of Section 6: each component has a fixed SIZE | invalid |

## What the public vectors already cover

Wycheproof has no vectors of this kind for these two algorithms. Its issue 184 asks for private keys in PKCS #8, and
its pull request 272, open when we looked on 23 December 2026, adds valid seed-form keys for ML-KEM. The malformed
keys and the inconsistent ones are not covered there.

## How the vectors were made

Generator `generators/gen_e5_private_key_formats.py`, on the pure-Python references `generators/mlkem_ref.py` and
`generators/mldsa_ref.py`. Standard library only; deterministic (every byte comes from SHAKE-256 of a fixed label).
The DER encoding has the lengths and headers of the examples in Appendix C.4 of the two RFCs.

    python3 generators/gen_e5_private_key_formats.py vectors/e5

## Cross-checks

Script, adapters and log: [`cross-checks/pkcs8-private-keys`](../../cross-checks/pkcs8-private-keys/). The log is
from 23 December 2026, on x86_64 (AMD Ryzen 5 5500U, Linux under WSL2). Each key is imported and, when it loads, used:
ML-KEM encapsulates to each candidate public key and decapsulates with the loaded key; ML-DSA signs a fixed message
and verifies under each candidate public key. Every valid vector also has a negative control, the public key of
another key, which fails in every library. The 18 valid keys load and work in every form that each library offers.

| Implementation | Forms it offers | Acceptable (36) | Invalid (117) |
|---|---|---|---|
| OpenSSL 4.1.1 (`e6d19b7ea820`) and 3.5.10 (`938b2b47eb2a`) | The three, ML-KEM and ML-DSA | Refuses the 36 | Rejects the 117 |
| Botan 3.14.1 (`01af88c039fc`) | The three, ML-KEM and ML-DSA | Refuses the 36 | Rejects the 117 |
| BoringSSL `887a56d68bde` | The seed form only; no ML-KEM-512 | Refuses them: it does not offer the form | Rejects all those of the sets it offers |
| Go 1.27.4 `crypto/x509` | The seed form only, ML-DSA only | Refuses the 21: it does not offer the form | Rejects the 57 |
| RustCrypto `ml-kem` 0.3.8 and `ml-dsa` 0.1.3 | The seed form only | Refuses the 36: it does not offer the form | Rejects the 117 |
| AWS-LC v5.19.0 (`99ba05918ab9`) | The three, ML-KEM and ML-DSA | ML-KEM: refuses the 15. ML-DSA: loads the both form whose halves differ only in `K` (3) and refuses the other 18 | ML-KEM: rejects the 60. ML-DSA: loads 6 and rejects 51 |
| wolfSSL v5.9.6-stable (`e45c9bb894c6`) | The three for ML-DSA; no PKCS #8 for ML-KEM | ML-DSA: loads the 21. In the both form it uses the seed | ML-DSA: loads 9 and rejects 48 |
| Bouncy Castle 1.87 | The three, ML-KEM and ML-DSA | Loads 6, the expandedKey form alone: with the secret vector changed (ML-KEM) and with `t0` changed (ML-DSA). Refuses the other 30 | Loads 6 and rejects 111 |

No library loads an acceptable key with a public key that is not the one of one of its two halves.

The invalid keys that are loaded, all of them usable afterwards with the public key of the key they were made from:

- **AWS-LC, ML-DSA** (two per file): the seed form followed by one more byte, and the both form followed by a third
  OCTET STRING. Its ML-KEM reader rejects both. This is the subject of pull request 3582 of its own repository
  ("ML-DSA: reject trailing data in PKCS#8 private keys and check seed consistency bytewise"), open when we looked
  on 23 December 2026.
- **wolfSSL, ML-DSA** (three per file): the both form with the expanded key one byte short, with an empty expanded
  key, and with an empty seed. With a seed present it generates the key from the seed and does not look at the
  expanded key; its code says so (`wolfcrypt/src/wc_mldsa.c`, in 5.9.6: "The seed is the source of truth and any
  expanded key alongside it is discarded"). Without a seed it uses the expanded key.
- **Bouncy Castle** (one per file, ML-KEM and ML-DSA): the seed in a plain OCTET STRING. Its code reads it on
  purpose and calls it one of the "pre-RFC forms of the seed" (`PrivateKeyFactory.java`, in 1.87).

What the lenient libraries do with the acceptable keys, as the log records it:

- wolfSSL, the both form with halves that do not match: the signature verifies with the public key of the seed, and
  not with the one of the expanded key when the two differ.
- wolfSSL, the expandedKey form alone: with `tr` changed the key loads and its signatures verify under no candidate
  key; with `t0` changed they verify.
- Bouncy Castle, the expandedKey form alone: the ML-KEM key with the secret vector changed loads and decapsulates to
  another secret than the encapsulation; the ML-DSA key with `t0` changed loads and its signatures verify.

## What this family has found

No defect of our own. The vectors separate the libraries that accept only the encodings of the RFCs (OpenSSL, Botan,
BoringSSL, Go, RustCrypto) from those that accept some other encoding, and each of the three that do has a known
reason: a change already proposed in its own repository, or a choice written in its code. We see no security effect
in any of them: whoever imports a private key owns it, and the key that results is the one the encoding describes.

## Limits

- The implementations in the table are the ones we ran. The vectors have not been run against others.
- wolfSSL has no PKCS #8 reader for ML-KEM in 5.9.6, Go's `crypto/x509` has none for ML-KEM, and BoringSSL has no
  ML-KEM-512: those sets are not run there. In BoringSSL, Go and RustCrypto the acceptable vectors say nothing,
  because the both and expandedKey forms are refused as forms.
- Which half a library uses is read from the public key it gives for the loaded key or, when it gives none (wolfSSL
  with the expandedKey form alone), from the key under which its signature verifies. When both halves have the same
  public key, the use test tells the halves apart for the ML-KEM secret vector and for `tr`, and not for `z`, `K` or
  `t0`.
- The keys under the identifier of another parameter set are used, when they load, with the parameter set of the
  file. None loads in the libraries of the table.
- Only the import through the PKCS #8 interface of each library is tested, with the options of the adapters in
  `cross-checks/pkcs8-private-keys/adapters`. Encrypted PKCS #8, PEM, and the keys inside certificates or PKCS #12
  are not covered.
