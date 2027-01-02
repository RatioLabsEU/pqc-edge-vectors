# SLH-DSA: context, domain separation and lengths in verification and signing

Family E1. Test vectors in Wycheproof format for pure SLH-DSA through the external interface (FIPS 205), in the twelve
parameter sets: verification (Algorithm 24, M' = 0x00 ‖ |ctx| ‖ ctx ‖ M, and Algorithm 20) and signing (Algorithm 22,
deterministic and with additional randomness). Of the 35 or 36 invalid verification vectors per set, 8 are well-formed
signatures made over another encoding of the message (context mismatch, 256-byte context, domain separation); the
others are signatures or public keys of the wrong length or with one bit changed. Two more files per set are about
one step only, the comparison of the computed root with PK.root.

## Files

Counts are per file. Schemas: `slhdsa_verify_schema.json` and `slhdsa_sign_schema.json`, modelled on the ML-DSA schemas
of Wycheproof, which has none for SLH-DSA. In each set the signing file uses the key of the verification file.

| File | Files | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|---|
| `slh_dsa_{sha2,shake}_128{s,f}_verify_test.json` | 4 | 45 | 10 | 35 | 0 |
| `slh_dsa_{sha2,shake}_{192,256}{s,f}_verify_test.json` | 8 | 46 | 10 | 36 | 0 |
| `slh_dsa_{sha2,shake}_{128,192,256}{s,f}_sign_test.json` | 12 | 11 | 7 | 4 | 0 |
| `slh_dsa_{sha2,shake}_{128,192,256}{s,f}_verify_root_changed_test.json` | 12 | 2 | 0 | 2 | 0 |
| `slh_dsa_{sha2,shake}_{128,192,256}{s,f}_verify_root_compare_test.json` | 12 | 8 | 1 | 7 | 0 |
| Total | 48 | 800 | 216 | 584 | 0 |

Per set, verification: 10 valid (baseline; the empty message with two contexts; 255-byte and one-zero-byte contexts; a
300-byte message; four messages that put the indices from `H_msg` at their extremes: first and last leaf, top bit of
idx_tree set with the unused bits at 1, top 8 bits clear). Invalid: 3 context mismatches, 2 contexts of 256 bytes, 3
domain-separation cases, 4 signature lengths, 17 single-bit flips across R, FORS and three hypertree layers, 2
public-key lengths and 4 (128 sets) or 5 bit flips in the public key. Signing: the first 5 valid cases, 2 with `rnd`
(`rnd` = PK.seed must give the baseline), 2 with a 256-byte context and 2 private keys of the wrong length.

The comparison of the computed root with PK.root (the last step of verification), per set:

- **`_root_changed_`, 2 invalid.** The signature is made with a private key in which one byte of PK.root was changed,
  the first or the last, and the public key of the vector has the same change. PK.root enters the signature only
  through `H_msg`, so signer and verifier compute the same digest, and verification arrives at the root of the
  unchanged key: the computed root differs from PK.root in that byte only. A verifier that leaves the last byte out
  of the comparison (the first n-1 bytes, the first 8, the first one) accepts the second vector; one that leaves the
  first byte out accepts the first. The construction is the one described for SLH-DSA in
  [issue 304 of C2SP/wycheproof](https://github.com/C2SP/wycheproof/issues/304), by gabrielrondon.
- **`_root_compare_`, 1 valid and 7 invalid, contributed by [yatuk](https://github.com/yatuk)**
  ([issue 1](https://github.com/RatioLabsEU/pqc-edge-vectors/issues/1),
  [pull request 2](https://github.com/RatioLabsEU/pqc-edge-vectors/pull/2)). Six signatures in which the last
  authentication node of the top tree was replaced, after a search, so that the computed root agrees with PK.root in
  its first or its last 1, 2 or 3 bytes and in nothing else (flag `PartialRootComparison`). And a key whose PK.root
  starts with a zero byte, with a valid signature and with one whose computed root also starts with a zero byte and
  differs after it (flag `ZeroByteInRoot`): a comparison of the roots as C strings (`strcmp`, `strncmp`) accepts it.
  The searches are stored in `generators/e1_root_compare_hits.json`.

## What the public vectors already cover, and what these add

- Wycheproof (commit `c0cfeee06548`) has no SLH-DSA vectors. The NIST ACVP vectors are known-answer tests; their
  shortest message is one byte, and their invalid sigVer cases are random changes to a valid signature.
- Faults injected one at a time into the reference verifier, run against ACVP sigVer (504 vectors) and against E1 with
  the HashSLH-DSA files of E7: of 44 faults that break the normal path, both detect 41 and only E1/E7 detect 3 (a
  256-byte context treated as empty, and the root compared in its first n-1 bytes or in its first 8, which the
  `_root_changed_` vectors detect). Before those vectors were added, neither collection detected the last two, and
  this README said that no vector could, which was wrong. Of 12 lenient verifiers (correct, but also accepting a
  variant such as another context or the internal interface), only E1/E7 detect 11, both 1 (bytes after the
  signature), neither 0. The faults were written by the authors of the vectors: this is regression coverage, not
  independent detection power.
- For the first 24 files of E1 and HashSLH-DSA verification together (this study was made before the root-comparison
  files), 161 of the 1,304 vectors (13 or 14 per set) detect the same faults; in
  one set, coherent negatives plus one valid signature. None of the 17 bit flips is needed; they repeat what ACVP does.
- Against documented real defects, the empty-message vectors detect one that ACVP does not (gmsm, below). Apart from the
  signature made through the internal interface, no invalid class of E1 detects a documented real defect.

## Expected results

Every result is fixed by FIPS 205; no vector is "acceptable". A context over 255 bytes makes verification and signing
fail (Algorithm 22, lines 1–3; same limit in Algorithm 24). No minimum message length. A signature over any encoding
other than M' of Algorithm 24 is invalid: the internal interface over M, the HashSLH-DSA encoding, or separator 1 over
the bare message. Algorithm 20 takes a signature of exact length; any flipped bit invalidates it. Keys have 2n (public)
and 4n (private) bytes. Without `rnd`, opt_rand = PK.seed; with `rnd`, the hedged signature with that value.

## How the vectors were made

Generators `gen_e1_slhdsa_verify.py`, `gen_e1_slhdsa_sign.py`, `gen_e1_slhdsa_root_changed.py` and
`gen_e1_slhdsa_root_compare.py` (by yatuk; it rebuilds its vectors from the stored searches and checks them), on
`slhdsa_ref.py`, a pure-Python reference that
follows the numbered algorithms of FIPS 205. Standard library only; keys from SHAKE-256 of a fixed label, so a second
run gives the same bytes. Each vector is checked with the reference verifier before it is written. Self-test:
`selftest_slhdsa.py` matches OpenSSL 3.5 or later byte for byte (key generation from seed, deterministic signing, twelve
sets). The 48 files pass `vectorgen fmt --check` and `lint` (`cross-checks/wycheproof-format`).

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/slhdsa`](../../cross-checks/slhdsa/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

The logs of the parts `c`, `languages` and `node` of `run_slhdsa.sh` are from 2 January 2027, a run of the same
versions with the 48 files; the other logs are from December 2026 and have the first 24 files only. So the 24
root-comparison files were run with the implementations of the first three rows of the table, the two rows of Rust,
Go, Java, Python and Dart packages, gmsm, and OpenSSL 3.5.9 through Node.js. Every one gives the expected result on
the 120 root-comparison vectors of the sets it has: none accepts an invalid one. They were not run with the earlier
releases, libsodium, SwiftSPHINCS, Bouncy Castle C# or PQMagic.

In the logged runs each program of the table first ran the ACVP sigVer vectors as a control, with no differences,
except Python `SLH-DSA` and Dart `pqcrypto`, which `run_slhdsa.sh` runs without it. The row marked "earlier run" comes
from a run on an earlier version of the verification files (39 or 40 vectors per set; the signing files have not
changed since), whose log is not in this repository.

| Implementation | Version | Result |
|---|---|---|
| sphincsplus (reference), OpenSSL, liboqs, Botan | `ef36d20`, `354f1cf64842`, 0.16.0, `3a5a820` | Agree, 12 sets; Botan without the vectors with a non-empty context (below) |
| wolfSSL | `511ea63`, in three build modes | Agrees, 12 sets |
| leancrypto, BoringSSL | 1.9.1, `12cb590` | Agree, in 6 and 2 sets |
| OpenSSL, liboqs, Botan, leancrypto, earlier releases (`run_slhdsa_older.sh`) | 3.5.0, 0.15.0, 3.6.0, 1.7.0 | Agree (leancrypto in 6 sets; Botan without the context vectors, as above); signing only in the six "f" sets and the two 128s sets. The wolfSSL test program (commit `1d363f3`) did not build |
| libsodium, main branch | `49110d93e038` | Agrees in SHA2-128s, its only set; its signatures use fresh randomness and are checked by verifying; a key or signature of the wrong length cannot be passed |
| Rust `fips205` 0.5.0, Go CIRCL 1.6.5, Bouncy Castle Java 1.87, Rust `slh-dsa` 0.1.0 and 0.2.0-rc.5, `purecrypto` 0.10.6, Go `go-slh-dsa` 0.1.0 | | Agree; signatures equal byte for byte |
| Python `pqcrypto` 1.0.0, Python `SLH-DSA` 0.2.5, Dart `pqcrypto` 0.4.4 | | Agree. All three sign only in the "f" sets: the script does not give them the "s" signing vectors. `pqcrypto` (Python) signs with its own randomness: every signature checked by verifying only. `SLH-DSA`: the two signatures with `rnd` checked by verifying only |
| SwiftSPHINCS 3.5.0, Bouncy Castle C# 2.7.0 (run on the second machine, `run_slhdsa_languages_csharp_swift.log`) | | Agree, 12 sets. SwiftSPHINCS without the ACVP control and signing only in the "f" sets (the choice of the script); its two signatures with `rnd` checked by verifying only |
| PQMagic `48e8607` (12 sets) | | Agree, earlier run (above); not run with these scripts |
| Go `gmsm` | 0.45.4 | Rejects the empty message (24 verification and 24 signing vectors); agrees on the rest |

sphincsplus, wolfSSL and liboqs have no interface for a public key of the wrong length (fixed-size arrays); Botan
rejects it with an exception ("Public Key doesn't have the expected length"). Deterministic signatures, empty message
included, are equal byte for byte in OpenSSL, sphincsplus, wolfSSL, liboqs, Botan and leancrypto; BoringSSL does not let
the caller fix the randomness and is checked by verifying. OpenSSL, sphincsplus, wolfSSL, liboqs, leancrypto and
BoringSSL refuse to sign with a 256-byte context. Botan was not given the vectors with a non-empty context ("no
interface": 7 verification and 5 deterministic signing vectors per set), so none with a 256-byte context. In the
earlier run, PQMagic had no interface for a public key of the wrong length, was checked by verifying and refused to sign
with a 256-byte context.

## Defects these vectors detect in released software

- **gmsm 0.45.4.** Rejects the empty message when signing and when verifying, in the twelve sets. The defect is gmsm's;
  fixed in 0.45.5 on 4 December 2026 (pqc-field-notes, `2026-mldsa-signing-and-slhdsa`; 0.45.5 was not run here). ACVP
  does not detect it.
- **liboqs 0.16.0.** Out-of-bounds read (heap-buffer-overflow under AddressSanitizer) when verifying the empty signature
  of E1, in the twelve sets; the checker stops at that vector. Without it the result is still a rejection. The defect is
  liboqs's, fixed in pull request 2587 (0.17.0-rc1 shows no warning). A control only: E1 does not target memory errors.
- **PQMagic, commit `42f5b6e6`.** Its public function was the internal one (no prefix, no context). The defect is
  PQMagic's (`pqcrypto-cn/PQMagic#15`), fixed in commit `9d04fd7`, and it is described in our note
  [`2026-slhdsa-interoperability`](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-slhdsa-interoperability).
  E1 and ACVP detect it when it is modelled in the reference; that commit was not run with E1.
- **libbitcoinpqc, commit `fc08c052`.** It shipped SPHINCS+ 3.1 under the name of SLH-DSA: the FORS indices follow
  SPHINCS+ 3.1 and the external interface has no prefix. The defect is its own and is fixed; it is described in the
  same note. E1 and ACVP detect it when it is modelled in the reference; that commit was not run with E1.

## Limits

- Earlier releases were run only for OpenSSL, liboqs, Botan and leancrypto (above). One key per parameter set, apart
  from the public-key groups.
- The root-comparison vectors change the first or the last byte of the root, or make the first or the last 1, 2 or 3
  bytes agree. A comparison that skips only bytes in the middle of the root is not covered.
