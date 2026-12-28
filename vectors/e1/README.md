# SLH-DSA: context, domain separation and lengths in verification and signing

Family E1. Test vectors in Wycheproof format for pure SLH-DSA through the external interface (FIPS 205), in the twelve
parameter sets: verification (Algorithm 24, M' = 0x00 ‖ |ctx| ‖ ctx ‖ M, and Algorithm 20) and signing (Algorithm 22,
deterministic and with additional randomness). Of the 35 or 36 invalid verification vectors per set, 8 are well-formed
signatures made over another encoding of the message (context mismatch, 256-byte context, domain separation); the
others are signatures or public keys of the wrong length or with one bit changed.

## Files

Counts are per file. Schemas: `slhdsa_verify_schema.json` and `slhdsa_sign_schema.json`, modelled on the ML-DSA schemas
of Wycheproof, which has none for SLH-DSA. In each set the signing file uses the key of the verification file.

| File | Files | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|---|
| `slh_dsa_{sha2,shake}_128{s,f}_verify_test.json` | 4 | 45 | 10 | 35 | 0 |
| `slh_dsa_{sha2,shake}_{192,256}{s,f}_verify_test.json` | 8 | 46 | 10 | 36 | 0 |
| `slh_dsa_{sha2,shake}_{128,192,256}{s,f}_sign_test.json` | 12 | 11 | 7 | 4 | 0 |
| Total | 24 | 680 | 204 | 476 | 0 |

Per set, verification: 10 valid (baseline; the empty message with two contexts; 255-byte and one-zero-byte contexts; a
300-byte message; four messages that put the indices from `H_msg` at their extremes: first and last leaf, top bit of
idx_tree set with the unused bits at 1, top 8 bits clear). Invalid: 3 context mismatches, 2 contexts of 256 bytes, 3
domain-separation cases, 4 signature lengths, 17 single-bit flips across R, FORS and three hypertree layers, 2
public-key lengths and 4 (128 sets) or 5 bit flips in the public key. Signing: the first 5 valid cases, 2 with `rnd`
(`rnd` = PK.seed must give the baseline), 2 with a 256-byte context and 2 private keys of the wrong length.

## What the public vectors already cover, and what these add

- Wycheproof (commit `c0cfeee06548`) has no SLH-DSA vectors. The NIST ACVP vectors are known-answer tests; their
  shortest message is one byte, and their invalid sigVer cases are random changes to a valid signature.
- Faults injected one at a time into the reference verifier, run against ACVP sigVer (504 vectors) and against E1 with
  the HashSLH-DSA files of E7: of 44 faults that break the normal path, both detect 41, only E1/E7 detect 1 (a 256-byte
  context treated as empty), neither detects 2. Of 12 lenient verifiers (correct, but also accepting a variant such
  as another context or the internal interface), only E1/E7 detect 11, both 1 (bytes after the signature), neither 0.
  The faults were written by the authors of the vectors: this is regression coverage, not independent detection power.
- For E1 and HashSLH-DSA verification together, 161 of the 1,304 vectors (13 or 14 per set) detect the same faults; in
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

Generators `gen_e1_slhdsa_verify.py` and `gen_e1_slhdsa_sign.py`, on `slhdsa_ref.py`, a pure-Python reference that
follows the numbered algorithms of FIPS 205. Standard library only; keys from SHAKE-256 of a fixed label, so a second
run gives the same bytes. Each vector is checked with the reference verifier before it is written. Self-test:
`selftest_slhdsa.py` matches OpenSSL 3.5 or later byte for byte (key generation from seed, deterministic signing, twelve
sets). The files validate against their schemas; an earlier version passed `vectorgen fmt --check` and `lint`.

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/slhdsa`](../../cross-checks/slhdsa/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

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
- Two injected faults (the root compared in its first 8 bytes only, or in all its bytes but the last) are detected by
  no vector: that needs a signature whose computed root agrees with PK.root in at least 8 bytes, which is out of reach.
  A comparison of very few bytes, or one that stops at a zero byte, can be detected without that, and E1 has no
  vectors for it yet: see [issue 1](https://github.com/RatioLabsEU/pqc-edge-vectors/issues/1).
