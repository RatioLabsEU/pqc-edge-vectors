# X-Wing: edge cases of the X25519 half and of the combiner

Family E14. X-Wing combines ML-KEM-768 and X25519 as ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || label). The
vectors follow draft-connolly-cfrg-xwing-kem-11 (23 September 2026), with X25519 as in RFC 7748, Section 5. They
target the places where an implementation built from an ML-KEM library and an X25519 library can differ from the
text: the combiner hashes ct_X and pk_X as received, while X25519 masks the top bit of a u-coordinate and reduces one
of p or more; ML-KEM returns its implicit-rejection value instead of failing; the X25519 scalar is clamped;
encapsulation must perform the encapsulation key check of FIPS 203, Section 7.2; lengths are fixed; and a point of
low order gives an all-zero X25519 output.

## Files

| File | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| `xwing_decaps_test.json`: Decapsulate(c, sk), 32-byte sk, gives K | 26 | 12 | 5 | 9 |
| `xwing_encaps_test.json`: EncapsulateDerand(ek, eseed), 64-byte eseed, gives c and K | 22 | 7 | 6 | 9 |
| Total | 48 | 19 | 11 | 18 |

Schemas: `xwing_decaps_test_schema.json` and `xwing_encaps_test_schema.json`, which use the `common.json` of
Wycheproof. In invalid vectors K (and c) is empty. Four of the 18 ZeroSharedSecret vectors also carry TopBitOfU, and
four carry NonCanonicalU.

| Flag (first flag of the vector) | Decapsulation | Encapsulation | Result |
|---|---|---|---|
| Honest | 1 | 1 | valid |
| ImplicitRejection: one bit of ct_M flipped, at five positions | 5 | - | valid |
| OtherPoint: ct_X replaced by another point (one of them the base point 9) | 2 | - | valid |
| TopBitOfU: ct_X or pk_X with its top bit set | 1 | 1 | valid |
| NonCanonicalU: u = p + 3, p + 9 (decapsulation only), 2^255 - 1 | 3 | 2 | valid |
| ScalarClamping: X25519 private value in eseed all zero, all 0xff, or with only the bits that clamping clears | - | 3 | valid |
| ZeroSharedSecret: u = 0, 1, the two points of order 8, p - 1, p, p + 1, and 0 and p - 1 with the top bit set | 9 | 9 | acceptable |
| ModulusOverflow: coefficients of pk_M written as their value plus q (first, last, all that fit in 12 bits) | - | 3 | invalid |
| IncorrectLength: ciphertext, decapsulation key or encapsulation key one byte short or long, or ML-KEM-768 alone | 5 | 3 | invalid |

## What the public vectors already cover, and what these add

The draft has three test vectors (Appendix C), all honest. The edge cases in the table above are not among them.

## Expected results

- **valid**: the operation returns the K given (and, in encapsulation, the c given).
  - ImplicitRejection: ML-KEM-768 decapsulation returns the implicit-rejection value and X-Wing combines it as usual,
    so decapsulation returns a shared secret, not an error.
  - TopBitOfU and NonCanonicalU: X25519 masks the top bit and reduces a u-coordinate of p or more (RFC 7748, Section
    5), so ss_X is that of the reduced point; the combiner hashes the bytes as received, so K differs from the K of
    the canonical encoding. The Python code in Appendix B.2 of the draft decodes without masking and gives another
    ss_X. The vectors follow the text of the draft, which points to RFC 7748.
  - ScalarClamping: any 32 bytes are a valid X25519 private value (RFC 7748, Section 5).
- **invalid**: the operation must fail. IncorrectLength: keys and ciphertexts have a fixed length (draft, Section
  5.1). ModulusOverflow: encapsulation must perform the encapsulation key check of FIPS 203, Section 7.2, and fail
  (draft, Section 4).
- **acceptable**: ZeroSharedSecret. A u-coordinate of low order gives ss_X = 32 zero bytes. The draft does not ask
  for a check and its pseudocode returns the shared secret; RFC 7748, Section 6.1, lets an implementation abort on an
  all-zero output. Returning the K given and refusing are both accepted. Returning another value is the failure.

## How the vectors were made

- Generator `gen_e14_xwing.py`, Python standard library only, on the reference `xwing_ref.py` and the ML-KEM
  reference `mlkem_ref.py`. Deterministic: every byte derives from SHAKE-256 of a fixed label. All vectors start from
  one decapsulation key and one eseed.
- The generator computes every result with the reference and checks that the operation fails exactly for the invalid
  vectors. It also checks that the nine low-order values give an all-zero X25519 output with both private values used.
- Self-test `selftest_xwing.py`: the three vectors of Appendix C of the draft, 0 differences, and the two X25519
  vectors of RFC 7748, Section 5.2.
- Regenerated from scratch (`python gen_e14_xwing.py <output directory>`), both files are byte-identical. Both
  validate with `jsonschema` against their schemas and the `common.json` of Wycheproof commit c0cfeee06548.

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/xwing`](../../cross-checks/xwing/) and [`cross-checks/libsodium`](../../cross-checks/libsodium/).

| Implementation | Version | Valid (19) | Invalid (11) | Acceptable (18) |
|---|---|---|---|---|
| CIRCL | 1.6.5 | 19 correct | 11 rejected | returns the K given |
| `@noble/post-quantum` | 0.7.1 | 19 correct | 11 rejected | refuses |
| BoringSSL | commit 12cb59022ae9 | 19 correct | 11 rejected | refuses |
| RustCrypto `x-wing` | 0.1.1 | 19 correct | 11 rejected | With `DecapsulationKey`: returns the K given. With `DecapsulationKeyRejectNonContrib`: refuses in decapsulation, returns the K given in encapsulation |
| libsodium | 1.0.22, its stable branch (commit 1da488cd0f92) and its main branch (commit 49110d93e038) | 19 correct | 11 rejected | refuses |

The five agree with every valid and invalid result. On the acceptable vectors they split between the two allowed
behaviours. How each rejects the eight IncorrectLength vectors, by the reasons the adapters print in the logs:
RustCrypto and libsodium take keys and ciphertexts as arrays of a fixed size, so those vectors cannot be passed and
are counted as rejected; so does BoringSSL for six of them, and its key parser refuses the two decapsulation keys of
another length; CIRCL panics, as the comments of its `Encapsulate` and `Decapsulate` say it does for a wrong length;
noble returns an error.

## Defects these vectors detect in released software

None.

## Limits

- X-Wing has one parameter set (ML-KEM-768 with X25519). Edge cases inside ML-KEM-768 other than implicit rejection
  and the encapsulation key check are not included.
- The text followed is version 11 of the draft. A later version may change the expected results.
- No injected-fault measurement was made for this family, and no public collection other than the three vectors of
  the draft was measured. No wider sweep was run: most of the libraries tested with the other families do not
  implement X-Wing.
