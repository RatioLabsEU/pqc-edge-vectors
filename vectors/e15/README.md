# XMSS and XMSS^MT verification: the key OID, the index at its limits, XMSS^MT and the SP 800-208 sets

Family E15. A small block of vectors for the verification of XMSS signatures (RFC 8391, Algorithm 14) and XMSS^MT
signatures (Algorithm 17), with parameter sets of NIST SP 800-208, Section 5. It adds cases that the public XMSS test
data measured (Botan's) does not have: the OID of the public key, the overlap between the XMSS and XMSS^MT numbering
spaces, the last valid index and alias indices, XMSS^MT, negative vectors for the SP 800-208 sets (n = 24 and
SHAKE256), the WOTS+ chains at their extremes, and signatures with a wrong checksum. Only verification is covered.

## Files

| File | Parameter set (OID) | Vectors | Valid | Invalid | Acceptable |
|---|---|---|---|---|---|
| `xmss_sha2_10_256_verify_test.json` | XMSS-SHA2_10_256 (0x00000001) | 49 | 8 | 29 | 12 |
| `xmss_sha2_10_192_verify_test.json` | XMSS-SHA2_10_192 (0x0000000d) | 47 | 8 | 28 | 11 |
| `xmss_shake256_10_256_verify_test.json` | XMSS-SHAKE256_10_256 (0x00000010) | 47 | 8 | 28 | 11 |
| `xmss_shake256_10_192_verify_test.json` | XMSS-SHAKE256_10_192 (0x00000013) | 46 | 8 | 28 | 10 |
| `xmssmt_sha2_20_2_256_verify_test.json` | XMSSMT-SHA2_20/2_256 (0x00000001) | 53 | 9 | 30 | 14 |
| `xmssmt_sha2_20_2_192_verify_test.json` | XMSSMT-SHA2_20/2_192 (0x00000021) | 51 | 9 | 29 | 13 |
| `xmssmt_shake256_20_2_256_verify_test.json` | XMSSMT-SHAKE256_20/2_256 (0x00000029) | 52 | 9 | 29 | 14 |
| `xmssmt_shake256_20_2_192_verify_test.json` | XMSSMT-SHAKE256_20/2_192 (0x00000031) | 51 | 9 | 29 | 13 |
| Total | | 396 | 68 | 230 | 98 |

All sets have w = 16; XMSS has h = 10, XMSS^MT has h = 20 and d = 2. The public key is OID || root || SEED (68 bytes
with n = 32, 52 with n = 24). Schema: `xmss_verify_schema.json`, which uses the `common.json` of Wycheproof.

| Flag (first flag of the vector) | Vectors | Result |
|---|---|---|
| ValidSignature: first index, both sides of the middle, last index 2^h - 1; in XMSS^MT both sides of the boundary between trees (LeafBoundary, 36); r searched for chain digits 0 and 15 (ChainBoundary, 16); empty message (8); long message (8) | 68 | valid |
| ModifiedSignature (one bit in r, a WOTS+ value or an authentication node), ModifiedMessage, ModifiedPublicKey (one bit of root or SEED) | 56, 16, 32 | invalid |
| ModifiedLeafIndex (a valid index, not the one that signed), InvalidLeafIndex (2^h, and all ones) | 16, 16 | invalid |
| IncorrectSignatureLength, IncorrectPublicKeyLength (shorter than the set requires) | 44, 24 | invalid |
| Checksum: WOTS+ checksum chains for a checksum without the left shift of Algorithm 5, or for all zeros | 16 | invalid |
| SchemeConfusion: a valid XMSSMT-SHA2_20/2_256 key and signature given as XMSS-SHA2_10_256, and the reverse | 2 | invalid |
| LeafIndexAlias in XMSS: idx_sig = 2^h + 5 (two variants, below) | 8 | invalid |
| LeafIndexAlias in XMSS^MT: the same two variants | 8 | acceptable |
| OidOtherHeight, OidOtherHash, OidOtherLength, UnknownOid: the OID of the key is another one; root, SEED and the signature are valid for the set of the file | 20, 12, 18, 24 | acceptable |
| TrailingData: one zero byte after a valid signature or a valid public key | 16 | acceptable |

## What the public vectors already cover, and what these add

The public XMSS test data measured is Botan's: `xmss_verify.vec` (63 valid signatures of 21 XMSS parameter sets) and
`xmss_invalid.vec` (336 invalid signatures of the 12 XMSS sets of RFC 8391). The reference verifier accepts the 63 and
rejects the 336. The invalid ones have bytes added in front or behind, the first or last byte removed, an index out of
range, a modified message, and one byte changed in r, in the WOTS+ signature or in the authentication path. They have
no XMSS^MT, no invalid vector for the SP 800-208 sets, nothing on the OID of the key, no vector at the last valid
index, and nothing on the overlap between the XMSS and XMSS^MT numbering spaces.

Twelve faults were injected into the reference verifier and both collections were run through it: Botan's data (PB,
399 vectors, XMSS only) and E15 (298 vectors, without the acceptable ones). The faults were written by the authors of
the vectors, so the result is a regression measure, not a measure of detection power.

| Fault | PB | E15 |
|---|---|---|
| Index reduced to h bits instead of rejected; the message hash uses it whole | no | yes (LeafIndexAlias, 4) |
| Index split into leaf and tree address in XMSS, without a range check | no | yes (LeafIndexAlias, 4) |
| Lenient: also accepts the checksum without the shift of Algorithm 5 | no | yes (Checksum, 8) |
| Lenient: also accepts checksum chains for all zeros | no | yes (Checksum, 8) |
| Lenient: with the same OID, also tries the other scheme | no | yes (SchemeConfusion, 2) |
| Padding of n bytes in the 192-bit sets, toByte(i, 24) instead of toByte(i, 4) (the Bouncy Castle defect below) | yes (18 valid rejected) | yes (34 valid rejected) |
| Message read as a C string, cut at the first zero byte | yes | yes (ModifiedMessage, 8) |
| Signature length not checked: uses the start of a longer signature | yes | no |
| Signature length not checked: uses the end of a longer signature | yes | no |
| Root compared without its last byte, without its first byte, or on 8 bytes only | no | no |

E15 has no vector with bytes in front of the signature, and its vectors with bytes after it are acceptable, so only
Botan's data detects the two length faults.

## Expected results

RFC 8391, Section 4.1.10: verification returns true if the computed root equals the root of the public key; "In any
other case, it MUST return fail." Section 4.2.5 says the same for XMSS^MT. Algorithms 14 and 17 do not check lengths
or the OID.

- **invalid**: the computed root cannot match. Any change to the message, the signature, root or SEED; an index
  other than the one that signed; an index of 2^h or more; a signature or key shorter than its parameter set (the
  algorithm cannot be completed); and a key and signature of the other scheme. In SchemeConfusion the two keys have
  the same OID value (0x00000001; the numbering spaces of RFC 8391, Sections 5.3 and 5.4, overlap) and the same
  length, but the signature has the length of its own scheme and cannot verify under the other.
- **acceptable**: what the text leaves to the implementation. Bytes after the end of the signature or of the key. A
  public key whose OID is not the one of the set under test while root, SEED and the signature are valid for that set:
  a verifier that takes the parameters from the caller accepts; one that takes them from the key rejects, and must not
  read past the end of the signature it is given.
- **LeafIndexAlias** (idx_sig = 2^h + 5, signatures made with the secret key). Masked variant: leaf 5 with idx_sig in
  the message hash, accepted by a verifier that drops the index bits above h. Tree-address variant: key and signature
  made for tree address idx_sig >> h = 1, accepted by a verifier that splits the index into leaf and tree address and
  keeps the bits above h. In XMSS, Algorithm 14 uses the index whole and tree address 0, so both are **invalid**. In
  XMSS^MT, Algorithm 17 takes "the (h - h / d) most significant bits of idx_sig" and does not say what happens to bits
  above h; each variant is accepted under one reading, so both are **acceptable**. A verifier that checks
  idx_sig < 2^h rejects all of them.

## How the vectors were made

- Generator `gen_e15_xmss_verify.py`, Python standard library only, on the reference `xmss_ref.py`. Texts followed:
  RFC 8391 (Algorithms 1 to 17) and NIST SP 800-208, Section 5 (192-bit and SHAKE256 sets; in Sections 5.2 and 5.4
  the padding is toByte(i, 4), read in the PDF).
- Deterministic: every seed derives from SHAKE-256 of a fixed label. No leaf signs two different messages.
- Every vector is checked with the strict reference verifier before it is written. The acceptable vectors and the
  alias vectors are also checked with the lenient verifier they target.
- Self-test `selftest_xmss.py`: the reference against the 399 public vectors of Botan, 0 differences.
- The files validate with `jsonschema` against the schema.
- Usage: `python gen_e15_xmss_verify.py <output directory> [processes]`.

## Cross-checks

Scripts and adapters, with the logs of the runs made with them: [`cross-checks/xmss`](../../cross-checks/xmss/).

| Implementation | Parameter sets | Valid accepted | Invalid rejected | Acceptable |
|---|---|---|---|---|
| Botan, commit 3a5a820fa54e | the 4 XMSS sets (no XMSS^MT) | 32 of 32 | 113 of 113 | rejects all 44 |
| wolfSSL 5.9.4 and main branch (commit e124e612296c) | all 8 | 68 of 68 | 226 of 230 | accepts 78, rejects 20 |
| liboqs 0.16.0 and 0.17.0-rc1 | the 4 XMSS sets and XMSSMT-SHA2_20/2_256 | 41 of 41 | 124 of 128 | accepts 1, rejects 52 |
| liboqs 0.15.0 | the same | 41 of 41 | **119 of 128** | accepts 14, rejects 39 |
| Reference implementation of the authors of RFC 8391 (`XMSS/xmss-reference`, commit 171ccbd26f09), on the valid vectors and the index-alias vectors only (84) | all 8 | 68 of 68 | 4 of 8 | accepts 4, rejects 4 |
| Bouncy Castle 1.87 | all 8 | **34 of 68** | 230 of 230 | accepts 39, rejects 59 |
| Bouncy Castle main branch, commit 156bb51 (unreleased), compiled with `javac` | all 8 | 68 of 68 | 230 of 230 | accepts 74, rejects 24 |

The liboqs counts cover 222 of the 242 vectors of its five sets: its interface takes the public key as a pointer
without a length, so the 20 vectors whose key has another length cannot be passed.

The four invalid vectors that wolfSSL, liboqs and the reference implementation accept are the XMSS tree-address
alias vectors, one per XMSS set (next section). liboqs 0.15.0 accepts five more, the signature one byte short in each of its five sets, and among the
acceptable vectors it accepts the trailing byte and the key with the OID of the other hash function (see Defects).
The 34 valid vectors that Bouncy Castle 1.87 rejects are all the valid vectors of the four 192-bit sets (see
Defects).

Implementations that ran each set, besides our own reference verifier: the four XMSS sets, Botan, wolfSSL, liboqs
and Bouncy Castle; XMSSMT-SHA2_20/2_256, wolfSSL, liboqs and Bouncy Castle; XMSSMT-SHAKE256_20/2_256 and the two
192-bit XMSS^MT sets, wolfSSL and Bouncy Castle (for the 192-bit sets, only its unreleased main branch verifies the
valid signatures). The valid vectors of the eight sets were also accepted by the reference implementation of the
authors of RFC 8391. Apart from the four XMSS alias vectors, the Bouncy Castle 1.87 defect and the liboqs 0.15.0
defect, all of them agree with the expected valid and invalid results.

### The XMSS index above 2^h (our observation, not reported)

wolfSSL (5.9.4 and main) and liboqs (0.15.0, 0.16.0 and 0.17.0-rc1) accept, in XMSS, a signature with
idx_sig = 2^h + i made with the secret key of a key generated at tree address 1. RFC 8391, Algorithm 14, uses the
index whole and tree address 0, so the vectors are invalid. The reference implementation of the authors of RFC 8391
(`XMSS/xmss-reference`, commit 171ccbd26f09), whose code liboqs carries, accepts them too: it runs XMSS as XMSS^MT
with one layer and puts the index bits above h into the tree address. We gave it only the valid vectors and the
index-alias vectors. Botan and Bouncy Castle reject these vectors. We see no security effect: only the holder of the private key can make such a
signature, and the index enters the message hash. We did not find it in the issue trackers of wolfSSL, liboqs or the
reference implementation when we searched on 8 December 2026. It has not been reported to anyone.

## Defects these vectors detect in released software

- **Bouncy Castle 1.87, 192-bit XMSS and XMSS^MT sets.** It rejects every valid signature of those sets (34 vectors)
  because its code pads with toByte(i, 24) where SP 800-208, Sections 5.2 and 5.4, say toByte(i, 4); the comment of
  their fix says that 1.87 and earlier versions did so. Fixed in their repository by commit f7ec83d450, merged into
  their main branch on 4 December 2026; not yet in a release (1.87 is the latest). Their main branch at commit 156bb51
  accepts the 68 valid vectors and rejects the 230 invalid ones. It is their defect, not our finding. The valid
  signatures for these sets in Botan's public data also detect it.
- **liboqs 0.15.0, out-of-bounds reads in XMSS verification**, fixed in 0.16.0 (CVE-2026-46344 describes one of
  them: the verifier read the OID again from the key and walked the signature with the size of that set). 0.15.0 does
  not check the length of the signature. Two runs show it, each key and signature being passed in a buffer of its
  exact size:
  - Built with AddressSanitizer, 0.15.0 reports a read past the end of a buffer on 47 vectors of its five sets: the
    26 with a signature of the wrong length (one byte short, empty, or cut), the 11 whose key has the OID of a set of
    another height, 9 of the 12 whose key has the OID of a set of another length, and the XMSS signature given under
    an XMSS^MT key. Under the checker it rejects all 47. 0.16.0 reports none.
  - Built without it, 0.15.0 accepts the signature one byte short in its five sets: the byte it reads past the end of
    the buffer is whatever the memory holds there, and in our run it verified, so that memory held the missing byte.
    That result depends on the memory layout of the run. 0.16.0 and 0.17.0-rc1 reject those vectors.

  This is a control with a public, fixed defect; no search for memory errors was made.

## Limits

- Only h = 10 for XMSS and h = 20 with d = 2 for XMSS^MT, with SHA2 and SHAKE256 at n = 32 and n = 24. Heights 16
  and 20 for XMSS, SHA-512, SHAKE128 and more layers are not covered.
- The three partial-root-comparison faults in the table above are detected by no collection. E15 has no vector for
  them, but one can be made, and an earlier version of this README was wrong to say otherwise: a signature made with
  one byte of the root changed in the key, and verified under the public key with the same change, leads to the root
  of the unchanged key, which differs from the key's root in that byte only. `measurements/xmss_root_changed.py`
  shows it with the reference for the eight sets of this family (`measurements/xmss_root_changed.txt`). It is the
  construction of the `_root_changed_` files of [E1](../e1/), described in
  [issue 304 of C2SP/wycheproof](https://github.com/C2SP/wycheproof/issues/304).
- Botan has no XMSS^MT and liboqs has one XMSS^MT set. XMSSMT-SHAKE256_20/2_256 is confirmed by two implementations
  (wolfSSL and Bouncy Castle 1.87), and the two 192-bit XMSS^MT sets by wolfSSL and unreleased Bouncy Castle code.
- Memory errors were checked only in the liboqs control above.
