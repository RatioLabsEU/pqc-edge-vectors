"""Family E9: edge cases for LMS/HSS signature VERIFICATION (RFC 8554, April 2019, and RFC 9858, October 2025).

Every vector is an HSS public key, a message and an HSS signature (RFC 8554, Section 6: "all implementations MUST
support HSS"; with L = 1 the formats are the LMS ones with a 4-byte prefix). Expected results come from the text of
RFC 8554: Algorithms 4a/4b (LM-OTS), 6/6a (LMS), Section 6.3 (HSS) and Section 9 (typecodes and lengths), and of
RFC 9858 (hash functions, Section 2; parameter sets, Sections 3 and 4; Section 5: the hash function of the parameter
set is used for every hash). Each negative vector cites in its comment the clause that makes it INVALID. Where the
texts do not fix the result the vector is "acceptable" and the note says why (bytes after the last LMS signature;
more than eight levels; a key or an HSS chain that mixes hash functions, which NIST SP 800-208 Section 4 forbids only
"when generating" keys).

Files (in the output directory), for each hash function F in sha256_m32 (SHA-256, RFC 8554), sha256_m24
(SHA-256/192), shake_m32 (SHAKE256/256) and shake_m24 (SHAKE256/192):
  hss_lms_F_h5_w{1,2,4,8}_verify_test.json   L = 1; LMS and LM-OTS level cases, one file per LM-OTS set
  hss_lms_F_multilevel_verify_test.json      L = 2, 3, 8 and 9; HSS level cases
and hss_lms_mixed_families_verify_test.json: what only exists with several hash functions (a key and a signature of
different functions with the same lengths, N24/N32 confusion, wrong implementations of SHA-256/192 and SHAKE256,
mixed functions inside a key or an HSS chain). The five sha256_m32 files are unchanged since the first version.

Deterministic: every I and SEED comes from SHAKE-256 of a fixed label; private keys follow RFC 8554 Appendix A and
the randomizer C follows the hash-sigs derivation (see lms_ref.py), except where a vector says that C was searched
(a signer may choose C freely; it does not change verification). No leaf signs two different messages (checked).
Every vector is checked with the reference verifier before it is written; the coherent negatives ("a lenient
verifier would accept this") are also checked against the lenient verifier they target.

Standard library only. Usage: gen_e9_lms_verify.py <output directory> [family ...]
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lms_ref as R

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E9 / "
MSG = b"Hello world"
u32 = R.u32str

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "EmptyMessage": {"bugType": "EDGE_CASE", "description": "The message is empty. RFC 8554 sets no minimum length."},
    "LongMessage": {"bugType": "EDGE_CASE",
                    "description": "The message spans several SHA-256 blocks in H(I || u32str(q) || D_MESG || C ||"
                                   " message) (Algorithm 4b step 3)."},
    "MessagePaddingBoundary": {"bugType": "EDGE_CASE",
                               "description": "The input of the message hash is 55, 56 or 64 bytes long: the"
                                              " SHA-256 padding boundaries."},
    "LeafBoundary": {"bugType": "EDGE_CASE", "description": "The signature uses the first (q = 0) or the last"
                                                            " (q = 2^h - 1) leaf of an LMS tree."},
    "ChainBoundary": {"bugType": "EDGE_CASE",
                      "description": "The randomizer C was searched so that coefficients of Q || Cksm(Q) take the"
                                     " extreme values 0 (a full Winternitz chain in verification) and 2^w - 1 (no"
                                     " iteration), in the hash part and in the last checksum digit. It catches loops"
                                     " that always run at least once and off-by-one chain lengths. C may be chosen"
                                     " freely by a signer; verification is unchanged (Algorithm 4b)."},
    "MixedParameterSets": {"bugType": "EDGE_CASE",
                           "description": "The levels of the HSS key use different LMS or LM-OTS parameter sets,"
                                          " which RFC 8554 Section 6 explicitly allows."},
    "MaxLevels": {"bugType": "EDGE_CASE", "description": "L = 8, the largest number of levels (RFC 8554 Section 6:"
                                                         " L is between one and eight, inclusive)."},
    "TooManyLevels": {"bugType": "EDGE_CASE",
                      "description": "A well-formed nine-level key and signature. RFC 8554 Section 6 says L is"
                                     " between one and eight and the XDR of Section 3.3 bounds signed_keys to 7"
                                     " entries, but the verification of Section 6.3 has no such check and no MUST"
                                     " for verifiers. Rejecting and accepting are both consistent with the RFC."},
    "TrailingData": {"bugType": "EDGE_CASE",
                     "description": "Bytes after the last LMS signature of an HSS signature. Section 6.3 parses each"
                                    " LMS signature with a routine that returns the appended string and never"
                                    " examines what is left after the last one; Section 9 says an object of the"
                                    " wrong length gives an INVALID signature, which can be read as covering the"
                                    " whole HSS signature. The RFC does not fix the result: rejecting and accepting"
                                    " are both acceptable. A verifier of LMS alone (Algorithm 6a step 2i) must"
                                    " reject the LMS signature with the extra bytes."},
    "ShortSignature": {"bugType": "BASIC",
                       "description": "The LMS signature is shorter than its fixed parts (Algorithm 6a steps 1"
                                      " and 2d)."},
    "IncorrectSignatureLength": {"bugType": "BASIC",
                                 "description": "The LMS signature is not exactly 12 + n(p+1) + m*h bytes long"
                                                " (Algorithm 6a step 2i; Section 9)."},
    "TruncatedSignature": {"bugType": "BASIC",
                           "description": "The HSS signature ends inside one of its components, so the next LMS"
                                          " signature or public key cannot be parsed (Section 6.3; Algorithm 6a"
                                          " steps 1, 2d and 2i)."},
    "InvalidLeafIndex": {"bugType": "BASIC", "description": "q >= 2^h (Algorithm 6a step 2i)."},
    "LeafIndexAlias": {"bugType": "CAN_OF_WORMS",
                       "description": "q is out of range but equals a used leaf modulo 2^h (or modulo 2^31) and the"
                                      " rest of the signature is the signature of that leaf. A verifier that"
                                      " reduces q instead of rejecting it accepts the vector (Algorithm 6a step"
                                      " 2i)."},
    "ModifiedLeafIndex": {"bugType": "BASIC",
                          "description": "q is a valid leaf index but not the one that signed: q enters every hash"
                                         " (Algorithm 4b step 3, Algorithm 6a step 4)."},
    "OtsTypeMismatch": {"bugType": "BASIC",
                        "description": "The LM-OTS typecode of the signature differs from the one in the public key"
                                       " (Algorithm 6a step 2c; Algorithm 4b step 2b; Section 9)."},
    "LmsTypeMismatch": {"bugType": "BASIC",
                        "description": "The LMS typecode of the signature differs from the one in the public key"
                                       " (Algorithm 6a step 2g; Section 9)."},
    "UnknownType": {"bugType": "BASIC",
                    "description": "A typecode that RFC 8554 does not define: 'a verification operation on a"
                                   " signature with an unknown type ... MUST return INVALID' (Section 9)."},
    "TypecodeAlias": {"bugType": "CAN_OF_WORMS",
                      "description": "An undefined typecode whose lowest byte (0x00000104, 0x00000105) or lowest 31"
                                     " bits (0x80000004, 0x80000005) equal a defined one, with everything else"
                                     " computed for the defined one. A verifier that truncates typecodes accepts it;"
                                     " Section 9 requires INVALID."},
    "SameSizeType": {"bugType": "CAN_OF_WORMS",
                     "description": "A typecode that RFC 9858 assigns to a SHAKE256 parameter set with the same"
                                    " sizes as the SHA-256 one, while every hash was computed with SHA-256. It is"
                                    " INVALID for an RFC 8554 verifier (unknown type, Section 9) and for an RFC 9858"
                                    " verifier (wrong hash function). A verifier that derives only the sizes from"
                                    " the typecode accepts it; one that checks lengths but not typecodes is not"
                                    " stopped by a length check here."},
    "TypeConfusion": {"bugType": "CAN_OF_WORMS",
                      "description": "The key was built so that the signature is fully consistent under the typecode"
                                     " written in the SIGNATURE (a leaf with another LM-OTS set, or a tree of another"
                                     " height). A verifier that parses with the signature's typecode instead of"
                                     " comparing it with the key's accepts it (Algorithm 6a steps 2c and 2g)."},
    "ModifiedSignature": {"bugType": "BASIC",
                          "description": "One bit flipped, or two values swapped, in a named part of a valid"
                                         " signature (Algorithm 6 step 4)."},
    "ModifiedMessage": {"bugType": "BASIC", "description": "The message differs from the signed one in one bit."},
    "Checksum": {"bugType": "EDGE_CASE",
                 "description": "The Winternitz chains of the hash part are correct for the message, but the checksum"
                                " chains correspond to another checksum (omitted, not shifted by ls, or with its two"
                                " bytes in the wrong order), or a hash chain was advanced one step as a forger can"
                                " do. Algorithm 4b step 3 uses coef(Q || Cksm(Q), i, w); Sections 4.4 and 9.3."},
    "ModifiedPublicKey": {"bugType": "BASIC",
                          "description": "The signature is valid for a public key that differs from the given one in"
                                         " I or T[1] (Algorithm 6 step 4). Flips in bytes 0, 16 and 31 of T[1] catch"
                                         " comparisons of only part of the root."},
    "IncorrectPublicKeyLength": {"bugType": "BASIC",
                                 "description": "The LMS public key is not exactly 24 + m bytes (Algorithm 6 step"
                                                " 2d)."},
    "WrongKey": {"bugType": "BASIC",
                 "description": "The signature was made with another LMS key that has the same identifier I"
                                " (Algorithm 6 step 4)."},
    "LevelMismatch": {"bugType": "BASIC",
                      "description": "Nspk + 1 differs from the number of levels L in the public key: 'if Nspk+1 is"
                                     " not equal to the number of levels L in pub: return INVALID' (Section 6.3). In"
                                     " some vectors only the Nspk field was changed (a verifier that parses with L"
                                     " and ignores Nspk accepts them); in others the signature is a valid chain"
                                     " from the same root key with another depth (a verifier that ignores L"
                                     " accepts them)."},
    "InvalidLevels": {"bugType": "BASIC",
                      "description": "L = 0 in the public key. With Nspk = 0xFFFFFFFF, Nspk + 1 wraps to 0 in 32-bit"
                                     " arithmetic; in the RFC it is 2^32, not L (Section 6.3)."},
    "ModifiedIntermediateKey": {"bugType": "BASIC",
                                "description": "A public key pub[i], i > 0, inside the HSS signature differs from"
                                               " the one signed by the level above (Section 6.3: lms_verify of"
                                               " publist[i-1] fails)."},
    "ModifiedIntermediateSignature": {"bugType": "BASIC",
                                      "description": "A signature sig[i], i < L-1, of a public key inside the HSS"
                                                     " signature is altered (Section 6.3)."},
    "SwappedLevels": {"bugType": "BASIC",
                      "description": "Two levels of a valid HSS signature appear in the wrong order (Section 6.3)."},
    "WrongBottomKey": {"bugType": "BASIC",
                       "description": "The message signature, or the bottom key, does not belong to the chain"
                                      " certified by the levels above (Section 6.3)."},
    "DroppedLevel": {"bugType": "CAN_OF_WORMS",
                     "description": "The top level was removed and Nspk reduced, so the HSS signature starts at an"
                                    " intermediate key, which is a genuine key that signed the rest. It must fail"
                                    " against the real root public key (Section 6.3)."},
    "FormatConfusion": {"bugType": "BASIC",
                        "description": "An LMS public key or signature (Section 5) given where the HSS format"
                                       " (u32str(L) || pub, u32str(Nspk) || ...) is expected (Section 6.3,"
                                       " Algorithm 6 step 2d)."},
}


# Notes of the files of the RFC 9858 families and of the mixed file: the same flags, with descriptions that are true
# for them, and the flags that only exist with several hash functions. The sha256_m32 files keep NOTES unchanged.
NOTES_9858 = dict(NOTES)
NOTES_9858.update({
    "LongMessage": {"bugType": "EDGE_CASE",
                    "description": "The message spans several blocks of the hash function in H(I || u32str(q) ||"
                                   " D_MESG || C || message) (RFC 8554 Algorithm 4b step 3): 64-byte blocks for"
                                   " SHA-256/192, 136-byte blocks (the rate) for SHAKE256."},
    "MessagePaddingBoundary": {"bugType": "EDGE_CASE",
                               "description": "The input of the message hash is at a block boundary of the hash"
                                              " function: 55, 56 or 64 bytes for SHA-256/192 (SHA-256 padding), 135,"
                                              " 136 or 137 bytes for SHAKE256 (rate 136)."},
    "UnknownType": {"bugType": "BASIC",
                    "description": "A typecode that neither RFC 8554 nor RFC 9858 defines: 'a verification operation"
                                   " on a signature with an unknown type ... MUST return INVALID' (RFC 8554"
                                   " Section 9)."},
    "TypecodeAlias": {"bugType": "CAN_OF_WORMS",
                      "description": "An undefined typecode whose lowest byte (0x00000100 + code) or lowest 31 bits"
                                     " (0x80000000 + code) equal a defined one, with everything else computed for"
                                     " the defined one. A verifier that truncates typecodes accepts it; RFC 8554"
                                     " Section 9 requires INVALID."},
    "ModifiedPublicKey": {"bugType": "BASIC",
                          "description": "The signature is valid for a public key that differs from the given one in"
                                         " I or T[1] (RFC 8554 Algorithm 6 step 4). Flips in bytes 0, 16 and m - 1 of"
                                         " T[1] catch comparisons of only part of the root."},
    "TypeConfusion": {"bugType": "CAN_OF_WORMS",
                      "description": "The key was built so that the signature is fully consistent under the typecode"
                                     " written in the SIGNATURE (a leaf whose one-time key uses another LM-OTS set,"
                                     " of the same hash function, of another one with the same lengths, or with the"
                                     " other output length; or a tree of another height or hash function). A"
                                     " verifier that takes lengths and hash function from the signature's typecode"
                                     " instead of comparing it with the key's accepts it (RFC 8554 Algorithm 6a"
                                     " steps 2c and 2g)."},
    "OtherHashFunction": {"bugType": "CAN_OF_WORMS",
                          "description": "A typecode of the parameter set with the same lengths but another hash"
                                         " function (SHA-256 and SHAKE256/256; SHA-256/192 and SHAKE256/192; RFC 9858"
                                         " Tables 1 and 2), while the hashes were computed with the function of this"
                                         " file. RFC 9858 Section 5: the hash function of the parameter set named is"
                                         " used for verification, so it is INVALID. Lengths match: only the"
                                         " typecode comparison or the choice of hash function stops it."},
    "OtherOutputLength": {"bugType": "BASIC",
                          "description": "A typecode of the same hash function family with the other output length"
                                         " (N24 and N32, M24 and M32; RFC 9858 Tables 1 and 2). Lengths no longer"
                                         " match (RFC 8554 Algorithm 6a steps 2c, 2g, 2i; Algorithm 6 step 2d)."},
    "WrongHashImplementation": {"bugType": "EDGE_CASE",
                                "description": "Every hash of the key and signature was computed with a wrong"
                                               " implementation of the named hash function: SHA-256/192 taken from"
                                               " the wrong end of SHA-256 or from SHA-224 (RFC 9858 2.1: SHA-256"
                                               " 'omitting the final 64 bits', with 'the same initial hash value'),"
                                               " SHAKE128 instead of SHAKE256 (2.2, 2.3 and 8.1), SHA3-256 instead of"
                                               " SHAKE256/256 (2.2). A verifier with the same mistake accepts it."},
    "UntruncatedDigest": {"bugType": "EDGE_CASE",
                          "description": "n = 24 sets: the message digest Q was taken with 32 bytes (untruncated"
                                         " SHA-256, or SHAKE256 with a 256-bit output) and the extra bytes reached"
                                         " the coefficients, either through the checksum (computed over 32 bytes) or"
                                         " directly (the checksum coefficients read from bytes 24 and 25 of Q). RFC"
                                         " 8554 Algorithm 4b step 3 with RFC 9858 2.1 and 2.3: Q has n = 24 bytes."
                                         " Note that for SHAKE256 the first 24 bytes are the same whatever the"
                                         " output length (FIPS 202 XOF), so only such a reuse of extra bytes can"
                                         " show a wrong output length."},
    "MixedHashFunctions": {"bugType": "EDGE_CASE",
                           "description": "The LMS tree and its LM-OTS keys, or two levels of the HSS key, use"
                                          " different hash functions (or n differs from m). RFC 8554 5.1: the two"
                                          " functions 'SHOULD be the same'; RFC 8554 Section 6 allows different"
                                          " parameter sets at different levels; RFC 9858 adds no rule. NIST SP"
                                          " 800-208 Section 4 forbids it 'when generating a key pair' and its"
                                          " Section 8.2 (verification) says nothing. The algorithms give a defined"
                                          " result (VALID), and the verifier is not told to reject: accepting and"
                                          " rejecting are both acceptable."},
})


def shake(label, n):
    return hashlib.shake_256((LABEL + label).encode()).digest(n)


def new_key(label, lms_type, ots_type, leaf_ots=None, I=None, hashes=None):
    n = R.LMOTS[ots_type][1]
    return R.LmsKey(lms_type, ots_type, shake(label + " / I", 16) if I is None else I, shake(label + " / SEED", n),
                    leaf_ots, hashes)


LEDGER = {}


def signed(key, msg, q, C=None, tag=None, **kw):
    """key.sign() with a ledger: a leaf may sign only one (message, C); crafted signatures register under a tag."""
    if C is None:
        C = key.randomizer(q)
    what = (msg, C) if tag is None else ("crafted", tag)
    prev = LEDGER.setdefault((key.I, key.seed, q), what)
    assert prev == what, ("leaf used twice", q, prev, what)
    return key.sign(msg, q, C=C, **kw)


def flip(b, pos, mask=1):
    b = bytearray(b)
    b[pos] ^= mask
    return bytes(b)


# --- Lenient verifiers: each one does one check of the RFC wrongly or not at all. The coherent negatives must be
# --- ACCEPTED by the lenient verifier they target (otherwise the vector would not test what it claims).

class QMod(R.Verifier):
    def leaf_index(self, q, h):
        return q % (2 ** h)


class LowByteTypes(R.Verifier):
    def read_type(self, b):
        return R.strTou32(b) & 0xFF


class Low31Types(R.Verifier):
    def read_type(self, b):
        return R.strTou32(b) & 0x7FFFFFFF


SHAKE_TO_SHA_OTS = {v: R.LMOTS_BY_W[w] for w, v in R.RFC9858_LMOTS_SHAKE_N32.items()}
SHAKE_TO_SHA_LMS = {v: R.LMS_BY_H[h] for h, v in R.RFC9858_LMS_SHAKE_M32.items()}


class SizeOnlyTypes(R.Verifier):
    """Takes only the sizes from RFC 9858 SHAKE typecodes and hashes with SHA-256 anyway."""

    def ots_params(self, t):
        return super().ots_params(SHAKE_TO_SHA_OTS.get(t, t))

    def lms_params(self, t):
        return super().lms_params(SHAKE_TO_SHA_LMS.get(t, t))

    def ots_hash(self, t):
        return super().ots_hash(SHAKE_TO_SHA_OTS.get(t, t))

    def lms_hash(self, t):
        return super().lms_hash(SHAKE_TO_SHA_LMS.get(t, t))


class HashOf(R.Verifier):
    """Uses one fixed hash function for every parameter set (the typecode only gives the lengths)."""

    def __init__(self, fam):
        self.f = R.HASHES[fam]

    def ots_hash(self, t):
        return self.f

    def lms_hash(self, t):
        return self.f


class HashFor(R.Verifier):
    """Replaces the hash function of the parameter sets of one family (a wrong implementation of that function)."""

    def __init__(self, fam, fn):
        self.fam, self.fn = fam, fn

    def ots_hash(self, t):
        return self.fn if R.LMOTS_HASH.get(t) == self.fam else super().ots_hash(t)

    def lms_hash(self, t):
        return self.fn if R.LMS_HASH.get(t) == self.fam else super().lms_hash(t)


class DigestVariant(R.Verifier):
    """Takes Q with 32 bytes for the n = 24 sets of one family and lets the extra bytes reach the coefficients."""

    def __init__(self, fam, how):
        self.fam, self.how = fam, how

    def message_digits(self, t, data, n, w, p, ls, hf):
        if R.LMOTS_HASH.get(t) != self.fam:
            return super().message_digits(t, data, n, w, p, ls, hf)
        Q32 = WIDE[self.fam](data)
        return wide_digits(Q32, n, w, p, ls, self.how)


WIDE = {"SHA-256/192": lambda d: hashlib.sha256(d).digest(), "SHAKE256/192": lambda d: hashlib.shake_256(d).digest(32)}


def wide_digits(Q32, n, w, p, ls, how):
    """Coefficients with a 32-byte Q: 'checksum' = Cksm over all 32 bytes; 'position' = coef(Q32 || Cksm(Q24))."""
    if how == "checksum":
        S = Q32[:n] + R._V.cksm(Q32, 32, w, ls)
    else:
        S = Q32 + R._V.cksm(Q32[:n], n, w, ls)
    return [R._V.coef(S, i, w) for i in range(p)]


class RestIsLastSig(R.Verifier):
    """Takes everything after the last signed public key as the last LMS signature (no length from its typecodes).
    Equivalent to the RFC for well-formed input; lets the next two classes reach Algorithm 6a."""

    def parse_last_sig(self, S):
        return S, b""


class KeyOtsType(RestIsLastSig):
    def ots_type_for(self, sigtype, keytype):
        return keytype


class SigOtsType(R.Verifier):
    def ots_type_for(self, sigtype, keytype):
        return sigtype


class KeyLmsType(RestIsLastSig):
    def lms_type_for(self, sigtype, keytype):
        return keytype


class SigLmsType(R.Verifier):
    def lms_type_for(self, sigtype, keytype):
        return sigtype


class LongPub(R.Verifier):
    def pub_length_ok(self, got, expected):
        return got >= expected


class RootPrefix(R.Verifier):
    def __init__(self, k):
        self.k = k

    def root_equal(self, Tc, T1):
        return Tc[:self.k] == T1[:self.k]


class IgnoreLevels(R.Verifier):
    def levels_ok(self, nspk, L):
        return True


class ParseByL(R.Verifier):
    def levels_ok(self, nspk, L):
        return L >= 1

    def levels_to_parse(self, nspk, L):
        return L - 1


def cks_zero(Q, n, w, ls):
    return b"\x00\x00"


def cks_noshift(Q, n, w, ls):
    return R.u16str(sum((2 ** w - 1) - R._V.coef(Q, i, w) for i in range(n * 8 // w)))


def cks_swapped(Q, n, w, ls):
    return R._V.cksm(Q, n, w, ls)[::-1]


class CksmVariant(R.Verifier):
    def __init__(self, fn):
        self.fn = fn

    def cksm(self, S, n, w, ls):
        return self.fn(S, n, w, ls)


class Doc:
    def __init__(self, notes=NOTES):
        self.groups = []
        self.pk = None
        self.notes = notes

    def group(self, pk):
        self.pk = pk
        self.groups.append({"type": "HssVerify", "publicKey": pk.hex(), "source": SOURCE, "tests": []})

    def add(self, comment, msg, sig, result, flags, lenient=()):
        got = R.hss_verify(msg, self.pk, sig)
        assert got == (result != "invalid"), (comment, result, got)
        for v in lenient:
            assert v.hss_verify(msg, self.pk, sig), ("lenient verifier rejects", comment, type(v).__name__)
        for f in flags:
            assert f in self.notes, f
        self.groups[-1]["tests"].append({"comment": comment, "msg": msg.hex(), "sig": sig.hex(), "result": result,
                                         "flags": flags})

    def finish(self, header):
        tc = 0
        for g in self.groups:
            for i, t in enumerate(g["tests"]):
                tc += 1
                g["tests"][i] = {"tcId": tc, **t}
        used = sorted({f for g in self.groups for t in g["tests"] for f in t["flags"]})
        return {"algorithm": "HSS-LMS", "header": header, "notes": {f: self.notes[f] for f in used},
                "numberOfTests": tc, "schema": "hss_verify_schema.json", "testGroups": self.groups}


def hss1(sig):
    """HSS signature with L = 1 around an LMS signature."""
    return u32(0) + sig


def search_C(key, q, msg, tag, pred):
    """A randomizer C such that pred(digits, u, w) holds (C may be chosen freely by a signer)."""
    ots = key.ots_type_at(q)
    n, w, p, ls = R.LMOTS[ots][1:]
    u = 8 * n // w
    for c in range(1 << 24):
        C = shake("%s / C search %d" % (tag, c), n)
        d = R.digits_of(key.message_digest(msg, q, C), ots)
        if pred(d, u, w):
            return C
    raise RuntimeError("no C found for " + tag)


class Fam:
    """A hash function family and the names and texts that depend on it. SHA-256 renders the texts of the first
    version exactly (its five files must not change)."""

    SLUG = {"SHA-256": "sha256_m32", "SHA-256/192": "sha256_m24", "SHAKE256/256": "shake_m32",
            "SHAKE256/192": "shake_m24"}
    TWIN = {"SHA-256": "SHAKE256/256", "SHAKE256/256": "SHA-256", "SHA-256/192": "SHAKE256/192",
            "SHAKE256/192": "SHA-256/192"}            # same lengths, another hash function
    OTHER_N = {"SHA-256": "SHA-256/192", "SHA-256/192": "SHA-256", "SHAKE256/256": "SHAKE256/192",
               "SHAKE256/192": "SHAKE256/256"}       # same family of functions, the other output length

    def __init__(self, name):
        self.name = name
        self.ots, self.lms = R.FAMILIES[name]["ots"], R.FAMILIES[name]["lms"]
        self.n = R.LMOTS[self.ots[8]][1]
        self.old = name == "SHA-256"
        self.slug = self.SLUG[name]
        self.twin, self.other_n = self.TWIN[name], self.OTHER_N[name]
        self.prefix = "" if self.old else name + " / "
        self.notes = NOTES if self.old else NOTES_9858
        self.sha = name.startswith("SHA-256")


def build_l1(fam, w):
    """File for one LM-OTS parameter set, L = 1, H5 of the family."""
    ots = fam.ots[w]
    oname = R.LMOTS[ots][0]
    n, _, p, ls = R.LMOTS[ots][1:]
    other_w = {1: 2, 2: 4, 4: 8, 8: 4}[w]
    other = fam.ots[other_w]
    same_size = R.FAMILIES[fam.twin]["ots"][w]
    other_n = R.FAMILIES[fam.other_n]["ots"][w]
    H5, H10 = fam.lms[5], fam.lms[10]
    lname = R.LMS[H5][0]
    twin5, othern5 = R.FAMILIES[fam.twin]["lms"][5], R.FAMILIES[fam.other_n]["lms"][5]
    alias5 = 0x100 | H5
    tag = fam.prefix + "W%d" % w
    A = new_key(tag + " / key A", H5, ots)
    h = A.h
    pk = u32(1) + A.pub()
    d = Doc(fam.notes)
    d.group(pk)
    prefix = 22 + n                           # I || u32str(q) || u16str(D_MESG) || C

    # ---------------- valid ----------------
    base = signed(A, MSG, 0)
    d.add("baseline, first leaf q = 0", MSG, hss1(base), "valid", ["ValidSignature", "LeafBoundary"])
    last = signed(A, MSG, 2 ** h - 1)
    d.add("last leaf q = 2^h - 1 = 31", MSG, hss1(last), "valid", ["ValidSignature", "LeafBoundary"])
    d.add("empty message", b"", hss1(signed(A, b"", 1)), "valid", ["ValidSignature", "EmptyMessage"])
    long_msg = shake("long message", 300)
    if fam.sha:
        blocks, bname = -(-(prefix + 300 + 9) // 64), "SHA-256"
    else:
        blocks, bname = -(-(prefix + 300 + 1) // 136), "SHAKE256"
    d.add("message of 300 bytes (%d %s blocks with the %d-byte prefix)" % (blocks, bname, prefix), long_msg,
          hss1(signed(A, long_msg, 2)), "valid", ["ValidSignature", "LongMessage"])
    targets = (55, 56, 64) if fam.sha else (135, 136, 137)
    for q, tg in zip((3, 4, 5), targets):
        ln = tg - prefix
        m = shake("padding message %d" % ln, ln)
        d.add("message of %d byte(s): the message hash input is %d bytes" % (ln, prefix + ln), m,
              hss1(signed(A, m, q)), "valid", ["ValidSignature", "MessagePaddingBoundary"])
    top = 2 ** w - 1
    C6 = search_C(A, 6, MSG, tag + " boundary A",
                  lambda dg, u, w_: 0 in dg[:u] and top in dg[:u] and dg[-1] == top)
    d.add("C chosen so that the hash part has coefficients 0 and 2^w - 1 and the last checksum coefficient is"
          " 2^w - 1 (a chain with no iteration)", MSG, hss1(signed(A, MSG, 6, C=C6)), "valid",
          ["ValidSignature", "ChainBoundary"])
    C7 = search_C(A, 7, MSG, tag + " boundary B", lambda dg, u, w_: 0 in dg[:u] and top in dg[:u] and dg[-1] == 0)
    d.add("C chosen so that the last checksum coefficient is 0 (a full chain)", MSG, hss1(signed(A, MSG, 7, C=C7)),
          "valid", ["ValidSignature", "ChainBoundary"])

    # ---------------- acceptable ----------------
    d.add("one zero byte after the LMS signature (HSS signature one byte long; Section 6.3 does not examine it)",
          MSG, hss1(base) + b"\x00", "acceptable", ["TrailingData"])

    # ---------------- lengths ----------------
    d.add("Nspk = 0 and no LMS signature (Algorithm 6a step 1)", MSG, u32(0), "invalid", ["ShortSignature"])
    d.add("LMS signature of 7 bytes (Algorithm 6a step 1)", MSG, hss1(base[:7]), "invalid", ["ShortSignature"])
    d.add("LMS signature of 8 bytes: q and the LM-OTS typecode only (Algorithm 6a step 2d)", MSG, hss1(base[:8]),
          "invalid", ["ShortSignature"])
    k = 8 + n * (p + 1)
    d.add("LMS signature truncated after the LM-OTS signature, no LMS typecode (Algorithm 6a step 2d)", MSG,
          hss1(base[:k]), "invalid", ["ShortSignature"])
    d.add("LMS signature truncated after the LMS typecode, no path (Algorithm 6a step 2i)", MSG, hss1(base[:k + 4]),
          "invalid", ["IncorrectSignatureLength"])
    d.add("LMS signature one byte short (Algorithm 6a step 2i)", MSG, hss1(base[:-1]), "invalid",
          ["IncorrectSignatureLength"])

    # ---------------- q ----------------
    d.add("q = 2^h = 32 with the signature of leaf 0 (Algorithm 6a step 2i)", MSG,
          hss1(A.sign(MSG, 0, q_field=32)), "invalid", ["InvalidLeafIndex", "LeafIndexAlias"], [QMod()])
    d.add("q = 2^h + 1 = 33 with the signature of leaf 1 (Algorithm 6a step 2i)", b"",
          hss1(A.sign(b"", 1, q_field=33)), "invalid", ["InvalidLeafIndex", "LeafIndexAlias"], [QMod()])
    d.add("q = 2^32 - 1 with the signature of leaf 31 (Algorithm 6a step 2i)", MSG,
          hss1(A.sign(MSG, 31, q_field=0xFFFFFFFF)), "invalid", ["InvalidLeafIndex", "LeafIndexAlias"], [QMod()])
    d.add("q = 2^31 with the signature of leaf 0 (Algorithm 6a step 2i)", MSG,
          hss1(A.sign(MSG, 0, q_field=0x80000000)), "invalid", ["InvalidLeafIndex", "LeafIndexAlias"], [QMod()])
    d.add("q = 1 with the signature of leaf 0 (q enters every hash; Algorithm 6 step 4)", MSG,
          hss1(A.sign(MSG, 0, q_field=1)), "invalid", ["ModifiedLeafIndex"])

    # ---------------- typecodes in the signature (key unchanged) ----------------
    # The body of the signature stays the valid one: a verifier that parses with the key's typecode and never
    # compares the two (KeyOtsType) accepts every one of these.
    if fam.old:
        entries = [(other, "another RFC 8554 set, %s (different size)" % R.LMOTS[other][0], []),
                   (same_size, "0x%08X, RFC 9858 LMOTS_SHAKE_N32_W%d (same size)" % (same_size, w), ["SameSizeType"])]
    else:
        entries = [(other, "another set of the same function, %s (different size)" % R.LMOTS[other][0], []),
                   (same_size, "0x%08X, %s (same lengths, another hash function)" % (same_size,
                                                                                     R.LMOTS[same_size][0]),
                    ["OtherHashFunction"]),
                   (other_n, "0x%08X, %s (the other output length)" % (other_n, R.LMOTS[other_n][0]),
                    ["OtherOutputLength"])]
    entries += [(0, "0, reserved", ["UnknownType"]),
                (0x100 | ots, "0x%08X, undefined; its lowest byte is %d" % (0x100 | ots, ots),
                 ["UnknownType", "TypecodeAlias"]),
                (0xFFFFFFFF, "0xFFFFFFFF", ["UnknownType"])]
    for code, what, fl in entries:
        len_ = [KeyOtsType()] + ([LowByteTypes()] if code == 0x100 | ots else [])
        d.add("LM-OTS typecode in the signature = %s; key: %s (Algorithm 6a step 2c; Section 9)" % (what, oname),
              MSG, hss1(A.sign(MSG, 0, ots_type_field=code)), "invalid", ["OtsTypeMismatch"] + fl, len_)
    if fam.old:
        entries = [(6, "LMS_SHA256_M32_H10 (different size: the path has 5 nodes, not 10)", []),
                   (0x0F, "0x0000000F, RFC 9858 LMS_SHAKE_M32_H5 (same size)", ["SameSizeType"])]
    else:
        entries = [(H10, "%s (different size: the path has 5 nodes, not 10)" % R.LMS[H10][0], []),
                   (twin5, "0x%08X, %s (same lengths, another hash function)" % (twin5, R.LMS[twin5][0]),
                    ["OtherHashFunction"]),
                   (othern5, "0x%08X, %s (the other output length)" % (othern5, R.LMS[othern5][0]),
                    ["OtherOutputLength"])]
    entries += [(0, "0, reserved", ["UnknownType"]),
                (alias5, "0x%08X, undefined; its lowest byte is %d" % (alias5, H5), ["UnknownType", "TypecodeAlias"]),
                (0xFFFFFFFF, "0xFFFFFFFF", ["UnknownType"])]
    for code, what, fl in entries:
        len_ = [KeyLmsType()] + ([LowByteTypes()] if code == alias5 else [])
        d.add("LMS typecode in the signature = %s; key: %s (Algorithm 6a step 2g; Section 9)" % (what, lname),
              MSG, hss1(A.sign(MSG, 0, lms_type_field=code)), "invalid", ["LmsTypeMismatch"] + fl, len_)

    # ---------------- modified signature ----------------
    pth = 12 + n * (p + 1)
    for what, pos in (("C", 8), ("y[0]", 8 + n), ("y[%d] (middle)" % (p // 2), 8 + n * (1 + p // 2)),
                      ("y[%d] (last checksum chain)" % (p - 1), 8 + n * p), ("path[0]", pth),
                      ("path[%d] (last)" % (h - 1), pth + n * (h - 1))):
        d.add("lowest bit of the last byte of %s flipped (Algorithm 6 step 4)" % what, MSG,
              hss1(flip(base, pos + n - 1)), "invalid", ["ModifiedSignature"])
    sw = bytearray(base)
    sw[pth:pth + n], sw[pth + n:pth + 2 * n] = base[pth + n:pth + 2 * n], base[pth:pth + n]
    d.add("path[0] and path[1] swapped (Algorithm 6 step 4)", MSG, hss1(bytes(sw)), "invalid", ["ModifiedSignature"])
    d.add("message with one bit flipped (Algorithm 6 step 4)", flip(MSG, len(MSG) - 1), hss1(base), "invalid",
          ["ModifiedMessage"])

    # ---------------- checksum ----------------
    variants = [(8, "omitted (checksum chains for Cksm = 0)", cks_zero),
                (10, "with its two bytes swapped", cks_swapped)]
    if ls:
        variants.insert(1, (9, "not shifted left by ls = %d" % ls, cks_noshift))
    for q, what, fn in variants:
        Q = A.message_digest(MSG, q)
        dg = R.digits_of(Q, ots, cksum=fn(Q, n, w, ls))
        assert dg != R.digits_of(Q, ots)
        sig = signed(A, MSG, q, digits=dg, tag="checksum " + what)
        d.add("hash chains correct, checksum chains for the checksum %s (Algorithm 4b step 3; Section 4.4)" % what,
              MSG, hss1(sig), "invalid", ["Checksum"], [CksmVariant(fn)])
    Q = A.message_digest(MSG, 11)
    dg = R.digits_of(Q, ots)
    i = next(i for i in range(8 * n // w) if dg[i] < top)
    dg2 = list(dg)
    dg2[i] += 1
    sig = signed(A, MSG, 11, digits=dg2, tag="advanced chain")
    d.add("y[%d] advanced one step, as a forger can do from a valid signature; the checksum chains would have to go"
          " back (Algorithm 4b step 3; Section 9.3)" % i, MSG, hss1(sig), "invalid", ["Checksum"])

    # ---------------- modified public key (signature: baseline) ----------------
    def kgroup(key_bytes, comment, flags, lenient=(), L=1, sig=None):
        d.group(u32(L) + key_bytes)
        d.add(comment, MSG, hss1(base) if sig is None else sig, "invalid", flags, lenient)

    pub = A.pub()
    kgroup(pub[:-1], "LMS public key one byte short (Algorithm 6 step 2d)", ["IncorrectPublicKeyLength"])
    kgroup(pub + b"\x00", "LMS public key one byte long (Algorithm 6 step 2d)", ["IncorrectPublicKeyLength"],
           [LongPub()])
    kgroup(flip(pub, 8, 0x80), "highest bit of I flipped (Algorithm 6 step 4)", ["ModifiedPublicKey"])
    for byte, len_ in ((0, []), (16, [RootPrefix(16)]), (n - 1, [RootPrefix(n - 1)])):
        kgroup(flip(pub, 24 + byte), "lowest bit of byte %d of T[1] flipped (Algorithm 6 step 4)" % byte,
               ["ModifiedPublicKey"], len_)
    if fam.old:
        entries = [(6, "LMS_SHA256_M32_H10 (the key length does not change: m = 32)", ["LmsTypeMismatch"],
                    [SigLmsType()]),
                   (0x0F, "0x0000000F, RFC 9858 LMS_SHAKE_M32_H5", ["LmsTypeMismatch", "SameSizeType"], [])]
    else:
        entries = [(H10, "%s (the key length does not change: m = %d)" % (R.LMS[H10][0], n), ["LmsTypeMismatch"],
                    [SigLmsType()]),
                   (twin5, "0x%08X, %s (same lengths, another hash function)" % (twin5, R.LMS[twin5][0]),
                    ["LmsTypeMismatch", "OtherHashFunction"], [SigLmsType()]),
                   (othern5, "0x%08X, %s (the other output length: the key length no longer matches)"
                    % (othern5, R.LMS[othern5][0]), ["LmsTypeMismatch", "OtherOutputLength"], [])]
    entries += [(0, "0, reserved", ["UnknownType"], []),
                (alias5, "0x%08X, undefined" % alias5, ["UnknownType", "TypecodeAlias"], [LowByteTypes()])]
    for code, what, fl, len_ in entries:
        kgroup(A.pub(lms_type=code), "LMS typecode of the key = %s; signature: H5 (Algorithm 6 step 2c, 6a step 2g;"
                                     " Section 9)" % what, fl, len_)
    if fam.old:
        entries = [(other, R.LMOTS[other][0], [], [SigOtsType()]),
                   (same_size, "0x%08X, RFC 9858 LMOTS_SHAKE_N32_W%d" % (same_size, w), ["SameSizeType"],
                    [SigOtsType()])]
    else:
        entries = [(other, R.LMOTS[other][0], [], [SigOtsType()]),
                   (same_size, "0x%08X, %s (same lengths, another hash function)" % (same_size,
                                                                                     R.LMOTS[same_size][0]),
                    ["OtherHashFunction"], [SigOtsType()]),
                   (other_n, "0x%08X, %s (the other output length)" % (other_n, R.LMOTS[other_n][0]),
                    ["OtherOutputLength"], [SigOtsType()])]
    entries += [(0x100 | ots, "0x%08X, undefined" % (0x100 | ots), ["UnknownType", "TypecodeAlias"],
                 [LowByteTypes()])]
    for code, what, fl, len_ in entries:
        kgroup(A.pub(ots_type=code), "LM-OTS typecode of the key = %s; signature: %s (Algorithm 6a step 2c;"
                                     " Section 9)" % (what, oname), ["OtsTypeMismatch"] + fl, len_)

    # ---------------- coherent: key and signature changed together ----------------
    unknown = "(Section 9: unknown type)"
    named = "(RFC 9858 Section 5: verification uses the hash function of the set named)"
    entries = [(None, 0x100 | ots, "LM-OTS typecode 0x%08X" % (0x100 | ots), ["UnknownType", "TypecodeAlias"],
                [LowByteTypes()], unknown),
               (None, 0x80000000 | ots, "LM-OTS typecode 0x%08X" % (0x80000000 | ots),
                ["UnknownType", "TypecodeAlias"], [Low31Types()], unknown),
               (alias5, None, "LMS typecode 0x%08X" % alias5, ["UnknownType", "TypecodeAlias"], [LowByteTypes()],
                unknown),
               (0x80000000 | H5, None, "LMS typecode 0x%08X" % (0x80000000 | H5), ["UnknownType", "TypecodeAlias"],
                [Low31Types()], unknown)]
    if fam.old:
        entries += [(None, same_size, "LM-OTS typecode 0x%08X (RFC 9858 SHAKE), hashes SHA-256" % same_size,
                     ["UnknownType", "SameSizeType"], [SizeOnlyTypes()], unknown),
                    (0x0F, None, "LMS typecode 0x0000000F (RFC 9858 SHAKE), hashes SHA-256",
                     ["UnknownType", "SameSizeType"], [SizeOnlyTypes()], unknown)]
    else:
        entries += [(None, same_size, "LM-OTS typecode 0x%08X (%s), hashes %s" % (same_size, R.LMOTS[same_size][0],
                                                                                  fam.name),
                     ["OtherHashFunction"], [HashOf(fam.name)], named),
                    (twin5, None, "LMS typecode 0x%08X (%s), hashes %s" % (twin5, R.LMS[twin5][0], fam.name),
                     ["OtherHashFunction"], [HashOf(fam.name)], named),
                    (twin5, same_size, "LMS and LM-OTS typecodes of %s, hashes %s" % (fam.twin, fam.name),
                     ["OtherHashFunction"], [HashOf(fam.name)], named)]
    for lc, oc, what, fl, len_, why in entries:
        kgroup(A.pub(lms_type=lc, ots_type=oc),
               "key and signature both carry the %s; everything else as in the valid baseline %s" % (what, why), fl,
               len_, sig=hss1(A.sign(MSG, 0, ots_type_field=oc, lms_type_field=lc)))

    B = new_key(tag + " / key B, leaf 0 uses another LM-OTS set", H5, ots, leaf_ots={0: other})
    kgroup(B.pub(), "the signature is a genuine %s signature of leaf 0, whose one-time key in this tree really uses"
                    " %s; the key says %s (Algorithm 6a step 2c)" % (R.LMOTS[other][0], R.LMOTS[other][0], oname),
           ["OtsTypeMismatch", "TypeConfusion"], [SigOtsType()], sig=hss1(signed(B, MSG, 0)))
    Ckey = new_key(tag + " / key C, H10", H10, ots)
    kgroup(Ckey.pub(lms_type=H5), "the key says %s but its T[1] is the root of an H10 tree; the signature is a"
                                  " genuine H10 signature of leaf 0 (Algorithm 6a step 2g)" % lname,
           ["LmsTypeMismatch", "TypeConfusion"], [SigLmsType()], sig=hss1(signed(Ckey, MSG, 0)))
    d.group(u32(1) + Ckey.pub())
    d.add("%s, last leaf q = 1023" % R.LMS[H10][0], MSG, hss1(signed(Ckey, MSG, 1023)), "valid",
          ["ValidSignature", "LeafBoundary"])
    D = new_key(tag + " / key D, same I as key A", H5, ots, I=A.I)
    kgroup(D.pub(), "key with the same identifier I as the signing key but another tree (Algorithm 6 step 4)",
           ["WrongKey"])

    first = ("Test vectors of type HssVerify are meant for the verification of HSS/LMS signatures (RFC 8554, Section"
             " 6.3 and Algorithms 6, 6a and 4b).")
    if not fam.old:
        first = first[:-2] + ", with the %s parameter sets of RFC 9858)." % fam.name
    return d.finish([
        first,
        "This file: L = 1, %s (one group with H10) and %s. An implementation of LMS alone can run the"
        " vectors by removing the 4-byte L from the key and the 4-byte Nspk = 0 from the signature." % (lname, oname),
        "It covers lengths, the leaf index q, typecodes (mismatched, unknown, truncatable and same-size RFC 9858"
        " codes), modified signatures and keys, and the LM-OTS checksum." if fam.old else
        "It covers lengths, the leaf index q, typecodes (mismatched, unknown, truncatable, of another hash function"
        " with the same lengths and of the other output length), modified signatures and keys, and the LM-OTS"
        " checksum.",
    ])


def build_multilevel(fam):
    d = Doc(fam.notes)
    W8, H5, H10, W4, W2 = fam.ots[8], fam.lms[5], fam.lms[10], fam.ots[4], fam.ots[2]
    n = fam.n
    alias5 = 0x100 | H5

    def levels(tag, spec):
        return [new_key("%s / level %d" % (fam.prefix + tag, i), lt, ot) for i, (lt, ot) in enumerate(spec)]

    # ---------------- L = 2 ----------------
    R2, K1 = levels("L2", [(H5, W8), (H5, W8)])
    H2 = R.HssKey([R2, K1])
    pk2 = H2.pub()
    sig0, pub1 = signed(R2, K1.pub(), 0), K1.pub()
    sig1 = signed(K1, MSG, 0)
    s2 = R.hss_assemble(1, [sig0, pub1, sig1])
    assert s2 == H2.sign(MSG, [0, 0])
    d.group(pk2)
    d.add("L = 2, %s and %s at both levels" % (R.LMS[H5][0], R.LMOTS[W8][0]), MSG, s2, "valid", ["ValidSignature"])
    d.add("L = 2, empty message", b"", R.hss_assemble(1, [sig0, pub1, signed(K1, b"", 1)]), "valid",
          ["ValidSignature", "EmptyMessage"])
    K1last = new_key(fam.prefix + "L2 / level 1 under leaf 31", H5, W8)
    d.add("L = 2, last leaf at both levels (q = 31)", MSG,
          R.hss_assemble(1, [signed(R2, K1last.pub(), 31), K1last.pub(), signed(K1last, MSG, 31)]), "valid",
          ["ValidSignature", "LeafBoundary"])
    d.add("one zero byte after the last LMS signature (Section 6.3 does not examine it)", MSG, s2 + b"\x00",
          "acceptable", ["TrailingData"])
    d.add("a second copy of the last LMS signature after it (Section 6.3 does not examine it)", MSG, s2 + sig1,
          "acceptable", ["TrailingData"])
    d.add("message with one bit flipped (Section 6.3)", flip(MSG, 0), s2, "invalid", ["ModifiedMessage"])
    d.add("Nspk = 0 instead of 1, rest unchanged (Section 6.3: Nspk + 1 != L)", MSG, u32(0) + s2[4:], "invalid",
          ["LevelMismatch"], [ParseByL()])
    d.add("Nspk = 2 instead of 1, rest unchanged (Section 6.3: Nspk + 1 != L)", MSG, u32(2) + s2[4:], "invalid",
          ["LevelMismatch"], [ParseByL()])
    d.add("Nspk = 0 and the root key's own LMS signature of the message: a valid chain of depth 1 from the same root"
          " (Section 6.3: Nspk + 1 != L)", MSG, u32(0) + signed(R2, MSG, 1), "invalid", ["LevelMismatch"],
          [IgnoreLevels()])
    for what, p1 in (("LMS typecode H5 -> H10", u32(H10) + pub1[4:]), ("LM-OTS typecode W8 -> W4", pub1[:4] + u32(W4) +
                                                                       pub1[8:]),
                     ("highest bit of I flipped", flip(pub1, 8, 0x80)), ("lowest bit of T[1] flipped",
                                                                          flip(pub1, len(pub1) - 1))):
        d.add("pub[1]: %s (Section 6.3: sig[0] does not verify it)" % what, MSG, R.hss_assemble(1, [sig0, p1, sig1]),
              "invalid", ["ModifiedIntermediateKey"])
    pub1a = K1.pub(lms_type=alias5)
    d.add("pub[1] and sig[1] carry LMS typecode 0x%08X and sig[0] is a genuine signature of that pub[1]"
          " (Section 9: unknown type)" % alias5, MSG,
          R.hss_assemble(1, [signed(R2, pub1a, 3), pub1a, K1.sign(MSG, 0, lms_type_field=alias5)]), "invalid",
          ["UnknownType", "TypecodeAlias"], [LowByteTypes()])
    for what, pos in (("C", 8), ("y[0]", 8 + n), ("the last path node", len(sig0) - 1)):
        d.add("sig[0]: one bit flipped in %s (Section 6.3)" % what, MSG,
              R.hss_assemble(1, [flip(sig0, pos if pos == len(sig0) - 1 else pos + n - 1), pub1, sig1]), "invalid",
              ["ModifiedIntermediateSignature"])
    d.add("sig[0]: q = 2^h = 32 with the signature of leaf 0 (Algorithm 6a step 2i)", MSG,
          R.hss_assemble(1, [R2.sign(pub1, 0, q_field=32), pub1, sig1]), "invalid",
          ["ModifiedIntermediateSignature", "InvalidLeafIndex", "LeafIndexAlias"], [QMod()])
    d.add("levels swapped: sig[1] || pub[1] || sig[0] (Section 6.3)", MSG, R.hss_assemble(1, [sig1, pub1, sig0]),
          "invalid", ["SwappedLevels"])
    K1b = new_key(fam.prefix + "L2 / another level 1 key", H5, W8)
    sigb = signed(K1b, MSG, 0)
    d.add("sig[0] and pub[1] valid; the message signature was made by another bottom key (Section 6.3)", MSG,
          R.hss_assemble(1, [sig0, pub1, sigb]), "invalid", ["WrongBottomKey"])
    d.add("sig[0] signs pub[1]; the signature carries another bottom key pub[1]' with a valid signature of the"
          " message (Section 6.3)", MSG, R.hss_assemble(1, [sig0, K1b.pub(), sigb]), "invalid", ["WrongBottomKey"])
    d.add("sig[0] is a valid root signature of another bottom key; pub[1] and sig[1] valid together (Section 6.3)",
          MSG, R.hss_assemble(1, [signed(R2, K1b.pub(), 2), pub1, sig1]), "invalid", ["WrongBottomKey"])
    n0 = 4 + len(sig0)
    for what, cut in (("in the middle of sig[0]", 4 + len(sig0) // 2), ("in the middle of pub[1] (after 28 bytes)",
                                                                        n0 + 28),
                      ("right after pub[1] (no message signature)", n0 + len(pub1))):
        d.add("signature truncated %s (Section 6.3; Algorithm 6a)" % what, MSG, s2[:cut], "invalid",
              ["TruncatedSignature"])
    d.add("signature one byte short (Algorithm 6a step 2i)", MSG, s2[:-1], "invalid", ["IncorrectSignatureLength"])
    d.add("one zero byte inserted between pub[1] and sig[1] (sig[1] can no longer be parsed; Algorithm 6a)", MSG,
          R.hss_assemble(1, [sig0, pub1, b"\x00" + sig1]), "invalid", ["IncorrectSignatureLength"])
    d.add("top level dropped: Nspk = 0 || sig[1] (a valid signature by pub[1]) against the real root"
          " (Section 6.3)", MSG, u32(0) + sig1, "invalid", ["DroppedLevel", "LevelMismatch"])
    d.group(u32(1) + R2.pub())
    d.add("top level dropped and L = 1 in the key: Nspk = 0 || sig[1] against the root pub[0] (Section 6.3)", MSG,
          u32(0) + sig1, "invalid", ["DroppedLevel"])
    d.add("L = 1 in the key, valid two-level signature (Section 6.3: Nspk + 1 != L)", MSG, s2, "invalid",
          ["LevelMismatch"], [IgnoreLevels()])
    d.group(u32(3) + R2.pub())
    d.add("L = 3 in the key, valid two-level signature (Section 6.3: Nspk + 1 != L)", MSG, s2, "invalid",
          ["LevelMismatch"], [IgnoreLevels()])
    d.group(u32(1) + K1.pub())
    d.add("control for the dropped-level vectors: the bottom key used alone as an L = 1 key, Nspk = 0 || sig[1]",
          MSG, u32(0) + sig1, "valid", ["ValidSignature"])
    d.group(R2.pub())
    d.add("LMS public key (no L) given as the HSS key, valid two-level signature (Section 6.3; Algorithm 6 step"
          " 2d)", MSG, s2, "invalid", ["FormatConfusion"])

    # ---------------- L = 1 and L = 0 ----------------
    R1 = new_key(fam.prefix + "L1 / level 0", H5, W8)
    l1 = signed(R1, MSG, 0)
    d.group(u32(1) + R1.pub())
    d.add("L = 1, valid", MSG, u32(0) + l1, "valid", ["ValidSignature"])
    assert R.strTou32(l1[8:12]) != W8
    d.add("LMS signature without Nspk (q = 0 is read as Nspk; Section 6.3 then Algorithm 6a step 2c)", MSG, l1,
          "invalid", ["FormatConfusion"])
    d.group(R1.pub())
    d.add("LMS public key (no L) with a valid L = 1 HSS signature (Section 6.3; Algorithm 6 step 2d)", MSG,
          u32(0) + l1, "invalid", ["FormatConfusion"])
    d.group(u32(0) + R1.pub())
    d.add("L = 0 in the key, valid L = 1 signature (Section 6.3: Nspk + 1 != L)", MSG, u32(0) + l1, "invalid",
          ["InvalidLevels"])
    d.add("L = 0 in the key, Nspk = 0xFFFFFFFF followed by one LMS signature (Section 6.3: Nspk + 1 = 2^32 != 0)",
          MSG, u32(0xFFFFFFFF) + l1, "invalid", ["InvalidLevels"])

    # ---------------- L = 3 ----------------
    R3, K31, K32 = levels("L3", [(H5, W8)] * 3)
    H3 = R.HssKey([R3, K31, K32])
    p3 = [signed(R3, K31.pub(), 0), K31.pub(), signed(K31, K32.pub(), 0), K32.pub(), signed(K32, MSG, 0)]
    s3 = R.hss_assemble(2, p3)
    assert s3 == H3.sign(MSG, [0, 0, 0])
    d.group(H3.pub())
    d.add("L = 3, H5/W8 at every level", MSG, s3, "valid", ["ValidSignature"])
    d.add("Nspk = 1 instead of 2, rest unchanged (Section 6.3)", MSG, u32(1) + s3[4:], "invalid", ["LevelMismatch"],
          [ParseByL()])
    d.add("Nspk = 3 instead of 2, rest unchanged (Section 6.3)", MSG, u32(3) + s3[4:], "invalid", ["LevelMismatch"],
          [ParseByL()])
    d.add("signed public keys swapped: sig[1] || pub[2] || sig[0] || pub[1] || sig[2] (Section 6.3)", MSG,
          R.hss_assemble(2, [p3[2], p3[3], p3[0], p3[1], p3[4]]), "invalid", ["SwappedLevels"])
    d.add("sig[1] (the middle level): one bit flipped in y[0] (Section 6.3)", MSG,
          R.hss_assemble(2, [p3[0], p3[1], flip(p3[2], 8 + 2 * n - 1), p3[3], p3[4]]), "invalid",
          ["ModifiedIntermediateSignature"])
    d.add("top level dropped: Nspk = 1 || sig[1] || pub[2] || sig[2] against the real root (Section 6.3)", MSG,
          R.hss_assemble(1, p3[2:]), "invalid", ["DroppedLevel", "LevelMismatch"])
    d.group(u32(2) + R3.pub())
    d.add("L = 2 in the key, valid three-level signature (Section 6.3: Nspk + 1 != L)", MSG, s3, "invalid",
          ["LevelMismatch"], [IgnoreLevels()])
    d.add("top level dropped and L = 2 in the key: Nspk = 1 || sig[1] || pub[2] || sig[2] (Section 6.3: sig[1] is"
          " not a signature by pub[0])", MSG, R.hss_assemble(1, p3[2:]), "invalid", ["DroppedLevel"])

    # ---------------- mixed parameter sets (one hash function) ----------------
    M2 = R.HssKey(levels("mixed L2", [(H10, W4), (H5, W8)]))
    d.group(M2.pub())
    d.add("L = 2, %s / %s over H5 / W8 (as RFC 8554 Test Case 2), top leaf 1023" % (R.LMS[H10][0], R.LMOTS[W4][0]),
          MSG, R.hss_assemble(1, [signed(M2.levels[0], M2.levels[1].pub(), 1023), M2.levels[1].pub(),
                                  signed(M2.levels[1], MSG, 0)]), "valid", ["ValidSignature", "MixedParameterSets",
                                                                            "LeafBoundary"])
    M3 = R.HssKey(levels("mixed L3", [(H5, W8), (H5, W4), (H5, W2)]))
    d.group(M3.pub())
    lv = M3.levels
    d.add("L = 3, LM-OTS W8, W4 and W2 at levels 0, 1 and 2", MSG,
          R.hss_assemble(2, [signed(lv[0], lv[1].pub(), 0), lv[1].pub(), signed(lv[1], lv[2].pub(), 0), lv[2].pub(),
                             signed(lv[2], MSG, 0)]), "valid", ["ValidSignature", "MixedParameterSets"])

    # ---------------- L = 8 and L = 9 ----------------
    L9 = levels("L9", [(H5, W8)] * 9)
    p8 = []
    for i in range(7):
        p8 += [signed(L9[i], L9[i + 1].pub(), 0), L9[i + 1].pub()]
    s8 = R.hss_assemble(7, p8 + [signed(L9[7], MSG, 0)])
    d.group(R.HssKey(L9[:8]).pub())
    d.add("L = 8, the maximum number of levels", MSG, s8, "valid", ["ValidSignature", "MaxLevels"])
    for lvl in (3, 6):
        pp = list(p8) + [signed(L9[7], MSG, 0)]
        pp[2 * lvl] = flip(pp[2 * lvl], 8 + 2 * n - 1)
        d.add("L = 8, sig[%d] (signature of pub[%d]): one bit flipped in y[0] (Section 6.3)" % (lvl, lvl + 1), MSG,
              R.hss_assemble(7, pp), "invalid", ["ModifiedIntermediateSignature"])
    s9 = R.hss_assemble(8, p8 + [signed(L9[7], L9[8].pub(), 1), L9[8].pub(), signed(L9[8], MSG, 0)])
    d.group(R.HssKey(L9).pub())
    d.add("L = 9: well-formed nine-level key and signature (Section 6 limits L to 1..8; Section 6.3 does not check"
          " it)", MSG, s9, "acceptable", ["TooManyLevels"])

    first = ("Test vectors of type HssVerify are meant for the verification of HSS/LMS signatures (RFC 8554, Section"
             " 6.3 and Algorithms 6, 6a and 4b).")
    if not fam.old:
        first = first[:-2] + ", with the %s parameter sets of RFC 9858)." % fam.name
    return d.finish([
        first,
        "This file covers the HSS level: L = 0, 1, 2, 3, 8 and 9, Nspk against L, intermediate keys and signatures,"
        " swapped and dropped levels, truncation, trailing data and LMS/HSS format confusion.",
        "Unless a group says otherwise the LMS keys are %s with %s." % (R.LMS[H5][0], R.LMOTS[W8][0]),
    ])


def build_mixed():
    """What only exists with several hash functions."""
    d = Doc(NOTES_9858)
    F = {f: Fam(f) for f in R.HASHES}
    P = "mixed families / "
    same_len = (("SHA-256", "SHAKE256/256"), ("SHAKE256/256", "SHA-256"), ("SHA-256/192", "SHAKE256/192"),
                ("SHAKE256/192", "SHA-256/192"))
    other_len = (("SHA-256/192", "SHA-256"), ("SHA-256", "SHA-256/192"), ("SHAKE256/192", "SHAKE256/256"),
                 ("SHAKE256/256", "SHAKE256/192"))
    ln, on = lambda t: R.LMS[t][0], lambda t: R.LMOTS[t][0]

    # ---- a leaf whose one-time key belongs to another family (same lengths, then the other output length) ----
    for pairs, flag, what in ((same_len, "OtherHashFunction", "same lengths, another hash function"),
                              (other_len, "OtherOutputLength", "the other output length")):
        for f, g in pairs:
            K = new_key(P + "leaf of %s in a %s key" % (f, g), F[g].lms[5], F[g].ots[8], leaf_ots={0: F[f].ots[8]})
            d.group(u32(1) + K.pub())
            d.add("key %s / %s; the signature is a genuine %s signature of leaf 0, whose one-time key in this tree"
                  " really uses that set (%s; RFC 8554 Algorithm 6a step 2c)"
                  % (ln(F[g].lms[5]), on(F[g].ots[8]), on(F[f].ots[8]), what), MSG, hss1(signed(K, MSG, 0)),
                  "invalid", ["OtsTypeMismatch", "TypeConfusion", flag], [SigOtsType()])

    # ---- a tree of one family under the LMS typecode of another with the same lengths ----
    for f, g in same_len:
        K = new_key(P + "tree of %s, key says %s" % (f, g), F[f].lms[5], F[f].ots[8])
        d.group(u32(1) + K.pub(lms_type=F[g].lms[5]))
        d.add("the key says %s but its tree (and T[1]) was computed with %s; the signature is a genuine %s signature"
              " (RFC 8554 Algorithm 6a step 2g)" % (ln(F[g].lms[5]), f, ln(F[f].lms[5])), MSG,
              hss1(signed(K, MSG, 0)), "invalid", ["LmsTypeMismatch", "TypeConfusion", "OtherHashFunction"],
              [SigLmsType()])

    # ---- wrong implementations of the hash functions ----
    wrong = [("SHA-256/192", "SHA-256 with the FIRST 64 bits omitted (the wrong end)",
              lambda x: hashlib.sha256(x).digest()[8:], "RFC 9858 2.1"),
             ("SHA-256/192", "SHA-224 truncated to 192 bits (another initial value)",
              lambda x: hashlib.sha224(x).digest()[:24], "RFC 9858 2.1"),
             ("SHAKE256/256", "SHAKE128 with a 256-bit output", lambda x: hashlib.shake_128(x).digest(32),
              "RFC 9858 2.2 and 8.1"),
             ("SHAKE256/192", "SHAKE128 with a 192-bit output", lambda x: hashlib.shake_128(x).digest(24),
              "RFC 9858 2.3 and 8.1"),
             ("SHAKE256/256", "SHA3-256 (the fixed-length sibling)", lambda x: hashlib.sha3_256(x).digest(),
              "RFC 9858 2.2")]
    for fam, what, fn, clause in wrong:
        K = new_key(P + "wrong hash %s / %s" % (fam, what), F[fam].lms[5], F[fam].ots[8], hashes=(fn, fn))
        d.group(u32(1) + K.pub())
        d.add("every hash of the key and of the signature computed with %s; the typecodes say %s / %s (%s)"
              % (what, ln(F[fam].lms[5]), on(F[fam].ots[8]), clause), MSG, hss1(signed(K, MSG, 0)), "invalid",
              ["WrongHashImplementation"], [HashFor(fam, fn)])

    # ---- n = 24: a 32-byte message digest whose extra bytes reach the coefficients ----
    for fam in ("SHA-256/192", "SHAKE256/192"):
        ots = F[fam].ots[8]
        n, w, p, ls = R.LMOTS[ots][1:]
        K = new_key(P + "32-byte digest %s" % fam, F[fam].lms[5], ots)
        d.group(u32(1) + K.pub())
        src = "untruncated SHA-256" if fam == "SHA-256/192" else "SHAKE256 with a 256-bit output"
        clause = "2.1" if fam == "SHA-256/192" else "2.3"
        for q, how, what in ((0, "checksum", "the checksum computed over all 32 bytes"),
                             (1, "position", "the two checksum coefficients read from bytes 24 and 25 of Q")):
            C = K.randomizer(q)
            Q32 = WIDE[fam](K.I + u32(q) + R.u16str(R.D_MESG) + C + MSG)
            dg = wide_digits(Q32, n, w, p, ls, how)
            assert dg != R.digits_of(K.message_digest(MSG, q, C), ots)
            sig = signed(K, MSG, q, digits=dg, tag="32-byte digest " + how)
            d.add("Q taken from %s and %s (RFC 9858 %s; RFC 8554 Algorithm 4b step 3: Q has n = 24 bytes)"
                  % (src, what, clause), MSG, hss1(sig), "invalid", ["UntruncatedDigest"], [DigestVariant(fam, how)])

    # ---- mixed hash functions inside an HSS chain or an LMS key: acceptable, and invalid companions ----
    for spec in (("SHA-256", "SHAKE256/192"), ("SHAKE256/256", "SHA-256/192"),
                 ("SHA-256/192", "SHA-256", "SHAKE256/256")):
        lv = [new_key(P + "HSS %s / level %d" % (" + ".join(spec), i), F[f].lms[5], F[f].ots[8])
              for i, f in enumerate(spec)]
        parts = []
        for i in range(len(lv) - 1):
            parts += [signed(lv[i], lv[i + 1].pub(), 0), lv[i + 1].pub()]
        parts.append(signed(lv[-1], MSG, 0))
        s = R.hss_assemble(len(lv) - 1, parts)
        d.group(R.HssKey(lv).pub())
        d.add("HSS L = %d, H5/W8 at every level, levels using %s (RFC 8554 Section 6 allows other parameter sets per"
              " level; NIST SP 800-208 Section 4 forbids other hash functions when generating; the verifier is not"
              " told)" % (len(lv), ", ".join(spec)), MSG, s, "acceptable", ["MixedHashFunctions"])
        if len(spec) == 2:
            d.add("the same chain with the message changed in one bit (INVALID whether or not mixing is accepted)",
                  flip(MSG, 0), s, "invalid", ["MixedHashFunctions", "ModifiedMessage"])
            p2 = list(parts)
            p2[0] = flip(p2[0], 8 + 2 * R.LMOTS[F[spec[0]].ots[8]][1] - 1)
            d.add("the same chain with one bit of y[0] of sig[0] flipped (INVALID whether or not mixing is"
                  " accepted)", MSG, R.hss_assemble(1, p2), "invalid",
                  ["MixedHashFunctions", "ModifiedIntermediateSignature"])
    for lt, ot in ((F["SHA-256"].lms[5], F["SHAKE256/256"].ots[8]), (F["SHAKE256/192"].lms[5], F["SHA-256/192"].ots[8]),
                   (F["SHA-256"].lms[5], F["SHA-256/192"].ots[8]), (F["SHA-256/192"].lms[5], F["SHAKE256/256"].ots[8])):
        K = new_key(P + "LMS key %s with %s" % (ln(lt), on(ot)), lt, ot)
        s = hss1(signed(K, MSG, 0))
        d.group(u32(1) + K.pub())
        nn, mm = R.LMOTS[ot][1], R.LMS[lt][1]
        d.add("L = 1, %s tree with %s one-time keys (%s; RFC 8554 5.1: the two hash functions SHOULD be the same;"
              " NIST SP 800-208 Section 4: shall be the same when generating)"
              % (ln(lt), on(ot), "n = %d, m = %d" % (nn, mm)), MSG, s, "acceptable", ["MixedHashFunctions"])
        d.add("the same key and signature with one bit of y[0] flipped (INVALID whether or not mixing is accepted)",
              MSG, s[:4] + flip(s[4:], 8 + 2 * nn - 1), "invalid", ["MixedHashFunctions", "ModifiedSignature"])

    return d.finish([
        "Test vectors of type HssVerify are meant for the verification of HSS/LMS signatures (RFC 8554, Section 6.3"
        " and Algorithms 6, 6a and 4b, with the parameter sets of RFC 9858).",
        "This file covers what only exists with several hash functions: keys and signatures of different functions"
        " with the same lengths, N24/N32 confusion, wrong implementations of SHA-256/192 and SHAKE256, a 32-byte"
        " message digest in n = 24 sets, and keys or HSS chains that mix hash functions.",
        "Unless a group says otherwise the keys are H5 with W8.",
    ])


def write(out, fname, doc):
    data = json.dumps(doc, indent=2) + "\n"
    with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
        f.write(data)
    cnt = {}
    for g in doc["testGroups"]:
        for t in g["tests"]:
            cnt[t["result"]] = cnt.get(t["result"], 0) + 1
    print(fname, doc["numberOfTests"], "tests", cnt, hashlib.sha256(data.encode()).hexdigest(), flush=True)


def main(out, fams):
    os.makedirs(out, exist_ok=True)
    for name in fams:
        if name == "mixed":
            write(out, "hss_lms_mixed_families_verify_test.json", build_mixed())
            continue
        fam = Fam(name)
        for w in (1, 2, 4, 8):
            write(out, "hss_lms_%s_h5_w%d_verify_test.json" % (fam.slug, w), build_l1(fam, w))
        write(out, "hss_lms_%s_multilevel_verify_test.json" % fam.slug, build_multilevel(fam))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or list(R.HASHES) + ["mixed"])
