"""Family E15: a small block of edge cases for XMSS and XMSS^MT signature VERIFICATION (RFC 8391, May 2018, with the
parameter sets of NIST SP 800-208, October 2020).

Why a small block and not a full family: the public test data of Botan already has, for XMSS, modified signatures and
messages, an index out of range and signatures with bytes added or removed (xmss_invalid.vec, 336 vectors, sets of
RFC 8391 only; measured with selftest_xmss.py). What it does not have is what this block adds:

  - the public key identifier (OID): another tree height, another hash function with the same lengths, another output
    length, unknown values, and the overlap between the XMSS and the XMSS^MT numbering spaces (a key and a signature
    of one scheme given to the verifier of the other). CVE-2026-46344 of liboqs was of this kind;
  - the index at its limits: the last leaf, 2^h, the largest value of the field, and two "alias" signatures made with
    the secret key that a verifier accepts if it reduces the index instead of rejecting it;
  - XMSS^MT at all (four parameter sets), with the index on the boundaries between trees;
  - the SP 800-208 sets with n = 24 and SHAKE256, with negative vectors;
  - the WOTS+ chains at their extremes (0 and 15 steps) and signatures with a wrong checksum.

Expected results. RFC 8391, Section 4.1.10: XMSS_verify returns true if the computed root equals the one in the
public key; "In any other case, it MUST return fail." (the same in Section 4.2.5 for XMSS^MT). Algorithms 14 and 17 do
not check lengths or the OID. So:
  invalid     the computed root cannot match: any change to the message, the signature, the root or SEED, an index
              other than the one that signed, a signature or a key shorter than its parameter set (the algorithm cannot
              be completed), and a key and signature of the other scheme;
  acceptable  what the text leaves to the implementation: bytes after the end of the signature or of the key; a
              public key whose OID is not the one of the parameter set under test while root, SEED and the signature
              are valid for that set (a verifier that takes the parameters from the caller accepts; one that takes them
              from the key rejects); and, in XMSS^MT only, the two "alias" signatures with idx_sig = 2^h + i:
              Algorithm 17 takes "the (h - h / d) most significant bits of idx_sig" without saying what happens to the
              bits above h, so a verifier that drops them accepts one and a verifier that keeps them in the tree
              address accepts the other. In XMSS, Algorithm 14 uses the index whole and no tree address: both alias
              signatures are invalid.

Deterministic: every seed comes from SHAKE-256 of a fixed label. No leaf signs two different messages. Every vector is
checked with the strict reference (xmss_ref.verify) before it is written; the "acceptable" vectors and the alias
vectors are also checked against the lenient verifier they target.

Standard library only. Usage: gen_e15_xmss_verify.py <output directory> [processes]
"""
import hashlib
import json
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xmss_ref as X

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = b"RatioLabs PQC Field Notes / E15 / "
MSG = b"Hello world"
XMSS_SETS = ["XMSS-SHA2_10_256", "XMSS-SHA2_10_192", "XMSS-SHAKE256_10_256", "XMSS-SHAKE256_10_192"]
MT_SETS = ["XMSSMT-SHA2_20/2_256", "XMSSMT-SHA2_20/2_192", "XMSSMT-SHAKE256_20/2_256", "XMSSMT-SHAKE256_20/2_192"]

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "EmptyMessage": {"bugType": "EDGE_CASE", "description": "The message is empty. RFC 8391 sets no minimum length."},
    "LongMessage": {"bugType": "EDGE_CASE",
                    "description": "The message spans several blocks of the hash function in H_msg(r || root ||"
                                   " toByte(idx_sig, n), M) (RFC 8391, Algorithm 14)."},
    "LeafBoundary": {"bugType": "EDGE_CASE",
                     "description": "The signature uses the first or the last leaf of a tree, or, in XMSS^MT, the"
                                    " leaves on both sides of the boundary between two trees. The last index is"
                                    " 2^h - 1."},
    "ChainBoundary": {"bugType": "EDGE_CASE",
                      "description": "The randomness r was searched so that base-w digits of the message digest and"
                                     " of its checksum take the extreme values 0 (a full chain of w - 1 steps in"
                                     " verification) and w - 1 (no step). It catches chain loops that always run at"
                                     " least once and chain lengths off by one. A signer may choose r freely;"
                                     " verification is unchanged (RFC 8391, Algorithms 6 and 14)."},
    "ModifiedMessage": {"bugType": "BASIC", "description": "The message differs from the signed one in one bit."},
    "ModifiedSignature": {"bugType": "BASIC",
                          "description": "One bit of the signature is flipped, in r, in a WOTS+ value or in an"
                                         " authentication node (RFC 8391, Section 4.1.10: in any case other than a"
                                         " matching root, verification MUST return fail)."},
    "ModifiedPublicKey": {"bugType": "BASIC",
                          "description": "The signature is valid for a public key that differs from the given one in"
                                         " one bit of root or of SEED. Both enter the hashes (root in H_msg, SEED in"
                                         " every keyed hash), so the computed root changes as a whole. These vectors do"
                                         " not catch a root comparison that skips some bytes: that would need two roots"
                                         " that differ only there."},
    "ModifiedLeafIndex": {"bugType": "BASIC",
                          "description": "idx_sig is a valid leaf index but not the one that signed. idx_sig enters"
                                         " the message hash and every address (RFC 8391, Algorithms 13 and 14)."},
    "InvalidLeafIndex": {"bugType": "BASIC",
                         "description": "idx_sig is 2^h or more; the rest of the signature is a valid signature of"
                                        " leaf 0. No leaf has that index."},
    "LeafIndexAlias": {"bugType": "CAN_OF_WORMS",
                       "description": "idx_sig is 2^h + i and the signature was made, with the secret key, so that a"
                                      " verifier that reduces the index accepts it. Two variants. Masked: the index is"
                                      " cut to h bits for the addresses and used whole in the message hash; the key is"
                                      " an ordinary key. Tree address: XMSS is run as XMSS^MT with one layer, the high"
                                      " bits of the index go to the tree address (idx_sig >> h), as the reference"
                                      " implementation of RFC 8391 does; the key was generated for that tree address."
                                      " In XMSS, Algorithm 14 uses the tree address 0 and the index as it comes, so"
                                      " the root does not match: invalid. In XMSS^MT, Algorithm 17 splits idx_sig into"
                                      " leaf and tree indices and does not say what happens to bits above h: each"
                                      " variant is accepted under one reading of it and the result is 'acceptable'. A"
                                      " verifier that checks idx_sig < 2^h rejects all of them."},
    "Checksum": {"bugType": "EDGE_CASE",
                 "description": "The WOTS+ chains of the message digits are correct, but the chains of the checksum"
                                " correspond to another checksum: one computed without the left shift of Algorithm 5,"
                                " or all zeros (no checksum). A verifier with the same mistake accepts."},
    "IncorrectSignatureLength": {"bugType": "BASIC",
                                 "description": "The signature is shorter than the parameter set requires: Algorithm"
                                                " 14 (17 for XMSS^MT) cannot be completed."},
    "IncorrectPublicKeyLength": {"bugType": "BASIC",
                                 "description": "The public key is shorter than 4 + 2n bytes."},
    "TrailingData": {"bugType": "CAN_OF_WORMS",
                     "description": "One zero byte follows a valid signature or a valid public key. RFC 8391 has no"
                                    " length check in verification: a verifier may ignore the byte or reject."},
    "OidOtherHeight": {"bugType": "CAN_OF_WORMS",
                       "description": "The OID of the public key is the one of the same hash function and output"
                                      " length with another tree height (or number of layers); root, SEED and the"
                                      " signature are valid for the parameter set under test. A verifier that takes"
                                      " the parameters from the key expects a signature of another length; it must not"
                                      " read past the end of the one it is given (CVE-2026-46344 in liboqs)."},
    "OidOtherHash": {"bugType": "CAN_OF_WORMS",
                     "description": "The OID of the public key is the one of another hash function with the same"
                                    " lengths; root, SEED and the signature are valid for the parameter set under"
                                    " test."},
    "OidOtherLength": {"bugType": "CAN_OF_WORMS",
                       "description": "The OID of the public key is the one of a parameter set with another output"
                                      " length n, so the key and the signature do not have the lengths of that set;"
                                      " root, SEED and the signature are valid for the parameter set under test."},
    "UnknownOid": {"bugType": "CAN_OF_WORMS",
                   "description": "The OID of the public key is not assigned (0, the first value after the last"
                                  " assigned one, 0xFFFFFFFF); root, SEED and the signature are valid for the"
                                  " parameter set under test."},
    "SchemeConfusion": {"bugType": "CAN_OF_WORMS",
                        "description": "The public key and the signature are valid, but of the other scheme: an"
                                       " XMSS^MT key and signature given as XMSS, or the reverse. The numbering spaces"
                                       " of XMSS and XMSS^MT overlap (RFC 8391, Sections 5.3 and 5.4): here the two"
                                       " keys have the same OID value and the same length. The signature has the"
                                       " length of its own scheme and cannot verify under the other."},
}


def shake(label, n):
    return hashlib.shake_256(LABEL + label).digest(n)


def flip(b, i, bit=0):
    b = bytearray(b)
    b[i] ^= 1 << bit
    return bytes(b)


class Key:
    """A key pair with the trees that the vectors need. `top` is the tree address of the top layer (0 in a real
    key); `bottoms` are the tree addresses of layer 0 (XMSS^MT only)."""

    def __init__(self, name, tag, top=0, bottoms=()):
        self.p = p = X.Params(name)
        base = name.encode() + b" / " + tag
        self.sk_seed, self.sk_prf, self.seed = (shake(base + b" / " + x, p.n) for x in (b"SK_SEED", b"SK_PRF", b"SEED"))
        self.trees = {}
        self.trees[(p.d - 1, top)] = X.Tree(p, self.sk_seed, self.seed, p.d - 1, top)
        for b in bottoms:
            self.trees[(0, b)] = X.Tree(p, self.sk_seed, self.seed, 0, b)
        self.root = self.trees[(p.d - 1, top)].root
        self.pk = X.public_key(p, self.root, self.seed)
        self.used = {}

    def r(self, idx):
        return self.p.PRF(self.sk_prf, idx.to_bytes(32, "big"))

    def sign(self, idx, msg, r=None, idx_field=None, path=None, digits=None):
        """Signature of msg with leaf idx. idx_field: the value written in the signature and used in the message
        hash (default idx). path: list of (layer, tree address, leaf) to use instead of the one derived from idx.
        digits: function that changes the WOTS+ digits of the bottom signature (for the checksum vectors)."""
        p = self.p
        assert self.used.setdefault(idx, (msg, r)) == (msg, r), "a leaf would sign two messages"
        f = idx if idx_field is None else idx_field
        r = self.r(idx) if r is None else r
        m = p.H_msg(r + self.root + f.to_bytes(p.n, "big"), msg)
        if path is None:
            path, it, il = [], (idx >> p.th if p.mt else 0), (idx & ((1 << p.th) - 1) if p.mt else idx)
            for layer in range(p.d):
                path.append((layer, it, il))
                il, it = it & ((1 << p.th) - 1), it >> p.th
        out, node = f.to_bytes(p.idx_bytes, "big") + r, m
        for layer, it, il in path:
            t = self.trees[(layer, it)]
            if layer == 0 and digits is not None:
                d = digits(X.base_w_msg(p, node))
                ots = [X.chain(p, t.wots_sk(il, c), 0, d[c], self.seed, layer, it, il, c) for c in range(p.len)]
                out += b"".join(ots) + b"".join(t.levels[k][(il >> k) ^ 1] for k in range(p.th))
            else:
                out += t.sign(il, node)
            node = t.root
        return out

    def search_r(self, idx, msg, want):
        """An r for which the digits signed at the bottom layer satisfy want(digits)."""
        p = self.p
        for c in range(1 << 22):
            r = p.PRF(self.sk_prf, b"chain boundary" + idx.to_bytes(8, "big") + c.to_bytes(8, "big"))
            if want(X.base_w_msg(p, p.H_msg(r + self.root + idx.to_bytes(p.n, "big"), msg))):
                return r
        raise RuntimeError("no r found")


# Lenient verifiers that the alias and the checksum vectors target (used only to check those vectors).
def verify_alias(name, pk, msg, sig, tree_address):
    """idx is reduced: masked to h bits with tree address 0, or split as the reference implementation does (leaf =
    low bits, tree address = the rest, also above the top layer)."""
    p = X.Params(name)
    n = p.n
    root, seed = pk[4:4 + n], pk[4 + n:]
    idx = int.from_bytes(sig[:p.idx_bytes], "big")
    r = sig[p.idx_bytes:p.idx_bytes + n]
    node = p.H_msg(r + root + idx.to_bytes(n, "big"), msg)
    body = sig[p.idx_bytes + n:]
    if not tree_address:
        idx &= (1 << p.h) - 1
    for layer in range(p.d):
        il, idx = idx & ((1 << p.th) - 1), idx >> p.th
        parts = X._split(body[layer * p.red_len:(layer + 1) * p.red_len], n)
        node = X.root_from_sig(p, il, parts[:p.len], parts[p.len:], node, seed, layer, idx)
    return node == root


def verify_checksum(name, pk, msg, sig, digits):
    """The strict verifier with the WOTS+ digits of the bottom layer changed by `digits`."""
    orig = X.base_w_msg
    state = {"first": True}

    def patched(p, m):
        d = orig(p, m)
        if state["first"]:
            state["first"] = False
            return digits(d)
        return d
    X.base_w_msg = patched
    try:
        return X.verify(name, pk, msg, sig)
    finally:
        X.base_w_msg = orig


def no_shift(p):
    def f(d):
        csum = sum(X.W - 1 - x for x in d[:p.len1])
        return d[:p.len1] + [csum >> 12, (csum >> 8) & 15, (csum >> 4) & 15]      # the two bytes of csum, not shifted
    return f


def zero_checksum(p):
    return lambda d: d[:p.len1] + [0, 0, 0]


def other_oids(p):
    """(flag, description, oid) for the OID vectors of parameter set p."""
    out = []
    fam = p.name.split("-")[1].split("_")[0]
    same = [(nm, v) for nm, v in X.SETS.items() if nm.startswith("XMSSMT") == p.mt and nm != p.name]
    for nm, (oid, fn, n, h, d) in same:
        if fn == p.fn and n == p.n and (h, d) in (((16, 1), (20, 1)) if not p.mt else ((20, 4), (40, 2), (60, 12))):
            out.append(("OidOtherHeight", "the OID of %s" % nm, oid))
    for nm, (oid, fn, n, h, d) in same:
        if (fn != p.fn) and n == p.n and h == p.h and d == p.d:
            out.append(("OidOtherHash", "the OID of %s" % nm, oid))
    for nm, (oid, fn, n, h, d) in same:
        if fn == p.fn and n != p.n and h == p.h and d == p.d:
            out.append(("OidOtherLength", "the OID of %s" % nm, oid))
    if fam != "SHA2" or p.n != 64:
        nm = ("XMSSMT-SHA2_%d/%d_512" % (p.h, p.d)) if p.mt else ("XMSS-SHA2_20_512")
        if all(o[1] != "the OID of %s" % nm for o in out):
            out.append(("OidOtherLength", "the OID of %s" % nm, X.SETS[nm][0]))
    last = 0x38 if p.mt else 0x15
    for v in (0, last + 1, 0xFFFFFFFF):
        out.append(("UnknownOid", "the unassigned OID 0x%08x" % v, v))
    return out


def build(name):
    p = X.Params(name)
    n, h, th = p.n, p.h, p.th
    last = (1 << h) - 1
    if p.mt:
        a = Key(name, b"A", 0, (0, 1, (1 << th) - 1))
        b = Key(name, b"B", 1, (1 << th,))
    else:
        a = Key(name, b"A", 0)
        b = Key(name, b"B", 1)
    groups = {}
    order = []
    tc = [0]

    def add(pk, msg, sig, result, flags, comment, check=None):
        strict = X.verify(name, pk, msg, sig)
        assert strict == (result == "valid"), (name, comment, strict)
        if check is not None:
            assert check(), (name, comment, "the lenient verifier it targets does not accept it")
        if pk not in groups:
            groups[pk] = []
            order.append(pk)
        tc[0] += 1
        groups[pk].append({"tcId": tc[0], "comment": comment, "flags": flags, "msg": msg.hex(), "sig": sig.hex(),
                           "result": result})

    sch = "XMSS^MT" if p.mt else "XMSS"
    alg = "Algorithm 17" if p.mt else "Algorithm 14"
    # --- valid ---------------------------------------------------------------------------------------------------
    s0 = a.sign(0, MSG)
    add(a.pk, MSG, s0, "valid", ["ValidSignature", "LeafBoundary"], "valid signature, idx_sig = 0 (first leaf)")
    add(a.pk, b"", a.sign(1, b""), "valid", ["ValidSignature", "EmptyMessage"], "valid signature of the empty message, idx_sig = 1")
    long_msg = shake(b"long message", 300)
    add(a.pk, long_msg, a.sign(2, long_msg), "valid", ["ValidSignature", "LongMessage"], "valid signature of a 300-byte message, idx_sig = 2")
    if p.mt:
        for i, what in (((1 << th) - 1, "last leaf of the first tree of layer 0"),
                        (1 << th, "first leaf of the second tree of layer 0 (second leaf of the top tree)"),
                        (last - (1 << th) + 1, "first leaf of the last tree of layer 0"),
                        (last, "last leaf of the last tree: idx_sig = 2^h - 1")):
            add(a.pk, MSG, a.sign(i, MSG), "valid", ["ValidSignature", "LeafBoundary"], "valid signature, idx_sig = %d: %s" % (i, what))
    else:
        for i in ((1 << (h - 1)) - 1, 1 << (h - 1)):
            add(a.pk, MSG, a.sign(i, MSG), "valid", ["ValidSignature", "LeafBoundary"], "valid signature, idx_sig = %d (next to the middle of the tree)" % i)
        add(a.pk, MSG, a.sign(last, MSG), "valid", ["ValidSignature", "LeafBoundary"], "valid signature, idx_sig = %d: the last leaf, 2^h - 1" % last)
    L1, LN = p.len1, p.len
    for i, want, what in (
            (3, lambda d: d[0] == 0 and d[L1 - 1] == 15 and d[LN - 1] == 0,
             "first digit 0 (15 steps), last message digit 15 (no step), last checksum digit 0"),
            (4, lambda d: d[0] == 15 and d[L1 - 1] == 0 and d[LN - 1] == 15,
             "first digit 15 (no step), last message digit 0 (15 steps), last checksum digit 15")):
        r = a.search_r(i, MSG, want)
        add(a.pk, MSG, a.sign(i, MSG, r=r), "valid", ["ValidSignature", "ChainBoundary"], "valid signature, idx_sig = %d, r searched: %s" % (i, what))
    # --- invalid: modifications -------------------------------------------------------------------------------------
    ib = p.idx_bytes
    add(a.pk, flip(MSG, 0), s0, "invalid", ["ModifiedMessage"], "first bit of the message flipped")
    add(a.pk, MSG + b"\x00", s0, "invalid", ["ModifiedMessage"], "a zero byte appended to the message")
    add(a.pk, MSG, flip(s0, ib), "invalid", ["ModifiedSignature"], "one bit flipped in the first byte of r")
    add(a.pk, MSG, flip(s0, ib + n - 1, 7), "invalid", ["ModifiedSignature"], "one bit flipped in the last byte of r")
    add(a.pk, MSG, flip(s0, ib + n), "invalid", ["ModifiedSignature"], "one bit flipped in the first WOTS+ value")
    add(a.pk, MSG, flip(s0, ib + n + p.len * n - 1), "invalid", ["ModifiedSignature"], "one bit flipped in the last WOTS+ value (last checksum chain)")
    add(a.pk, MSG, flip(s0, ib + n + p.len * n), "invalid", ["ModifiedSignature"], "one bit flipped in the first authentication node")
    add(a.pk, MSG, flip(s0, ib + n + p.red_len - 1), "invalid", ["ModifiedSignature"], "one bit flipped in the last authentication node of the first tree")
    if p.mt:
        add(a.pk, MSG, flip(s0, ib + n + p.red_len), "invalid", ["ModifiedSignature"], "one bit flipped in the first WOTS+ value of the second layer")
        add(a.pk, MSG, flip(s0, p.sig_len - 1), "invalid", ["ModifiedSignature"], "one bit flipped in the last byte of the signature (top authentication node)")
    for pos, what in ((4, "the first byte of root"), (4 + n - 1, "the last byte of root"), (4 + n, "the first byte of SEED"), (4 + 2 * n - 1, "the last byte of SEED")):
        add(flip(a.pk, pos), MSG, s0, "invalid", ["ModifiedPublicKey"], "the signature is valid for a key that differs in one bit of %s" % what)
    # --- invalid: index -------------------------------------------------------------------------------------------
    body = s0[ib:]
    add(a.pk, MSG, (1).to_bytes(ib, "big") + body, "invalid", ["ModifiedLeafIndex"], "idx_sig = 1 with the signature of leaf 0")
    add(a.pk, MSG, last.to_bytes(ib, "big") + body, "invalid", ["ModifiedLeafIndex"], "idx_sig = 2^h - 1 with the signature of leaf 0")
    add(a.pk, MSG, (1 << h).to_bytes(ib, "big") + body, "invalid", ["InvalidLeafIndex"], "idx_sig = 2^h with the signature of leaf 0")
    add(a.pk, MSG, b"\xff" * ib + body, "invalid", ["InvalidLeafIndex"], "idx_sig = 2^%d - 1 (all ones) with the signature of leaf 0" % (8 * ib))
    i = 5
    f = (1 << h) + i
    sa = a.sign(i, MSG, idx_field=f)
    res_alias = "acceptable" if p.mt else "invalid"
    assert X.verify(name, a.pk, MSG, sa, check_range=False) is False       # to the letter, the masked variant fails
    add(a.pk, MSG, sa, res_alias, ["LeafIndexAlias"],
        "idx_sig = 2^h + %d; signature of leaf %d made with idx_sig in the message hash: accepted by a verifier that drops the bits of the index above h (%s)" % (i, i, "Algorithm 17 does not say what happens to them" if p.mt else "Algorithm 14 uses the index whole"),
        check=lambda: verify_alias(name, a.pk, MSG, sa, False))
    if p.mt:
        path = [(0, f >> th, f & ((1 << th) - 1)), (1, f >> h, (f >> th) & ((1 << th) - 1))]
    else:
        path = [(0, f >> h, i)]
    sb = b.sign(i, MSG, idx_field=f, path=path)
    assert X.verify(name, b.pk, MSG, sb, check_range=False) is p.mt        # to the letter: fails in XMSS, passes in XMSS^MT
    add(b.pk, MSG, sb, res_alias, ["LeafIndexAlias"],
        "idx_sig = 2^h + %d; key and signature made for the tree address idx_sig >> h = 1: accepted by a verifier that splits the index into leaf and tree address and keeps the bits above h (%s)" % (i, "one reading of Algorithm 17" if p.mt else "Algorithm 14 uses the tree address 0"),
        check=lambda: verify_alias(name, b.pk, MSG, sb, True))
    # --- invalid: checksum ------------------------------------------------------------------------------------------
    for i, fn, what in ((6, no_shift(p), "the checksum computed without the left shift of 4 bits (Algorithm 5)"),
                        (7, zero_checksum(p), "all zeros (no checksum)")):
        sc = a.sign(i, MSG, digits=fn)
        add(a.pk, MSG, sc, "invalid", ["Checksum"], "idx_sig = %d: the chains of the message digits are correct, the checksum chains are for %s" % (i, what),
            check=lambda sc=sc, fn=fn: verify_checksum(name, a.pk, MSG, sc, fn))
    # --- lengths ----------------------------------------------------------------------------------------------------
    add(a.pk, MSG, s0[:-1], "invalid", ["IncorrectSignatureLength"], "signature one byte short")
    add(a.pk, MSG, b"", "invalid", ["IncorrectSignatureLength"], "empty signature")
    add(a.pk, MSG, s0[:ib], "invalid", ["IncorrectSignatureLength"], "signature cut after idx_sig (%d bytes)" % ib)
    add(a.pk, MSG, s0[:ib + n], "invalid", ["IncorrectSignatureLength"], "signature cut after r")
    add(a.pk, MSG, s0[:ib + n + p.len * n], "invalid", ["IncorrectSignatureLength"], "signature cut after the WOTS+ signature (no authentication path)")
    if p.mt:
        add(a.pk, MSG, s0[:ib + n + p.red_len], "invalid", ["IncorrectSignatureLength"], "signature cut after the first layer: it has the layout of a signature with one layer")
    add(a.pk, MSG, s0 + b"\x00", "acceptable", ["TrailingData"], "a zero byte after a valid signature",
        check=lambda: X.verify(name, a.pk, MSG, s0))
    add(a.pk[:-1], MSG, s0, "invalid", ["IncorrectPublicKeyLength"], "public key one byte short")
    add(a.pk[:4 + n], MSG, s0, "invalid", ["IncorrectPublicKeyLength"], "public key without SEED (OID || root)")
    add(a.pk[:4], MSG, s0, "invalid", ["IncorrectPublicKeyLength"], "public key with the OID only")
    add(a.pk + b"\x00", MSG, s0, "acceptable", ["TrailingData"], "a zero byte after a valid public key",
        check=lambda: X.verify(name, a.pk, MSG, s0))
    # --- OID --------------------------------------------------------------------------------------------------------
    for flag, what, oid in other_oids(p):
        add(oid.to_bytes(4, "big") + a.pk[4:], MSG, s0, "acceptable", [flag],
            "public key with %s; root, SEED and the signature are valid for %s" % (what, name),
            check=lambda: X.verify(name, a.pk, MSG, s0, check_oid=False))
    return name, a.pk, s0, [{"type": "XmssVerify", "source": SOURCE, "parameterSet": name, "publicKey": pk.hex(),
                             "tests": groups[pk]} for pk in order], tc[0]


def file_name(name):
    return name.lower().replace("-", "_").replace("/", "_") + "_verify_test.json"


def write(out, name, groups, extra_notes=()):
    p = X.Params(name)
    used = sorted({f for g in groups for t in g["tests"] for f in t["flags"]})
    sch = "XMSS^MT" if p.mt else "XMSS"
    n = 0
    for g in groups:                       # final numbering, in file order
        for t in g["tests"]:
            n += 1
            t["tcId"] = n
    d = {
        "algorithm": "XMSSMT" if p.mt else "XMSS",
        "schema": "xmss_verify_schema.json",
        "numberOfTests": n,
        "header": [
            "Test vectors of type XmssVerify are meant for the verification of %s signatures (RFC 8391, %s, with the parameter sets of NIST SP 800-208)." % (sch, "Algorithm 17" if p.mt else "Algorithm 14"),
            "This file: %s (OID 0x%08x, n = %d, h = %d%s, w = 16). Public key: OID || root || SEED, %d bytes. Signature: %d bytes." % (name, p.oid, p.n, p.h, ", d = %d" % p.d if p.mt else "", p.pk_len, p.sig_len),
            "It covers the index at its limits, the OID of the public key, the overlap between the XMSS and the XMSS^MT numbering spaces, lengths, the extremes of the WOTS+ chains and its checksum, and modified signatures, keys and messages.",
            "Results: 'invalid' when the root cannot match (RFC 8391, Section 4.1.10: in any other case, verification MUST return fail); 'acceptable' for what the text leaves to the implementation (trailing bytes; an OID that is not the one of the parameter set while root, SEED and the signature are valid for it; in XMSS^MT, an index of 2^h or more whose signature was made for one of the two readings of Algorithm 17).",
        ],
        "notes": {k: NOTES[k] for k in used},
        "testGroups": groups,
    }
    with open(os.path.join(out, file_name(name)), "w", encoding="utf-8", newline="\n") as f:
        json.dump(d, f, indent=2)
        f.write("\n")
    return n


def main(out, procs):
    os.makedirs(out, exist_ok=True)
    with multiprocessing.Pool(procs) as pool:
        res = {r[0]: r for r in pool.map(build, XMSS_SETS + MT_SETS, chunksize=1)}
    # Scheme confusion: the pairs of sets whose keys have the same OID value and the same length.
    for xs in XMSS_SETS:
        for ms in MT_SETS:
            px, pm = X.Params(xs), X.Params(ms)
            if px.oid == pm.oid and px.n == pm.n:
                _, xpk, xsig, xg, _ = res[xs]
                _, mpk, msig, mg, _ = res[ms]
                assert not X.verify(xs, mpk, MSG, msig) and not X.verify(ms, xpk, MSG, xsig)
                assert X.verify(ms, mpk, MSG, msig) and X.verify(xs, xpk, MSG, xsig)
                xg.append({"type": "XmssVerify", "source": SOURCE, "parameterSet": xs, "publicKey": mpk.hex(), "tests": [
                    {"tcId": 0, "comment": "public key and valid signature of %s (same OID value 0x%08x, same key length; the signature has %d bytes) given as %s" % (ms, pm.oid, pm.sig_len, xs),
                     "flags": ["SchemeConfusion"], "msg": MSG.hex(), "sig": msig.hex(), "result": "invalid"}]})
                mg.append({"type": "XmssVerify", "source": SOURCE, "parameterSet": ms, "publicKey": xpk.hex(), "tests": [
                    {"tcId": 0, "comment": "public key and valid signature of %s (same OID value 0x%08x, same key length; the signature has %d bytes) given as %s" % (xs, px.oid, px.sig_len, ms),
                     "flags": ["SchemeConfusion"], "msg": MSG.hex(), "sig": xsig.hex(), "result": "invalid"}]})
    total = 0
    for name in XMSS_SETS + MT_SETS:
        n = write(out, name, res[name][3])
        total += n
        print("%-28s %3d vectors  %s" % (name, n, file_name(name)))
    print("total: %d vectors in %d files" % (total, len(res)))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 8)
