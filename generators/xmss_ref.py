"""Reference of XMSS and XMSS^MT (RFC 8391) with the parameter sets of NIST SP 800-208, w = 16 only.

Written from the text of RFC 8391 (Algorithms 1 to 17) and of SP 800-208, Section 5 (the sets with n = 24 and the
SHAKE256 sets). Standard library only. Key generation is not meant to interoperate: the secret values are derived from
one seed in our own way, which no verifier sees. Signatures and public keys follow the formats of the RFC:

    XMSS    public key  OID (4) || root (n) || SEED (n)
            signature   idx_sig (4) || r (n) || sig_ots (len * n) || auth (h * n)
    XMSS^MT public key  OID (4) || root (n) || SEED (n)
            signature   idx_sig (ceil(h / 8)) || r (n) || d * (sig_ots (len * n) || auth (h / d * n))

Hash functions (RFC 8391, Section 5.1; SP 800-208, Sections 5.1 to 5.4). With pad = toByte(i, padlen):
    F = Hash(pad(0) || KEY || M), H = Hash(pad(1) || KEY || M), H_msg = Hash(pad(2) || KEY || M),
    PRF = Hash(pad(3) || KEY || M)
    SHA2, n = 32       SHA-256, padlen 32            SHA2, n = 64       SHA-512, padlen 64
    SHAKE, n = 32      SHAKE128 to 256 bits, 32      SHAKE, n = 64      SHAKE256 to 512 bits, 64
    SHA2, n = 24       SHA-256 cut to 192 bits, 4    SHAKE256, n = 32   SHAKE256 to 256 bits, 32
    SHAKE256, n = 24   SHAKE256 to 192 bits, 4
"""
import hashlib
import struct

W = 16


def _sets():
    """name -> (oid, function, n, h, d). The XMSS and the XMSS^MT numbering spaces are separate and overlap."""
    s = {}
    oid = 1
    for fn, n in (("sha2", 32), ("sha2", 64), ("shake", 32), ("shake", 64), ("sha2", 24), ("shake256", 32),
                  ("shake256", 24)):
        for h in (10, 16, 20):
            fam = {"sha2": "SHA2", "shake": "SHAKE", "shake256": "SHAKE256"}[fn]
            s["XMSS-%s_%d_%d" % (fam, h, n * 8)] = (oid, fn, n, h, 1)
            oid += 1
    oid = 1
    for fn, n in (("sha2", 32), ("sha2", 64), ("shake", 32), ("shake", 64), ("sha2", 24), ("shake256", 32),
                  ("shake256", 24)):
        for h, d in ((20, 2), (20, 4), (40, 2), (40, 4), (40, 8), (60, 3), (60, 6), (60, 12)):
            fam = {"sha2": "SHA2", "shake": "SHAKE", "shake256": "SHAKE256"}[fn]
            s["XMSSMT-%s_%d/%d_%d" % (fam, h, d, n * 8)] = (oid, fn, n, h, d)
            oid += 1
    return s


SETS = _sets()


class Params:
    def __init__(self, name):
        self.name = name
        self.oid, self.fn, self.n, self.h, self.d = SETS[name]
        self.mt = name.startswith("XMSSMT")
        self.len1 = 2 * self.n                    # ceil(8n / lg(w)) with w = 16
        self.len2 = 3                             # floor(log2(len1 * 15) / 4) + 1 = 3 for n = 24, 32 and 64
        self.len = self.len1 + self.len2
        self.th = self.h // self.d                # height of one tree
        self.idx_bytes = (self.h + 7) // 8 if self.mt else 4
        self.pad = 4 if self.n == 24 else self.n
        self.pk_len = 4 + 2 * self.n
        self.red_len = (self.len + self.th) * self.n            # one reduced signature
        self.sig_len = self.idx_bytes + self.n + self.d * self.red_len
        n, fn = self.n, self.fn
        if fn == "sha2":
            base = hashlib.sha512 if n == 64 else hashlib.sha256
            self._hash = (lambda b: base(b).digest()[:n])
        elif fn == "shake":
            base = hashlib.shake_256 if n == 64 else hashlib.shake_128
            self._hash = (lambda b: base(b).digest(n))
        else:
            self._hash = (lambda b: hashlib.shake_256(b).digest(n))
        self._p = [i.to_bytes(self.pad, "big") for i in range(5)]

    def F(self, key, m):
        return self._hash(self._p[0] + key + m)

    def H(self, key, m):
        return self._hash(self._p[1] + key + m)

    def H_msg(self, key, m):
        return self._hash(self._p[2] + key + m)

    def PRF(self, key, m):
        return self._hash(self._p[3] + key + m)

    def PRF_keygen(self, key, m):
        return self._hash(self._p[4] + key + m)


def adrs(layer, tree, typ, a, b, c, km):
    """The 32-byte address: layer (4) || tree (8) || type (4) || three words || keyAndMask (4)."""
    return struct.pack(">IQIIIII", layer, tree, typ, a, b, c, km)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def chain(p, x, i, s, seed, layer, tree, ots, ch):
    """Algorithm 2. The address is the OTS address (type 0) of key pair `ots`, chain `ch`."""
    for k in range(i, i + s):
        key = p.PRF(seed, adrs(layer, tree, 0, ots, ch, k, 0))
        bm = p.PRF(seed, adrs(layer, tree, 0, ots, ch, k, 1))
        x = p.F(key, _xor(x, bm))
    return x


def base_w_msg(p, m):
    """The len digits that WOTS+ signs: the message in base 16 and its checksum (Algorithms 5 and 6)."""
    d = []
    for b in m:
        d.append(b >> 4)
        d.append(b & 15)
    csum = sum(W - 1 - x for x in d)
    csum <<= 4                                   # (8 - (len2 * lg(w)) % 8) = 4 for len2 = 3
    cb = csum.to_bytes(2, "big")
    c = [cb[0] >> 4, cb[0] & 15, cb[1] >> 4]
    return d + c


def rand_hash(p, left, right, seed, layer, tree, typ, a, b, c):
    """Algorithm 7."""
    key = p.PRF(seed, adrs(layer, tree, typ, a, b, c, 0))
    bm0 = p.PRF(seed, adrs(layer, tree, typ, a, b, c, 1))
    bm1 = p.PRF(seed, adrs(layer, tree, typ, a, b, c, 2))
    return p.H(key, _xor(left, bm0) + _xor(right, bm1))


def ltree(p, pk, seed, layer, tree, leaf):
    """Algorithm 8: the WOTS+ public key (a list of len values) compressed to one node. L-tree address, type 1."""
    pk = list(pk)
    n, height = len(pk), 0
    while n > 1:
        for i in range(n // 2):
            pk[i] = rand_hash(p, pk[2 * i], pk[2 * i + 1], seed, layer, tree, 1, leaf, height, i)
        if n % 2 == 1:
            pk[n // 2] = pk[n - 1]
        n = (n + 1) // 2
        height += 1
    return pk[0]


def wots_pk_from_sig(p, sig, m, seed, layer, tree, ots):
    """Algorithm 6. `sig` is a list of len values."""
    msg = base_w_msg(p, m)
    return [chain(p, sig[i], msg[i], W - 1 - msg[i], seed, layer, tree, ots, i) for i in range(p.len)]


def root_from_sig(p, idx, sig_ots, auth, m, seed, layer, tree):
    """Algorithm 13: the root of one tree from a reduced signature. `idx` is used as it comes (not reduced)."""
    node = ltree(p, wots_pk_from_sig(p, sig_ots, m, seed, layer, tree, idx), seed, layer, tree, idx)
    ti = idx
    for k in range(p.th):
        if (idx >> k) & 1 == 0:
            ti = ti // 2
            node = rand_hash(p, node, auth[k], seed, layer, tree, 2, 0, k, ti)
        else:
            ti = (ti - 1) // 2
            node = rand_hash(p, auth[k], node, seed, layer, tree, 2, 0, k, ti)
    return node


def _split(b, n):
    return [b[i:i + n] for i in range(0, len(b), n)]


def verify(name, pk, msg, sig, check_oid=True, check_range=True):
    """Algorithms 14 (XMSS) and 17 (XMSS^MT). Returns True or False.

    What the RFC does not state and this reference decides, strictly: the public key and the signature must have
    exactly the length of the parameter set; with check_oid, the OID of the key must be the one of the set; with
    check_range, idx_sig must be below 2^h. Without check_range the index is used as it comes: in XMSS that is
    Algorithm 14 to the letter (tree address 0); in XMSS^MT the bits above h end up in the tree addresses, which is
    one reading of "the (h - h / d) most significant bits of idx_sig" in Algorithm 17 (the other is to drop them)."""
    p = Params(name)
    n = p.n
    if len(pk) != p.pk_len or len(sig) != p.sig_len:
        return False
    if check_oid and int.from_bytes(pk[:4], "big") != p.oid:
        return False
    root, seed = pk[4:4 + n], pk[4 + n:]
    idx = int.from_bytes(sig[:p.idx_bytes], "big")
    if check_range and idx >> p.h:
        return False
    r = sig[p.idx_bytes:p.idx_bytes + n]
    m = p.H_msg(r + root + idx.to_bytes(n, "big"), msg)
    body = sig[p.idx_bytes + n:]
    idx_tree, idx_leaf = (idx >> p.th, idx & ((1 << p.th) - 1)) if p.mt else (0, idx)
    node = m
    for layer in range(p.d):
        red = body[layer * p.red_len:(layer + 1) * p.red_len]
        parts = _split(red, n)
        node = root_from_sig(p, idx_leaf, parts[:p.len], parts[p.len:], node, seed, layer, idx_tree)
        idx_leaf = idx_tree & ((1 << p.th) - 1)
        idx_tree >>= p.th
    return node == root


# ---------------------------------------------------------------------------------------------------------------
# Signer (for making vectors). One tree at a time, kept whole in memory.
# ---------------------------------------------------------------------------------------------------------------
class Tree:
    """One XMSS tree of height th at (layer, tree): all its nodes, from our own secret derivation."""

    def __init__(self, p, sk_seed, seed, layer, tree):
        self.p, self.sk_seed, self.seed, self.layer, self.tree = p, sk_seed, seed, layer, tree
        leaves = []
        for i in range(1 << p.th):
            pk = [chain(p, self.wots_sk(i, c), 0, W - 1, seed, layer, tree, i, c) for c in range(p.len)]
            leaves.append(ltree(p, pk, seed, layer, tree, i))
        self.levels = [leaves]
        for k in range(p.th):
            prev = self.levels[-1]
            self.levels.append([rand_hash(p, prev[2 * j], prev[2 * j + 1], seed, layer, tree, 2, 0, k, j)
                                for j in range(len(prev) // 2)])
        self.root = self.levels[-1][0]

    def wots_sk(self, i, c):
        return self.p.PRF_keygen(self.sk_seed, self.seed + adrs(self.layer, self.tree, 0, i, c, 0, 0))

    def sign(self, i, m):
        """Reduced signature of the n-byte value m with leaf i: sig_ots || auth."""
        p = self.p
        msg = base_w_msg(p, m)
        ots = [chain(p, self.wots_sk(i, c), 0, msg[c], self.seed, self.layer, self.tree, i, c) for c in range(p.len)]
        auth = [self.levels[k][(i >> k) ^ 1] for k in range(p.th)]
        return b"".join(ots) + b"".join(auth)


def public_key(p, root, seed):
    return p.oid.to_bytes(4, "big") + root + seed


def sign(p, trees, root, seed, sk_prf, idx, msg):
    """Signature with index idx. `trees` maps (layer, tree index) to a Tree; it must hold the ones on the path."""
    n = p.n
    r = p.PRF(sk_prf, idx.to_bytes(32, "big"))
    m = p.H_msg(r + root + idx.to_bytes(n, "big"), msg)
    out = idx.to_bytes(p.idx_bytes, "big") + r
    idx_tree, idx_leaf = (idx >> p.th, idx & ((1 << p.th) - 1)) if p.mt else (0, idx)
    node = m
    for layer in range(p.d):
        t = trees[(layer, idx_tree)]
        out += t.sign(idx_leaf, node)
        node = t.root
        idx_leaf = idx_tree & ((1 << p.th) - 1)
        idx_tree >>= p.th
    return out
