"""Plain reference of SLH-DSA (FIPS 205, 13 August 2024) used only to GENERATE test vectors.

Not constant time, not for production, slow. It follows the numbered algorithms of the standard.
`selftest_slhdsa.py` compares it with OpenSSL before any generator is allowed to use it.

Python standard library only (hashlib, hmac).
"""
import hashlib
import hmac

#            n   h   d  h'  a   k   m
PARAMS = {
    "SLH-DSA-SHA2-128s": (16, 63, 7, 9, 12, 14, 30),
    "SLH-DSA-SHAKE-128s": (16, 63, 7, 9, 12, 14, 30),
    "SLH-DSA-SHA2-128f": (16, 66, 22, 3, 6, 33, 34),
    "SLH-DSA-SHAKE-128f": (16, 66, 22, 3, 6, 33, 34),
    "SLH-DSA-SHA2-192s": (24, 63, 7, 9, 14, 17, 39),
    "SLH-DSA-SHAKE-192s": (24, 63, 7, 9, 14, 17, 39),
    "SLH-DSA-SHA2-192f": (24, 66, 22, 3, 8, 33, 42),
    "SLH-DSA-SHAKE-192f": (24, 66, 22, 3, 8, 33, 42),
    "SLH-DSA-SHA2-256s": (32, 64, 8, 8, 14, 22, 47),
    "SLH-DSA-SHAKE-256s": (32, 64, 8, 8, 14, 22, 47),
    "SLH-DSA-SHA2-256f": (32, 68, 17, 4, 9, 35, 49),
    "SLH-DSA-SHAKE-256f": (32, 68, 17, 4, 9, 35, 49),
}
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)
W = 16

# Pre-hash functions for HashSLH-DSA (Section 10.2.2). name -> (last OID byte of 2.16.840.1.101.3.4.2.x,
# digest function, bits of classical strength against collisions). The first four are spelled out in Algorithm 23
# (SHAKE128 with 256 bits of output, SHAKE256 with 512); the rest are "other approved hash functions".
PREHASH = {
    "SHA2-256": (0x01, lambda m: hashlib.sha256(m).digest(), 128),
    "SHA2-384": (0x02, lambda m: hashlib.sha384(m).digest(), 192),
    "SHA2-512": (0x03, lambda m: hashlib.sha512(m).digest(), 256),
    "SHA2-224": (0x04, lambda m: hashlib.sha224(m).digest(), 112),
    "SHA2-512/224": (0x05, lambda m: hashlib.new("sha512_224", m).digest(), 112),
    "SHA2-512/256": (0x06, lambda m: hashlib.new("sha512_256", m).digest(), 128),
    "SHA3-224": (0x07, lambda m: hashlib.sha3_224(m).digest(), 112),
    "SHA3-256": (0x08, lambda m: hashlib.sha3_256(m).digest(), 128),
    "SHA3-384": (0x09, lambda m: hashlib.sha3_384(m).digest(), 192),
    "SHA3-512": (0x0A, lambda m: hashlib.sha3_512(m).digest(), 256),
    "SHAKE-128": (0x0B, lambda m: hashlib.shake_128(m).digest(32), 128),
    "SHAKE-256": (0x0C, lambda m: hashlib.shake_256(m).digest(64), 256),
}


def prehash_oid(name):
    """DER encoding of the OID, tag and length included (11 bytes)."""
    return bytes.fromhex("06096086480165030402") + bytes([PREHASH[name][0]])


def prehash_digest(name, msg):
    return PREHASH[name][1](msg)


def _adrs(layer, tree, typ, w1=0, w2=0, w3=0):
    """Section 4.2: layer (4) || tree (12) || type (4) || three 4-byte words."""
    return (layer.to_bytes(4, "big") + tree.to_bytes(12, "big") + typ.to_bytes(4, "big") + w1.to_bytes(4, "big")
            + w2.to_bytes(4, "big") + w3.to_bytes(4, "big"))


def _mgf1(hname, seed, length):
    out, c = b"", 0
    while len(out) < length:
        out += hashlib.new(hname, seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


def base_2b(x, b, out_len):
    """Algorithm 4."""
    total = int.from_bytes(x, "big")
    bits = 8 * len(x)
    return [(total >> (bits - b * (i + 1))) & ((1 << b) - 1) for i in range(out_len)]


class SLH:
    def __init__(self, name):
        self.name = name
        self.n, self.h, self.d, self.hp, self.a, self.k, self.m = PARAMS[name]
        self.len1 = 2 * self.n
        self.len2 = 3
        self.len = self.len1 + self.len2
        self.shake = "SHAKE" in name
        self.sig_bytes = self.n * (1 + self.k * (1 + self.a) + self.d * (self.len + self.hp))
        self.pk_bytes = 2 * self.n
        self.sk_bytes = 4 * self.n
        self._st = {}

    # --- Section 11: hash functions ------------------------------------------------------------------------
    def _t(self, pk_seed, adrs, msg, wide):
        n = self.n
        if self.shake:
            return hashlib.shake_256(pk_seed + adrs + msg).digest(n)
        adrsc = adrs[3:4] + adrs[8:16] + adrs[19:20] + adrs[20:32]
        big = wide and n > 16
        key = (pk_seed, big)
        st = self._st.get(key)
        if st is None:
            st = hashlib.sha512(pk_seed + bytes(128 - n)) if big else hashlib.sha256(pk_seed + bytes(64 - n))
            self._st[key] = st
        h = st.copy()
        h.update(adrsc + msg)
        return h.digest()[:n]

    def F(self, pk_seed, adrs, m1):
        return self._t(pk_seed, adrs, m1, False)

    def H(self, pk_seed, adrs, m2):
        return self._t(pk_seed, adrs, m2, True)

    T = H

    def PRF(self, pk_seed, sk_seed, adrs):
        return self._t(pk_seed, adrs, sk_seed, False)

    def PRF_msg(self, sk_prf, opt_rand, msg):
        if self.shake:
            return hashlib.shake_256(sk_prf + opt_rand + msg).digest(self.n)
        hname = "sha256" if self.n == 16 else "sha512"
        return hmac.new(sk_prf, opt_rand + msg, hname).digest()[:self.n]

    def H_msg(self, r, pk_seed, pk_root, msg):
        if self.shake:
            return hashlib.shake_256(r + pk_seed + pk_root + msg).digest(self.m)
        hname = "sha256" if self.n == 16 else "sha512"
        return _mgf1(hname, r + pk_seed + hashlib.new(hname, r + pk_seed + pk_root + msg).digest(), self.m)

    # --- Section 5: WOTS+ ----------------------------------------------------------------------------------
    def chain(self, x, i, s, pk_seed, layer, tree, kp, ci):
        """Algorithm 5."""
        for j in range(i, i + s):
            x = self.F(pk_seed, _adrs(layer, tree, WOTS_HASH, kp, ci, j), x)
        return x

    def wots_pkgen(self, sk_seed, pk_seed, layer, tree, kp):
        """Algorithm 6."""
        tmp = b""
        for i in range(self.len):
            sk = self.PRF(pk_seed, sk_seed, _adrs(layer, tree, WOTS_PRF, kp, i, 0))
            tmp += self.chain(sk, 0, W - 1, pk_seed, layer, tree, kp, i)
        return self.T(pk_seed, _adrs(layer, tree, WOTS_PK, kp, 0, 0), tmp)

    def _wots_msg(self, m):
        msg = base_2b(m, 4, self.len1)
        csum = sum(W - 1 - x for x in msg) << 4
        return msg + base_2b(csum.to_bytes(2, "big"), 4, self.len2)

    def wots_sign(self, m, sk_seed, pk_seed, layer, tree, kp):
        """Algorithm 7."""
        sig = b""
        for i, v in enumerate(self._wots_msg(m)):
            sk = self.PRF(pk_seed, sk_seed, _adrs(layer, tree, WOTS_PRF, kp, i, 0))
            sig += self.chain(sk, 0, v, pk_seed, layer, tree, kp, i)
        return sig

    def wots_pk_from_sig(self, sig, m, pk_seed, layer, tree, kp):
        """Algorithm 8."""
        n = self.n
        tmp = b""
        for i, v in enumerate(self._wots_msg(m)):
            tmp += self.chain(sig[i * n:(i + 1) * n], v, W - 1 - v, pk_seed, layer, tree, kp, i)
        return self.T(pk_seed, _adrs(layer, tree, WOTS_PK, kp, 0, 0), tmp)

    # --- Section 6: XMSS -----------------------------------------------------------------------------------
    def _xmss_tree(self, sk_seed, pk_seed, layer, tree):
        """All the nodes of one XMSS tree (Algorithm 9 computed bottom-up). levels[z][i] = xmss_node(i, z)."""
        levels = [[self.wots_pkgen(sk_seed, pk_seed, layer, tree, i) for i in range(1 << self.hp)]]
        for z in range(1, self.hp + 1):
            prev = levels[-1]
            levels.append([self.H(pk_seed, _adrs(layer, tree, TREE, 0, z, i), prev[2 * i] + prev[2 * i + 1])
                           for i in range(len(prev) // 2)])
        return levels

    def xmss_sign(self, m, sk_seed, idx, pk_seed, layer, tree):
        """Algorithm 10. Returns (signature, root)."""
        levels = self._xmss_tree(sk_seed, pk_seed, layer, tree)
        auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(self.hp))
        return self.wots_sign(m, sk_seed, pk_seed, layer, tree, idx) + auth, levels[self.hp][0]

    def xmss_pk_from_sig(self, idx, sig, m, pk_seed, layer, tree):
        """Algorithm 11."""
        n = self.n
        node = self.wots_pk_from_sig(sig[:self.len * n], m, pk_seed, layer, tree, idx)
        auth = sig[self.len * n:]
        ti = idx
        for k in range(self.hp):
            a = auth[k * n:(k + 1) * n]
            if (idx >> k) & 1 == 0:
                ti //= 2
                node = self.H(pk_seed, _adrs(layer, tree, TREE, 0, k + 1, ti), node + a)
            else:
                ti = (ti - 1) // 2
                node = self.H(pk_seed, _adrs(layer, tree, TREE, 0, k + 1, ti), a + node)
        return node

    # --- Section 7: hypertree ------------------------------------------------------------------------------
    def ht_sign(self, m, sk_seed, pk_seed, idx_tree, idx_leaf):
        """Algorithm 12."""
        sig, root = self.xmss_sign(m, sk_seed, idx_leaf, pk_seed, 0, idx_tree)
        for j in range(1, self.d):
            idx_leaf = idx_tree & ((1 << self.hp) - 1)
            idx_tree >>= self.hp
            s, root = self.xmss_sign(root, sk_seed, idx_leaf, pk_seed, j, idx_tree)
            sig += s
        return sig

    def ht_verify(self, m, sig, pk_seed, idx_tree, idx_leaf, pk_root):
        """Algorithm 13."""
        size = (self.len + self.hp) * self.n
        node = self.xmss_pk_from_sig(idx_leaf, sig[:size], m, pk_seed, 0, idx_tree)
        for j in range(1, self.d):
            idx_leaf = idx_tree & ((1 << self.hp) - 1)
            idx_tree >>= self.hp
            node = self.xmss_pk_from_sig(idx_leaf, sig[j * size:(j + 1) * size], node, pk_seed, j, idx_tree)
        return node == pk_root

    # --- Section 8: FORS -----------------------------------------------------------------------------------
    def _fors_sk(self, sk_seed, pk_seed, tree, kp, idx):
        return self.PRF(pk_seed, sk_seed, _adrs(0, tree, FORS_PRF, kp, 0, idx))

    def fors_sign(self, md, sk_seed, pk_seed, tree, kp):
        """Algorithm 16."""
        a = self.a
        sig = b""
        for i, ind in enumerate(base_2b(md, a, self.k)):
            sig += self._fors_sk(sk_seed, pk_seed, tree, kp, (i << a) + ind)
            level = [self.F(pk_seed, _adrs(0, tree, FORS_TREE, kp, 0, (i << a) + j),
                            self._fors_sk(sk_seed, pk_seed, tree, kp, (i << a) + j)) for j in range(1 << a)]
            for j in range(a):
                sig += level[(ind >> j) ^ 1]
                level = [self.H(pk_seed, _adrs(0, tree, FORS_TREE, kp, j + 1, (i << (a - j - 1)) + t),
                                level[2 * t] + level[2 * t + 1]) for t in range(len(level) // 2)]
        return sig

    def fors_pk_from_sig(self, sig, md, pk_seed, tree, kp):
        """Algorithm 17."""
        n, a = self.n, self.a
        roots = b""
        for i, ind in enumerate(base_2b(md, a, self.k)):
            part = sig[i * (a + 1) * n:(i + 1) * (a + 1) * n]
            ti = (i << a) + ind
            node = self.F(pk_seed, _adrs(0, tree, FORS_TREE, kp, 0, ti), part[:n])
            for j in range(a):
                au = part[(j + 1) * n:(j + 2) * n]
                if (ind >> j) & 1 == 0:
                    ti //= 2
                    node = self.H(pk_seed, _adrs(0, tree, FORS_TREE, kp, j + 1, ti), node + au)
                else:
                    ti = (ti - 1) // 2
                    node = self.H(pk_seed, _adrs(0, tree, FORS_TREE, kp, j + 1, ti), au + node)
            roots += node
        return self.T(pk_seed, _adrs(0, tree, FORS_ROOTS, kp, 0, 0), roots)

    # --- Section 9: internal functions ---------------------------------------------------------------------
    def keygen_internal(self, sk_seed, sk_prf, pk_seed):
        """Algorithm 18. Returns (sk, pk)."""
        root = self._xmss_tree(sk_seed, pk_seed, self.d - 1, 0)[self.hp][0]
        return sk_seed + sk_prf + pk_seed + root, pk_seed + root

    def _split_digest(self, digest):
        ka = (self.k * self.a + 7) // 8
        t = (self.h - self.hp + 7) // 8
        leaf = (self.hp + 7) // 8
        md = digest[:ka]
        idx_tree = int.from_bytes(digest[ka:ka + t], "big") & ((1 << (self.h - self.hp)) - 1)
        idx_leaf = int.from_bytes(digest[ka + t:ka + t + leaf], "big") & ((1 << self.hp) - 1)
        return md, idx_tree, idx_leaf

    def sign_internal(self, msg, sk, addrnd=None):
        """Algorithm 19. addrnd=None is the deterministic variant (opt_rand = PK.seed)."""
        n = self.n
        sk_seed, sk_prf, pk_seed, pk_root = sk[:n], sk[n:2 * n], sk[2 * n:3 * n], sk[3 * n:]
        r = self.PRF_msg(sk_prf, pk_seed if addrnd is None else addrnd, msg)
        md, idx_tree, idx_leaf = self._split_digest(self.H_msg(r, pk_seed, pk_root, msg))
        sig_fors = self.fors_sign(md, sk_seed, pk_seed, idx_tree, idx_leaf)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, idx_tree, idx_leaf)
        return r + sig_fors + self.ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)

    def verify_internal(self, msg, sig, pk):
        """Algorithm 20."""
        n = self.n
        if len(sig) != self.sig_bytes or len(pk) != 2 * n:
            return False
        pk_seed, pk_root = pk[:n], pk[n:]
        r = sig[:n]
        fors_len = self.k * (1 + self.a) * n
        md, idx_tree, idx_leaf = self._split_digest(self.H_msg(r, pk_seed, pk_root, msg))
        pk_fors = self.fors_pk_from_sig(sig[n:n + fors_len], md, pk_seed, idx_tree, idx_leaf)
        return self.ht_verify(pk_fors, sig[n + fors_len:], pk_seed, idx_tree, idx_leaf, pk_root)

    # --- Section 10: external functions (pure SLH-DSA) -----------------------------------------------------
    def sign(self, msg, ctx, sk, addrnd=None):
        """Algorithm 22. Returns None when the context is longer than 255 bytes."""
        if len(ctx) > 255:
            return None
        return self.sign_internal(bytes([0, len(ctx)]) + ctx + msg, sk, addrnd)

    def verify(self, msg, sig, ctx, pk):
        """Algorithm 24."""
        if len(ctx) > 255:
            return False
        return self.verify_internal(bytes([0, len(ctx)]) + ctx + msg, sig, pk)

    # --- Section 10: external functions (HashSLH-DSA) ------------------------------------------------------
    def hash_sign(self, msg, ctx, ph, sk, addrnd=None):
        """Algorithm 23. ph is a key of PREHASH. Returns None when the context is longer than 255 bytes."""
        if len(ctx) > 255:
            return None
        return self.sign_internal(bytes([1, len(ctx)]) + ctx + prehash_oid(ph) + prehash_digest(ph, msg), sk, addrnd)

    def hash_verify(self, msg, sig, ctx, ph, pk):
        """Algorithm 25."""
        if len(ctx) > 255:
            return False
        return self.verify_internal(bytes([1, len(ctx)]) + ctx + prehash_oid(ph) + prehash_digest(ph, msg), sig, pk)

    # --- Layout of a signature, for generators that corrupt chosen zones -----------------------------------
    def zones(self):
        """List of (name, offset, length) covering the whole signature."""
        n = self.n
        z = [("R", 0, n)]
        o = n
        for i in range(self.k):
            z.append(("FORS tree %d, secret value" % i, o, n))
            o += n
            for j in range(self.a):
                z.append(("FORS tree %d, authentication node %d" % (i, j), o, n))
                o += n
        for layer in range(self.d):
            for i in range(self.len):
                z.append(("hypertree layer %d, WOTS+ chain %d" % (layer, i), o, n))
                o += n
            for j in range(self.hp):
                z.append(("hypertree layer %d, authentication node %d" % (layer, j), o, n))
                o += n
        assert o == self.sig_bytes
        return z
