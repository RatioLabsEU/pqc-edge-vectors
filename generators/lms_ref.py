"""Plain reference of LM-OTS, LMS and HSS (RFC 8554, April 2019, and the parameter sets of RFC 9858, October 2025)
used only to GENERATE and CHECK test vectors.

Not constant time, not for production, slow, and WITHOUT state management: the signing functions take the leaf
index q explicitly and never update a private key. Signing two different messages with the same leaf breaks LMS
(RFC 8554, Section 2); the generators keep their own ledger of used leaves.

It follows the numbered algorithms of RFC 8554:
  Algorithm 1 (LM-OTS public key), 2 (checksum), 3 (LM-OTS signature), 4a and 4b (LM-OTS verification),
  Section 5.3 (LMS public key), Appendix D (authentication path), 6 and 6a (LMS verification),
  7 and 8 (HSS key and signature), Section 6.3 (HSS verification, with its parsing routine).

Parameter sets (all W = 1, 2, 4, 8 and H = 5 to 25; H15 and above work but are slow in pure Python):
  RFC 8554     SHA-256       n = m = 32   LM-OTS 0x01-0x04, LMS 0x05-0x09
  RFC 9858     SHA-256/192   n = m = 24   LM-OTS 0x05-0x08, LMS 0x0A-0x0E   (SHA-256 without its last 64 bits, 2.1)
               SHAKE256/256  n = m = 32   LM-OTS 0x09-0x0C, LMS 0x0F-0x13   (first 256 bits of SHAKE256, 2.2)
               SHAKE256/192  n = m = 24   LM-OTS 0x0D-0x10, LMS 0x14-0x18   (first 192 bits of SHAKE256, 2.3)
RFC 9858 Section 5: the hash function of the parameter set is used for every hash (key generation, signing,
verification); I stays 16 bytes. Each LM-OTS hash uses the LM-OTS set's function and each tree hash the LMS set's
function, which is what the algorithms of RFC 8554 compute when the two differ (RFC 8554 5.1 only says they SHOULD be
the same; NIST SP 800-208 Section 4 requires it when generating keys).

Private keys are not standardised (Sections 4.2 and 5.2). This reference uses the pseudorandom method of
Appendix A, x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED), with H the LM-OTS hash function and a
SEED of n bytes, as the test cases of RFC 9858 do. The randomizer C is derived the same way with i = 0xFFFD:
C = H(I || u32str(q) || u16str(0xFFFD) || u8str(0xff) || SEED). That is the derivation of the hash-sigs reference
implementation (lm_ots_sign.c, SEED_RANDOMIZER_INDEX); it is not standardised either. Where SEED and I come from is
up to the caller (the generators take them from SHAKE-256 of a fixed label).

The verifier is a class (Verifier) with one method per algorithm so that the fault-injection measurement (`mutants_lms.py`) can inject faults;
the module-level functions use an unmodified instance. `selftest_lms.py` checks this module against the test
cases of RFC 8554 Appendix F and RFC 9858 Appendix A before any generator uses it.

Python standard library only (hashlib).
"""
import hashlib

# Hash functions: RFC 8554 4.1 and RFC 9858 Section 2.
HASHES = {
    "SHA-256": lambda d: hashlib.sha256(d).digest(),
    "SHA-256/192": lambda d: hashlib.sha256(d).digest()[:24],
    "SHAKE256/256": lambda d: hashlib.shake_256(d).digest(32),
    "SHAKE256/192": lambda d: hashlib.shake_256(d).digest(24),
}

# typecode -> (name, n, w, p, ls): RFC 8554 Table 1 and RFC 9858 Table 1
LMOTS = {
    1: ("LMOTS_SHA256_N32_W1", 32, 1, 265, 7),
    2: ("LMOTS_SHA256_N32_W2", 32, 2, 133, 6),
    3: ("LMOTS_SHA256_N32_W4", 32, 4, 67, 4),
    4: ("LMOTS_SHA256_N32_W8", 32, 8, 34, 0),
    5: ("LMOTS_SHA256_N24_W1", 24, 1, 200, 8),
    6: ("LMOTS_SHA256_N24_W2", 24, 2, 101, 6),
    7: ("LMOTS_SHA256_N24_W4", 24, 4, 51, 4),
    8: ("LMOTS_SHA256_N24_W8", 24, 8, 26, 0),
    9: ("LMOTS_SHAKE_N32_W1", 32, 1, 265, 7),
    10: ("LMOTS_SHAKE_N32_W2", 32, 2, 133, 6),
    11: ("LMOTS_SHAKE_N32_W4", 32, 4, 67, 4),
    12: ("LMOTS_SHAKE_N32_W8", 32, 8, 34, 0),
    13: ("LMOTS_SHAKE_N24_W1", 24, 1, 200, 8),
    14: ("LMOTS_SHAKE_N24_W2", 24, 2, 101, 6),
    15: ("LMOTS_SHAKE_N24_W4", 24, 4, 51, 4),
    16: ("LMOTS_SHAKE_N24_W8", 24, 8, 26, 0),
}
LMOTS_HASH = {t: ("SHA-256", "SHA-256/192", "SHAKE256/256", "SHAKE256/192")[(t - 1) // 4] for t in LMOTS}

# typecode -> (name, m, h): RFC 8554 Table 2 and RFC 9858 Table 2
LMS = {}
for _base, _fam, _name, _m in ((5, "SHA-256", "LMS_SHA256_M32_H%d", 32), (10, "SHA-256/192", "LMS_SHA256_M24_H%d", 24),
                               (15, "SHAKE256/256", "LMS_SHAKE_M32_H%d", 32), (20, "SHAKE256/192", "LMS_SHAKE_M24_H%d", 24)):
    for _k, _h in enumerate((5, 10, 15, 20, 25)):
        LMS[_base + _k] = (_name % _h, _m, _h)
LMS_HASH = {t: ("SHA-256", "SHA-256/192", "SHAKE256/256", "SHAKE256/192")[(t - 5) // 5] for t in LMS}

# Families: hash name -> {"ots": {w: typecode}, "lms": {h: typecode}}
FAMILIES = {f: {"ots": {LMOTS[t][2]: t for t in LMOTS if LMOTS_HASH[t] == f},
                "lms": {LMS[t][2]: t for t in LMS if LMS_HASH[t] == f}} for f in HASHES}

# SHA-256 (RFC 8554) only, as before; kept for the generators.
LMOTS_BY_W = FAMILIES["SHA-256"]["ots"]
LMS_BY_H = FAMILIES["SHA-256"]["lms"]
RFC9858_LMOTS_SHAKE_N32 = FAMILIES["SHAKE256/256"]["ots"]   # w -> typecode
RFC9858_LMS_SHAKE_M32 = FAMILIES["SHAKE256/256"]["lms"]     # h -> typecode

# Section 7.1: domain-separation values
D_PBLC, D_MESG, D_LEAF, D_INTR = 0x8080, 0x8181, 0x8282, 0x8383
# Not in the RFC: the index of the randomizer derivation (see the module docstring).
J_RANDOMIZER = 0xFFFD


def u32str(x):
    return x.to_bytes(4, "big")


def u16str(x):
    return x.to_bytes(2, "big")


def u8str(x):
    return bytes([x])


def strTou32(s):
    return int.from_bytes(s, "big")


def H(data):
    """SHA-256 (the RFC 8554 hash); the other functions are in HASHES."""
    return hashlib.sha256(data).digest()


def ots_hash(t):
    return HASHES[LMOTS_HASH[t]]


def lms_hash(t):
    return HASHES[LMS_HASH[t]]


def appendix_b(n, w):
    """Appendix B: (u, v, ls, p) for hash length n bytes and Winternitz width w."""
    u = -(-8 * n // w)
    v = -(-(((2 ** w - 1) * u).bit_length()) // w)   # ceil((floor(lg((2^w-1)*u)) + 1) / w)
    ls = 16 - v * w
    return u, v, ls, u + v


for _t, (_name, _n, _w, _p, _ls) in LMOTS.items():
    assert appendix_b(_n, _w)[2:] == (_ls, _p), _name
assert HASHES["SHA-256/192"](b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9c"   # RFC 9858 2.1


# ---------------------------------------------------------------------------------------------------------------
# Verification (the object of the test vectors)
# ---------------------------------------------------------------------------------------------------------------

class Verifier:
    """RFC 8554 verification (with the RFC 9858 parameter sets), one method per algorithm. Every method returns None
    or False for INVALID.

    The small methods (read_type, ots_type_for, leaf_index, sig_length_ok, levels_ok, ots_hash, ...) are the
    individual checks and choices of the algorithms, split out only so that a subclass can change one of them; as
    written here they are exactly those of the RFCs."""

    # --- typecodes and parameters (Section 3.2, Tables 1 and 2, Section 9) ---
    def read_type(self, b):
        return strTou32(b)

    def ots_params(self, t):
        """(n, w, p, ls) or None for an unknown typecode (Section 9: MUST return INVALID)."""
        e = LMOTS.get(t)
        return None if e is None else e[1:]

    def lms_params(self, t):
        """(m, h) or None for an unknown typecode (Section 9)."""
        e = LMS.get(t)
        return None if e is None else e[1:]

    def ots_hash(self, t):
        """The hash function of an LM-OTS parameter set (RFC 9858 Section 5)."""
        return ots_hash(t)

    def lms_hash(self, t):
        """The hash function of an LMS parameter set (RFC 9858 Section 5)."""
        return lms_hash(t)

    def ots_type_for(self, sigtype, keytype):
        """Algorithm 4b step 2b and Algorithm 6a step 2c: the typecodes must be equal; returns the one to use."""
        return sigtype if sigtype == keytype else None

    def lms_type_for(self, sigtype, keytype):
        """Algorithm 6a step 2g."""
        return sigtype if sigtype == keytype else None

    def leaf_index(self, q, h):
        """Algorithm 6a step 2i, first half: q < 2^h; returns the leaf index to use."""
        return q if q < 2 ** h else None

    def sig_length_ok(self, got, expected):
        """Algorithm 4b step 2c and Algorithm 6a step 2i: exact length."""
        return got == expected

    def pub_length_ok(self, got, expected):
        """Algorithm 6 step 2d: exact length."""
        return got == expected

    def levels_ok(self, nspk, L):
        """Section 6.3: Nspk + 1 must equal L."""
        return nspk + 1 == L

    def levels_to_parse(self, nspk, L):
        """Section 6.3: the number of signed public keys that are parsed (Nspk)."""
        return nspk

    # --- Section 3.1.3 and Algorithm 2 ---
    def coef(self, S, i, w):
        if i >= len(S) * 8 // w:
            raise ValueError("coef: index out of range")   # Section 3.1.3: MUST raise an error
        return (2 ** w - 1) & (S[i * w // 8] >> (8 - (w * (i % (8 // w)) + w)))

    def cksm(self, S, n, w, ls):
        s = 0
        for i in range(n * 8 // w):
            s = s + (2 ** w - 1) - self.coef(S, i, w)
        return u16str((s << ls) & 0xFFFF)

    def digits(self, Q, n, w, p, ls):
        """The p w-bit coefficients of Q || Cksm(Q)."""
        S = Q + self.cksm(Q, n, w, ls)
        return [self.coef(S, i, w) for i in range(p)]

    def message_digits(self, t, data, n, w, p, ls, hf):
        """Algorithm 4b step 3: Q = H(I || u32str(q) || u16str(D_MESG) || C || message) and its coefficients."""
        return self.digits(hf(data), n, w, p, ls)

    def chain(self, I, q, i, tmp, a, w, hf):
        """Algorithm 4b step 3, inner loop: iterations j = a .. 2^w - 2."""
        pre = I + u32str(q) + u16str(i)
        for j in range(a, 2 ** w - 1):
            tmp = hf(pre + u8str(j) + tmp)
        return tmp

    # --- Algorithm 4b ---
    def lmots_candidate(self, sig, msg, pubtype, I, q):
        if len(sig) < 4:                                            # 1
            return None
        sigtype = self.read_type(sig[0:4])                          # 2a
        t = self.ots_type_for(sigtype, pubtype)                     # 2b
        if t is None:
            return None
        prm = self.ots_params(t)                                    # 2c
        if prm is None:
            return None
        n, w, p, ls = prm
        hf = self.ots_hash(t)
        if not self.sig_length_ok(len(sig), 4 + n * (p + 1)):
            return None
        C = sig[4:4 + n]                                            # 2d
        y = [sig[4 + n * (i + 1):4 + n * (i + 2)] for i in range(p)]   # 2e
        a = self.message_digits(t, I + u32str(q) + u16str(D_MESG) + C + msg, n, w, p, ls, hf)   # 3
        z = [self.chain(I, q, i, y[i], a[i], w, hf) for i in range(p)]
        return hf(I + u32str(q) + u16str(D_PBLC) + b"".join(z))     # 4

    # --- Algorithm 4a (LM-OTS on its own; not used by LMS) ---
    def lmots_verify(self, pk, msg, sig):
        if len(pk) < 4:                                             # 1
            return False
        pubtype = self.read_type(pk[0:4])                           # 2a
        prm = self.ots_params(pubtype)                              # 2b
        if prm is None or len(pk) != 24 + prm[0]:
            return False
        I, q, K = pk[4:20], strTou32(pk[20:24]), pk[24:]            # 2c-2e
        Kc = self.lmots_candidate(sig, msg, pubtype, I, q)          # 3
        return Kc is not None and Kc == K                           # 4

    # --- Algorithm 6a ---
    def read_q(self, b):
        return strTou32(b)

    def lms_candidate(self, sig, msg, I, pubtype, ots_typecode):
        if len(sig) < 8:                                            # 1
            return None
        q = self.read_q(sig[0:4])                                   # 2a
        otssigtype = self.read_type(sig[4:8])                       # 2b
        ots = self.ots_type_for(otssigtype, ots_typecode)           # 2c
        if ots is None:
            return None
        prm = self.ots_params(ots)                                  # 2d (unknown type: Section 9)
        if prm is None:
            return None
        n, w, p, ls = prm
        if len(sig) < 12 + n * (p + 1):
            return None
        lmots_signature = sig[4:8 + n * (p + 1)]                    # 2e
        sigtype = self.read_type(sig[8 + n * (p + 1):12 + n * (p + 1)])   # 2f
        lt = self.lms_type_for(sigtype, pubtype)                    # 2g
        if lt is None:
            return None
        lp = self.lms_params(lt)                                    # 2h (unknown type: Section 9)
        if lp is None:
            return None
        m, h = lp
        q = self.leaf_index(q, h)                                   # 2i
        if q is None or not self.sig_length_ok(len(sig), 12 + n * (p + 1) + m * h):
            return None
        base = 12 + n * (p + 1)
        path = [sig[base + m * i:base + m * (i + 1)] for i in range(h)]   # 2j
        Kc = self.lmots_candidate(lmots_signature, msg, ots, I, q)  # 3
        if Kc is None:
            return None
        return self.root_from_path(I, q, h, Kc, path, self.lms_hash(lt))   # 4, 5

    def root_from_path(self, I, q, h, Kc, path, hf):
        node_num = 2 ** h + q
        tmp = hf(I + u32str(node_num) + u16str(D_LEAF) + Kc)
        i = 0
        while node_num > 1:
            if node_num % 2 == 1:
                tmp = hf(I + u32str(node_num // 2) + u16str(D_INTR) + path[i] + tmp)
            else:
                tmp = hf(I + u32str(node_num // 2) + u16str(D_INTR) + tmp + path[i])
            node_num = node_num // 2
            i = i + 1
        return tmp

    # --- Algorithm 6 ---
    def lms_verify(self, msg, pub, sig):
        if len(pub) < 8:                                            # 1
            return False
        pubtype = self.read_type(pub[0:4])                          # 2a
        ots_typecode = self.read_type(pub[4:8])                     # 2b
        lp = self.lms_params(pubtype)                               # 2c (unknown type: Section 9)
        if lp is None:
            return False
        m = lp[0]
        if not self.pub_length_ok(len(pub), 24 + m):                # 2d
            return False
        I = pub[8:24]                                               # 2e
        T1 = pub[24:24 + m]                                         # 2f
        Tc = self.lms_candidate(sig, msg, I, pubtype, ots_typecode)   # 3
        return Tc is not None and self.root_equal(Tc, T1)           # 4

    def root_equal(self, Tc, T1):
        return Tc == T1

    # --- Section 6.3: the parsing routine ("an LMS signature with an arbitrary string appended") ---
    def parse_lms_sig(self, S):
        """(LMS signature, rest) or (None, None). Lengths come from the typecodes inside S."""
        if len(S) < 8:
            return None, None
        prm = self.ots_params(self.read_type(S[4:8]))
        if prm is None:
            return None, None
        n, p = prm[0], prm[2]
        k = 8 + n * (p + 1)
        if len(S) < k + 4:
            return None, None
        lp = self.lms_params(self.read_type(S[k:k + 4]))
        if lp is None:
            return None, None
        total = k + 4 + lp[0] * lp[1]
        if len(S) < total:
            return None, None
        return S[:total], S[total:]

    def parse_last_sig(self, S):
        """The last LMS signature of an HSS signature: the same parsing routine (Section 6.3)."""
        return self.parse_lms_sig(S)

    def parse_lms_pub(self, S):
        if len(S) < 8:
            return None, None
        lp = self.lms_params(self.read_type(S[0:4]))
        if lp is None:
            return None, None
        total = 24 + lp[0]
        if len(S) < total:
            return None, None
        return S[:total], S[total:]

    # --- Section 6.3 ---
    def hss_verify(self, msg, pk, sig):
        if len(pk) < 4 or len(sig) < 4:
            return False
        L = strTou32(pk[0:4])
        pub = pk[4:]
        Nspk = strTou32(sig[0:4])
        if not self.levels_ok(Nspk, L):
            return False
        Nspk = self.levels_to_parse(Nspk, L)
        rest = sig[4:]
        siglist, publist = [], []
        for _ in range(Nspk):
            s, rest = self.parse_lms_sig(rest)
            if s is None:
                return False
            k, rest = self.parse_lms_pub(rest)
            if k is None:
                return False
            siglist.append(s)
            publist.append(k)
        s, rest = self.parse_last_sig(rest)
        if s is None:
            return False
        siglist.append(s)
        # 'rest' (bytes after the last LMS signature) is not examined: Section 6.3 has no such check.
        key = pub
        for i in range(Nspk):
            if not self.lms_verify(publist[i], key, siglist[i]):
                return False
            key = publist[i]
        return self.lms_verify(msg, key, siglist[Nspk])


_V = Verifier()


def lmots_verify(pk, msg, sig):
    return _V.lmots_verify(pk, msg, sig)


def lms_verify(msg, pub, sig):
    return _V.lms_verify(msg, pub, sig)


def hss_verify(msg, pk, sig):
    return _V.hss_verify(msg, pk, sig)


def parse_lms_sig(S):
    return _V.parse_lms_sig(S)


def parse_lms_pub(S):
    return _V.parse_lms_pub(S)


def hss_split(sig):
    """Splits a well-formed HSS signature into (Nspk, [sig0, pub1, sig1, ..., sig_Nspk], trailing)."""
    nspk = strTou32(sig[0:4])
    rest, parts = sig[4:], []
    for _ in range(nspk):
        s, rest = parse_lms_sig(rest)
        k, rest = parse_lms_pub(rest)
        parts += [s, k]
    s, rest = parse_lms_sig(rest)
    parts.append(s)
    return nspk, parts, rest


# ---------------------------------------------------------------------------------------------------------------
# Key generation and signing (only to build vectors). `hf` arguments override the hash function of the parameter
# set; they exist only to build deliberately wrong keys and signatures for negative vectors.
# ---------------------------------------------------------------------------------------------------------------

def digits_of(Q, ots_type, cksum=None):
    """Coefficients of Q || Cksm(Q) (Algorithm 3 step 5). `cksum` overrides the 2-byte checksum (crafted vectors)."""
    n, w, p, ls = LMOTS[ots_type][1:]
    c = _V.cksm(Q, n, w, ls) if cksum is None else cksum
    S = Q + c
    return [_V.coef(S, i, w) for i in range(p)]


def lmots_x(ots_type, I, q, seed, hf=None):
    """Appendix A: x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)."""
    hf = hf or ots_hash(ots_type)
    p = LMOTS[ots_type][3]
    pre = I + u32str(q)
    return [hf(pre + u16str(i) + b"\xff" + seed) for i in range(p)]


def lmots_public_K(ots_type, I, q, seed, hf=None):
    """Algorithm 1, step 4: the value K (OTS_PUB_HASH[q])."""
    hf = hf or ots_hash(ots_type)
    n, w, p, ls = LMOTS[ots_type][1:]
    ys = []
    for i, tmp in enumerate(lmots_x(ots_type, I, q, seed, hf)):
        pre = I + u32str(q) + u16str(i)
        for j in range(2 ** w - 1):
            tmp = hf(pre + u8str(j) + tmp)
        ys.append(tmp)
    return hf(I + u32str(q) + u16str(D_PBLC) + b"".join(ys))


def lmots_public_key(ots_type, I, q, seed):
    """Algorithm 1, step 5: u32str(type) || I || u32str(q) || K."""
    return u32str(ots_type) + I + u32str(q) + lmots_public_K(ots_type, I, q, seed)


def randomizer(I, q, seed, hf=H):
    return hf(I + u32str(q) + u16str(J_RANDOMIZER) + b"\xff" + seed)


def lmots_sign(ots_type, I, q, seed, msg, C=None, digits=None, type_field=None, hf=None):
    """Algorithm 3. `digits` overrides the coefficients and `type_field` the encoded typecode (crafted vectors)."""
    hf = hf or ots_hash(ots_type)
    n, w, p, ls = LMOTS[ots_type][1:]
    if C is None:
        C = randomizer(I, q, seed, hf)
    if digits is None:
        digits = digits_of(hf(I + u32str(q) + u16str(D_MESG) + C + msg), ots_type)
    y = []
    for i, tmp in enumerate(lmots_x(ots_type, I, q, seed, hf)):
        pre = I + u32str(q) + u16str(i)
        for j in range(digits[i]):
            tmp = hf(pre + u8str(j) + tmp)
        y.append(tmp)
    return u32str(ots_type if type_field is None else type_field) + C + b"".join(y)


class LmsKey:
    """An LMS key pair (Sections 5.2 and 5.3) built from (I, SEED) with Appendix A.

    `leaf_ots` maps a leaf q to an LM-OTS typecode different from the key's, and `hashes` = (LM-OTS function, tree
    function) replaces the hash functions of the parameter sets; both exist only to build deliberately inconsistent
    trees for negative vectors."""

    def __init__(self, lms_type, ots_type, I, seed, leaf_ots=None, hashes=None):
        assert len(I) == 16 and len(seed) in (24, 32)
        self.lms_type, self.ots_type, self.I, self.seed = lms_type, ots_type, I, seed
        self.m, self.h = LMS[lms_type][1:]
        self.leaf_ots = dict(leaf_ots or {})
        self.hashes = hashes
        self._T = None

    def ots_type_at(self, q):
        return self.leaf_ots.get(q, self.ots_type)

    def ots_hf(self, q):
        return self.hashes[0] if self.hashes else ots_hash(self.ots_type_at(q))

    def tree_hf(self):
        return self.hashes[1] if self.hashes else lms_hash(self.lms_type)

    def T(self):
        """Section 5.3: T[r] for r = 1 .. 2^(h+1) - 1 (index 0 unused)."""
        if self._T is None:
            h, I, hf = self.h, self.I, self.tree_hf()
            T = [None] * (2 ** (h + 1))
            for q in range(2 ** h):
                K = lmots_public_K(self.ots_type_at(q), I, q, self.seed, self.ots_hf(q))
                T[2 ** h + q] = hf(I + u32str(2 ** h + q) + u16str(D_LEAF) + K)
            for r in range(2 ** h - 1, 0, -1):
                T[r] = hf(I + u32str(r) + u16str(D_INTR) + T[2 * r] + T[2 * r + 1])
            self._T = T
        return self._T

    def pub(self, lms_type=None, ots_type=None, I=None, T1=None):
        """u32str(type) || u32str(otstype) || I || T[1]; the keyword arguments override fields (crafted keys)."""
        return (u32str(self.lms_type if lms_type is None else lms_type)
                + u32str(self.ots_type if ots_type is None else ots_type)
                + (self.I if I is None else I) + (self.T()[1] if T1 is None else T1))

    def path(self, q):
        """Appendix D, step 4."""
        T, r = self.T(), 2 ** self.h + q
        return [T[(r >> i) ^ 1] for i in range(self.h)]

    def randomizer(self, q):
        return randomizer(self.I, q, self.seed, self.ots_hf(q))

    def sign(self, msg, q, C=None, digits=None, ots_type_field=None, lms_type_field=None, q_field=None):
        """Appendix D: u32str(q) || lmots_signature || u32str(type) || path[0] || ... || path[h-1].
        The *_field arguments override encoded values without changing the computation (crafted vectors)."""
        assert 0 <= q < 2 ** self.h
        ots = lmots_sign(self.ots_type_at(q), self.I, q, self.seed, msg, C=C if C is not None else self.randomizer(q),
                         digits=digits, type_field=ots_type_field, hf=self.ots_hf(q))
        return (u32str(q if q_field is None else q_field) + ots
                + u32str(self.lms_type if lms_type_field is None else lms_type_field) + b"".join(self.path(q)))

    def message_digest(self, msg, q, C=None):
        """Q = H(I || u32str(q) || u16str(D_MESG) || C || message), with this key's randomizer by default."""
        if C is None:
            C = self.randomizer(q)
        return self.ots_hf(q)(self.I + u32str(q) + u16str(D_MESG) + C + msg)


class HssKey:
    """An HSS key (Algorithm 7) made of L LMS keys given by the caller (level 0 first)."""

    def __init__(self, levels):
        assert 1 <= len(levels)
        self.levels = levels

    def pub(self, L=None):
        return u32str(len(self.levels) if L is None else L) + self.levels[0].pub()

    def parts(self, msg, leaves):
        """[sig0, pub1, sig1, ..., sig_{L-1}] (Algorithm 8, steps 2 and 3); leaves[i] is the leaf used at level i."""
        lv = self.levels
        assert len(leaves) == len(lv)
        out = []
        for i in range(len(lv) - 1):
            out += [lv[i].sign(lv[i + 1].pub(), leaves[i]), lv[i + 1].pub()]
        out.append(lv[-1].sign(msg, leaves[-1]))
        return out

    def sign(self, msg, leaves):
        """Algorithm 8, step 4: u32str(L-1) || signed_pub_key[0] || ... || sig[L-1]."""
        return hss_assemble(len(self.levels) - 1, self.parts(msg, leaves))


def hss_assemble(nspk, parts, trailing=b""):
    return u32str(nspk) + b"".join(parts) + trailing
