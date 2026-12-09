# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Blind mutants of ML-KEM (FIPS 203, 13 August 2024).

Our own implementation. With o = {} it is exactly FIPS 203: algorithms 16, 17 and 18 (KeyGen_internal,
Encaps_internal, Decaps_internal) with the input checks of sections 7.2 (encapsulation) and 7.3 (decapsulation).

The 24 mutants in this file and the 24 in blind_mldsa.py (48 variants in all) were written from the reference
implementations and the standards alone, with no access to any test vector.

Each mutant of MUTANTS turns on ONE option of the dictionary o, which injects a single implementation fault.
All the options are booleans and have the same name as the mutant.

Interface (everything in bytes):
    keygen(ps, d, z, o)  -> (ek, dk)          dk in the expanded format of FIPS 203
    encaps(ps, ek, m, o) -> (K, c)  or None   None = rejects the input (key ek or m of the wrong length)
    decaps(ps, dk, c, o) -> K       or None   None = rejects the input (section 7.3)
(keygen = key generation, encaps = encapsulation, decaps = decapsulation; other scripts call these names.)

Standard library only. Not constant time and not for production.
"""
import hashlib

Q = 3329
N = 256

#                  k  eta1 eta2  du  dv
PARAMS = {
    "ML-KEM-512": (2, 3, 2, 10, 4),
    "ML-KEM-768": (3, 2, 2, 10, 4),
    "ML-KEM-1024": (4, 2, 2, 11, 5),
}


def _brv7(i):
    return int(format(i, "07b")[::-1], 2)


_ZETAS = [pow(17, _brv7(i), Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _brv7(i) + 1, Q) for i in range(128)]
_INV128 = pow(128, -1, Q)  # 3303


def _params(ps):
    try:
        return PARAMS[ps]
    except KeyError:
        raise ValueError("unknown parameter set: %r" % (ps,))


# --- Section 4.1: hash functions --------------------------------------------------------------------------------
def _H(b):
    return hashlib.sha3_256(b).digest()


def _J(b):
    return hashlib.shake_256(b).digest(32)


def _G(b):
    x = hashlib.sha3_512(b).digest()
    return x[:32], x[32:]


def _PRF(eta, s, n):
    return hashlib.shake_256(s + bytes([n])).digest(64 * eta)


# --- Section 4.2.1: encoding and compression ---------------------------------------------------------------------
def _cod12(f):
    """ByteEncode_12 of values already in [0, 4096)."""
    out = bytearray(384)
    for i in range(128):
        a = f[2 * i]
        b = f[2 * i + 1]
        out[3 * i] = a & 0xFF
        out[3 * i + 1] = (a >> 8) | ((b & 0x0F) << 4)
        out[3 * i + 2] = b >> 4
    return bytes(out)


def _dec12(b):
    """ByteDecode_12 WITHOUT the reduction modulo q: returns the 256 12-bit integers as they are."""
    out = [0] * 256
    for i in range(128):
        b0 = b[3 * i]
        b1 = b[3 * i + 1]
        b2 = b[3 * i + 2]
        out[2 * i] = b0 | ((b1 & 0x0F) << 8)
        out[2 * i + 1] = (b1 >> 4) | (b2 << 4)
    return out


def _byte_encode(d, f):
    """ByteEncode_d (algorithm 5) for d < 12."""
    acc = 0
    for i, a in enumerate(f):
        acc |= a << (d * i)
    return acc.to_bytes(32 * d, "little")


def _byte_decode(d, b):
    """ByteDecode_d (algorithm 6) for d < 12."""
    acc = int.from_bytes(b, "little")
    m = (1 << d) - 1
    return [(acc >> (d * i)) & m for i in range(256)]


def _compress(d, x):
    # Compress_d(x) = rounding of (2^d / q) * x, modulo 2^d. q is odd: there are no ties.
    return (((x << d) + (Q // 2)) // Q) & ((1 << d) - 1)


def _decompress(d, y):
    # Decompress_d(y) = rounding (half up) of (q / 2^d) * y
    return (y * Q + (1 << (d - 1))) >> d


def _decompress_unrounded(d, y):
    # MUTANT decompress_truncating: the rounding constant 2^(d-1) is missing
    return (y * Q) >> d


def _bits(b):
    return [(x >> j) & 1 for x in b for j in range(8)]


def _from_bits(bits):
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i >> 3] |= bit << (i & 7)
    return bytes(out)


# --- Section 4.2.2: sampling -------------------------------------------------------------------------------------
def _sample_ntt(seed, short):
    """SampleNTT (algorithm 7). With short=True (mutant sample_ntt_3_blocks) only 3 blocks of SHAKE128 (504 bytes)
    are squeezed and, if they are not enough, the remaining coefficients stay at zero."""
    n = 504
    data = hashlib.shake_128(seed).digest(n)
    a = []
    p = 0
    while len(a) < 256:
        if p + 3 > n:
            if short:
                a.extend([0] * (256 - len(a)))
                break
            n *= 2
            data = hashlib.shake_128(seed).digest(n)
        c0 = data[p]
        c1 = data[p + 1]
        c2 = data[p + 2]
        p += 3
        d1 = c0 | ((c1 & 0x0F) << 8)
        d2 = (c1 >> 4) | (c2 << 4)
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < 256:
            a.append(d2)
    return a


def _cbd_table(eta):
    m = (1 << eta) - 1
    return [((v & m).bit_count() - (v >> eta).bit_count()) % Q for v in range(1 << (2 * eta))]


_CBD_TABLE = {2: _cbd_table(2), 3: _cbd_table(3)}


def _cbd(eta, b):
    """SamplePolyCBD_eta (algorithm 8): each coefficient uses 2*eta consecutive bits (little-endian bit order)."""
    x = int.from_bytes(b, "little")
    t = _CBD_TABLE[eta]
    width = 2 * eta
    m = (1 << width) - 1
    return [t[(x >> (width * i)) & m] for i in range(256)]


# --- Section 4.3: NTT --------------------------------------------------------------------------------------------
def _ntt(f):
    """Algorithm 9."""
    f = list(f)
    k = 1
    ln = 128
    while ln >= 2:
        for st in range(0, 256, 2 * ln):
            z = _ZETAS[k]
            k += 1
            for j in range(st, st + ln):
                t = z * f[j + ln] % Q
                a = f[j]
                f[j + ln] = (a - t) % Q
                f[j] = (a + t) % Q
        ln >>= 1
    return f


def _intt(f):
    """Algorithm 10."""
    f = list(f)
    k = 127
    ln = 2
    while ln <= 128:
        for st in range(0, 256, 2 * ln):
            z = _ZETAS[k]
            k -= 1
            for j in range(st, st + ln):
                t = f[j]
                u = f[j + ln]
                f[j] = (t + u) % Q
                f[j + ln] = z * (u - t) % Q
        ln <<= 1
    return [x * _INV128 % Q for x in f]


def _sum_products(pairs):
    """Sum of MultiplyNTTs(f, g) (algorithms 11 and 12) over a list of pairs (f, g), reducing at the end."""
    h0 = [0] * 128
    h1 = [0] * 128
    for f, g in pairs:
        a0 = f[0::2]
        a1 = f[1::2]
        b0 = g[0::2]
        b1 = g[1::2]
        h0 = [h + x * y + u * v * gm for h, x, y, u, v, gm in zip(h0, a0, b0, a1, b1, _GAMMAS)]
        h1 = [h + x * v + u * y for h, x, v, u, y in zip(h1, a0, b1, a1, b0)]
    out = [0] * 256
    out[0::2] = [x % Q for x in h0]
    out[1::2] = [x % Q for x in h1]
    return out


# --- Caches: the matrix A by rho and the decoded public key by ek ------------------------------------------------
_MEM_A = {}
_MEM_EK = {}
_MEM_LIMIT = 512


def _matrix(rho, k, o):
    """A[i][j] = SampleNTT(rho || j || i) (algorithm 13, lines 3 to 7). Cached by (rho, k, mutant)."""
    short = bool(o.get("sample_ntt_3_blocks"))
    key = (rho, k, short)
    a = _MEM_A.get(key)
    if a is None:
        if len(_MEM_A) >= _MEM_LIMIT:
            _MEM_A.clear()
        a = [[_sample_ntt(rho + bytes([j, i]), short) for j in range(k)] for i in range(k)]
        _MEM_A[key] = a
    return a


def _decode_ek(ek, k):
    """Returns (unreduced 12-bit integers, t_hat reduced modulo q, rho). Cached by ek."""
    r = _MEM_EK.get(ek)
    if r is None:
        if len(_MEM_EK) >= _MEM_LIMIT:
            _MEM_EK.clear()
        raw = [_dec12(ek[384 * i:384 * (i + 1)]) for i in range(k)]
        reduced = [[a % Q for a in p] for p in raw]
        r = (raw, reduced, ek[384 * k:384 * k + 32])
        _MEM_EK[ek] = r
    return r


# --- Section 5: K-PKE --------------------------------------------------------------------------------------------
def _kpke_keygen(p, d, o):
    """Algorithm 13."""
    k, eta1 = p[0], p[1]
    rho, sigma = _G(d + bytes([k]))
    a = _matrix(rho, k, o)
    s = [_cbd(eta1, _PRF(eta1, sigma, i)) for i in range(k)]
    e = [_cbd(eta1, _PRF(eta1, sigma, k + i)) for i in range(k)]
    sh = [_ntt(x) for x in s]
    eh = [_ntt(x) for x in e]
    th = []
    for i in range(k):
        acc = _sum_products([(a[i][j], sh[j]) for j in range(k)])
        th.append([(x + y) % Q for x, y in zip(acc, eh[i])])
    return b"".join(_cod12(t) for t in th) + rho, b"".join(_cod12(x) for x in sh)


def _kpke_encrypt(p, th, rho, m, r, o):
    """Algorithm 14, with t_hat already decoded (and reduced) and rho apart."""
    k, eta1, eta2, du, dv = p
    a = _matrix(rho, k, o)
    y = [_cbd(eta1, _PRF(eta1, r, i)) for i in range(k)]
    e1 = [_cbd(eta2, _PRF(eta2, r, k + i)) for i in range(k)]
    e2 = _cbd(eta2, _PRF(eta2, r, 2 * k))
    yh = [_ntt(x) for x in y]
    parts = []
    for i in range(k):
        u = _intt(_sum_products([(a[j][i], yh[j]) for j in range(k)]))
        parts.append(_byte_encode(du, [_compress(du, (x + ee) % Q) for x, ee in zip(u, e1[i])]))
    v = _intt(_sum_products([(th[j], yh[j]) for j in range(k)]))
    mu = [_decompress(1, b) for b in _bits(m)]  # 0 or 1665
    parts.append(_byte_encode(dv, [_compress(dv, (x + ee + mm) % Q) for x, ee, mm in zip(v, e2, mu)]))
    return b"".join(parts)


def _kpke_decrypt(p, sh, c, o):
    """Algorithm 15, with s_hat already decoded."""
    k, _, _, du, dv = p
    decomp = _decompress_unrounded if o.get("decompress_truncating") else _decompress
    n1 = 32 * du
    uh = [_ntt([decomp(du, x) for x in _byte_decode(du, c[n1 * i:n1 * (i + 1)])]) for i in range(k)]
    v = [decomp(dv, x) for x in _byte_decode(dv, c[n1 * k:])]
    su = _intt(_sum_products(list(zip(sh, uh))))
    w = [(x - y) % Q for x, y in zip(v, su)]
    if o.get("message_threshold_832"):
        # MUTANT: the lower threshold of Compress_1 off by one: 832 already gives 1 (the right value is 833)
        bits = [1 if 832 <= x <= 2496 else 0 for x in w]
    elif o.get("message_threshold_lane"):
        # MUTANT: in lane 15 of each block of 16 the upper threshold is off by one: 2497 gives 1
        bits = [1 if (833 <= x <= (2497 if i % 16 == 15 else 2496)) else 0 for i, x in enumerate(w)]
    else:
        bits = [_compress(1, x) for x in w]  # 1 if and only if 833 <= x <= 2496
    return _from_bits(bits)


# --- Modulus check of section 7.2 --------------------------------------------------------------------------------
def _modulus_ok(raw, o):
    """Equivalent to ByteEncode_12(ByteDecode_12(ek[0:384k])) == ek[0:384k]: every 12-bit integer < q."""
    if o.get("ek_no_modulus_check"):
        return True
    variants = ("ek_modulus_poly0_only", "ek_modulus_accepts_q", "ek_modulus_even_only", "ek_modulus_lane15",
                 "ek_modulus_no_coef0")
    if not any(o.get(v) for v in variants):
        return all(max(pol) < Q for pol in raw)
    polys = raw[:1] if o.get("ek_modulus_poly0_only") else raw
    for pol in polys:
        for j, a in enumerate(pol):
            if o.get("ek_modulus_even_only") and j & 1:
                continue
            if o.get("ek_modulus_lane15") and j % 16 == 15:
                continue
            if o.get("ek_modulus_no_coef0") and j == 0:
                continue
            if o.get("ek_modulus_accepts_q"):
                if a > Q:
                    return False
            elif a >= Q:
                return False
    return True


# --- Public interface --------------------------------------------------------------------------------------------
def keygen(ps, d, z, o=None):
    """ML-KEM.KeyGen_internal (algorithm 16). Returns (ek, dk)."""
    o = o or {}
    p = _params(ps)
    d = bytes(d)
    z = bytes(z)
    if len(d) != 32 or len(z) != 32:
        raise ValueError("d and z must be 32 bytes long")
    ek, dk_pke = _kpke_keygen(p, d, o)
    return ek, dk_pke + ek + _H(ek) + z


def encaps(ps, ek, m, o=None):
    """ML-KEM.Encaps_internal (algorithm 17) preceded by the checks of section 7.2.
    Returns (K, c), or None if the input does not pass the checks."""
    o = o or {}
    p = _params(ps)
    k = p[0]
    ek = bytes(ek)
    m = bytes(m)
    if len(m) != 32:
        return None
    n = 384 * k + 32
    # 1. Type check (length)
    if o.get("ek_min_length"):
        if len(ek) < n:
            return None
        ek_used = ek[:n]           # MUTANT: reads what it needs and does not check whether anything is left over
    else:
        if len(ek) != n:
            return None
        ek_used = ek
    raw, th, rho = _decode_ek(ek_used, k)
    # 2. Modulus check
    if not _modulus_ok(raw, o):
        return None
    # Algorithm 17. H is computed over what was received (with the mutant ek_min_length, extra bytes included).
    K, r = _G(m + _H(ek))
    c = _kpke_encrypt(p, th, rho, m, r, o)
    return K, c


def decaps(ps, dk, c, o=None):
    """ML-KEM.Decaps_internal (algorithm 18) preceded by the checks of section 7.3.
    Returns K (the shared key or the implicit-rejection key), or None if the input does not pass the checks."""
    o = o or {}
    p = _params(ps)
    k, _, _, du, dv = p
    dk = bytes(dk)
    c = bytes(c)
    nc = 32 * (du * k + dv)
    nd = 768 * k + 96
    # 1. Type check of the ciphertext
    if o.get("c_min_length"):
        if len(c) < nc:
            return None
        c = c[:nc]                  # MUTANT: copies into a fixed-size buffer and ignores what is left over
    elif len(c) != nc:
        return None
    # 2. Type check of the decapsulation key
    if o.get("dk_min_length"):
        if len(dk) < nd:
            return None
        dk = dk[:nd]
    elif len(dk) != nd:
        return None
    dk_pke = dk[:384 * k]
    ek = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    # 3. Check of the hash H(ek)
    if not o.get("dk_no_hash_check"):
        hh = _H(ek)
        if o.get("dk_hash_8_bytes"):
            if hh[:8] != h[:8]:
                return None
        elif hh != h:
            return None
    s_raw = [_dec12(dk_pke[384 * i:384 * (i + 1)]) for i in range(k)]
    if o.get("dk_strict_s") and any(max(pol) >= Q for pol in s_raw):
        return None                 # MUTANT: a modulus check that the standard does not require
    sh = [[a % Q for a in pol] for pol in s_raw]
    raw_t, th, rho = _decode_ek(ek, k)
    if o.get("dk_strict_ek") and not _modulus_ok(raw_t, {}):
        return None                 # MUTANT: a modulus check that the standard does not require
    # Algorithm 18
    m2 = _kpke_decrypt(p, sh, c, o)
    K2, r2 = _G(m2 + h)
    c2 = _kpke_encrypt(p, th, rho, m2, r2, o)
    if _equal(c, c2, 32 * du * k, o):
        return K2
    # Implicit rejection
    if o.get("explicit_rejection"):
        return None
    if o.get("kyber_style_rejection"):
        return hashlib.shake_256(z + hashlib.sha3_256(c).digest()).digest(32)
    if o.get("rejection_reads_h"):
        return _J(h + c)
    return _J(z + c)


def _equal(c, c2, n1, o):
    if o.get("fo_c1_only"):
        return c[:n1] == c2[:n1]
    if o.get("fo_no_last_byte"):
        return c[:-1] == c2[:-1]
    if o.get("fo_last_byte_only"):
        return c[-1] == c2[-1]
    if o.get("fo_half_word"):
        return all(c[i] == c2[i] for i in range(len(c)) if i % 32 < 16)
    return c == c2


# --- Mutants -----------------------------------------------------------------------------------------------------
MUTANTS = [
    # Checks of encapsulation (section 7.2)
    ("ek_min_length",
     "Length check of ek with `<` instead of `!=`: accepts ek with extra bytes at the end, uses the first "
     "384k+32 and computes H(ek) over everything received. Typical of slice-based APIs (Go, Rust) that only "
     "check that there is enough.",
     {"ek_min_length": True}),
    ("ek_no_modulus_check",
     "The modulus check of ek is missing: accepts 12-bit integers >= q and reduces them. It was the norm in "
     "round-3 Kyber (the check is new in FIPS 203) and shows up in ports made from Kyber.",
     {"ek_no_modulus_check": True}),
    ("ek_modulus_poly0_only",
     "The modulus check only looks at the first polynomial of t (a memcmp of 384 bytes instead of 384k).",
     {"ek_modulus_poly0_only": True}),
    ("ek_modulus_accepts_q",
     "The modulus check uses `> q` instead of `>= q`: accepts exactly the value q = 3329.",
     {"ek_modulus_accepts_q": True}),
    ("ek_modulus_even_only",
     "The modulus check only looks at the even coefficients: the odd one of each group of 3 bytes is assembled "
     "with a signed char and comes out negative when it is 2048 or more, so it always passes.",
     {"ek_modulus_even_only": True}),
    ("ek_modulus_lane15",
     "Vectorised modulus check (16 lanes of 16 bits): the final mask ignores lane 15, so coefficients "
     "15, 31, ..., 255 of each polynomial are not checked.",
     {"ek_modulus_lane15": True}),
    ("ek_modulus_no_coef0",
     "The loop of the modulus check starts at 1: coefficient 0 of each polynomial is not checked.",
     {"ek_modulus_no_coef0": True}),
    # Checks of decapsulation (section 7.3)
    ("c_min_length",
     "Length check of the ciphertext with `<` instead of `!=`: accepts c with extra bytes and ignores them "
     "(also in J(z||c)).",
     {"c_min_length": True}),
    ("dk_min_length",
     "Length check of dk with `<` instead of `!=`: accepts dk with extra bytes and ignores them.",
     {"dk_min_length": True}),
    ("dk_no_hash_check",
     "The check H(ek) == h of dk is missing (new in FIPS 203; many Kyber implementations did not have it). "
     "Uses the stored h as it is.",
     {"dk_no_hash_check": True}),
    ("dk_hash_8_bytes",
     "The check of h compares only 8 bytes: memcmp(a, b, sizeof(h)) with h a pointer.",
     {"dk_hash_8_bytes": True}),
    ("dk_strict_s",
     "Over-strict fault: rejects dk if s_hat carries a 12-bit integer >= q, which FIPS 203 does not require "
     "(there it is reduced modulo q). Happens in private-key parsers that reuse the strict decoder of the "
     "public key.",
     {"dk_strict_s": True}),
    ("dk_strict_ek",
     "Over-strict fault: applies the modulus check of 7.2 to the ek inside dk and rejects if it fails; "
     "FIPS 203 does not require it in decapsulation.",
     {"dk_strict_ek": True}),
    # Fujisaki-Okamoto transform and implicit rejection
    ("fo_c1_only",
     "The comparison of the recomputed ciphertext only looks at c1 (the part of u) and forgets c2 (that of v).",
     {"fo_c1_only": True}),
    ("fo_no_last_byte",
     "The comparison of the recomputed ciphertext stops one byte early (loop up to len-1).",
     {"fo_no_last_byte": True}),
    ("fo_last_byte_only",
     "Constant-time comparison with `d = a[i]^b[i]` instead of `d |= ...`: only the last byte counts.",
     {"fo_last_byte_only": True}),
    ("fo_half_word",
     "Vectorised comparison in blocks of 32 bytes whose mask is compared with 0xFFFF instead of 0xFFFFFFFF: "
     "bytes 16 to 31 of each block are not compared.",
     {"fo_half_word": True}),
    ("explicit_rejection",
     "If the recomputed ciphertext does not match, returns an error (None) instead of the implicit-rejection "
     "key J(z||c).",
     {"explicit_rejection": True}),
    ("kyber_style_rejection",
     "Implicit-rejection key in the style of round-3 Kyber: SHAKE256(z || SHA3-256(c)) instead of J(z || c).",
     {"kyber_style_rejection": True}),
    ("rejection_reads_h",
     "Offset shifted by 32 bytes when reading z from dk: the rejection key comes from J(h || c) instead of "
     "J(z || c).",
     {"rejection_reads_h": True}),
    # Arithmetic, rounding and sampling
    ("message_threshold_832",
     "Compress_1 of decryption with the lower threshold off by one (832 already gives 1). A constant error of "
     "the kind that can slip in when poly_tomsg is rewritten with a multiplication and a shift (the KyberSlash "
     "fix). Invisible with honest inputs: the noise never reaches the threshold.",
     {"message_threshold_832": True}),
    ("message_threshold_lane",
     "Vectorised Compress_1 in blocks of 16: in lane 15 the constant of the upper threshold is off by one "
     "(2497 gives 1). Invisible with honest inputs.",
     {"message_threshold_lane": True}),
    ("decompress_truncating",
     "Decompress_du and Decompress_dv of decryption without the rounding constant 2^(d-1): (y*q) >> d. Changes "
     "each value by 0 or 1; invisible with honest inputs.",
     {"decompress_truncating": True}),
    ("sample_ntt_3_blocks",
     "SampleNTT squeezes 3 blocks of SHAKE128 (504 bytes, like the first step of the Kyber reference) and the "
     "loop that asks for more is missing: if they are not enough, the last coefficients of that polynomial of A "
     "stay at zero. FAILS WITH HONEST INPUTS with noticeable probability: 0.83 % of the polynomials of A (exact "
     "binomial), that is 3.3 %, 7.3 % and 12.5 % of the keys of ML-KEM-512, 768 and 1024.",
     {"sample_ntt_3_blocks": True}),
]
