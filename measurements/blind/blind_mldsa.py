# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Blind mutants of pure ML-DSA verification (FIPS 204, 13 August 2024).

Our own implementation of ML-DSA.Verify (algorithm 3, with context) and of ML-DSA.Verify_internal (algorithm 8).
With o = {} it is exactly FIPS 204, with the type checks (lengths of pk and of the signature) that the standard takes
for granted.

The 24 mutants in this file and the 24 in blind_mlkem.py (48 variants in all) were written from the reference
implementations and the standards alone, with no access to any test vector.

Each mutant of MUTANTS turns on ONE option of the dictionary o, which injects a single implementation fault.
All the options are booleans and have the same name as the mutant.

Interface (everything in bytes):
    verify(ps, pk, msg, ctx, sig, o) -> True / False
(other scripts call this name.)

Standard library only. Not constant time and not for production.
"""
import hashlib

Q = 8380417
D = 13

#                 k  l  eta tau beta  gamma1   gamma2          omega lambda
PARAMS = {
    "ML-DSA-44": (4, 4, 2, 39, 78, 1 << 17, (Q - 1) // 88, 80, 128),
    "ML-DSA-65": (6, 5, 4, 49, 196, 1 << 19, (Q - 1) // 32, 55, 192),
    "ML-DSA-87": (8, 7, 2, 60, 120, 1 << 19, (Q - 1) // 32, 75, 256),
}


def _brv8(i):
    return int(format(i, "08b")[::-1], 2)


_ZETAS = [pow(1753, _brv8(i), Q) for i in range(256)]
_INV256 = pow(256, -1, Q)  # 8347681


def _params(ps):
    try:
        return PARAMS[ps]
    except KeyError:
        raise ValueError("unknown parameter set: %r" % (ps,))


def _H(b, n):
    return hashlib.shake_256(b).digest(n)


# --- NTT (algorithms 41 and 42) ---------------------------------------------------------------------------------
def _ntt(w):
    w = list(w)
    m = 0
    ln = 128
    while ln >= 1:
        for st in range(0, 256, 2 * ln):
            m += 1
            z = _ZETAS[m]
            for j in range(st, st + ln):
                t = z * w[j + ln] % Q
                a = w[j]
                w[j + ln] = (a - t) % Q
                w[j] = (a + t) % Q
        ln >>= 1
    return w


def _intt(w):
    w = list(w)
    m = 256
    ln = 1
    while ln < 256:
        for st in range(0, 256, 2 * ln):
            m -= 1
            z = Q - _ZETAS[m]
            for j in range(st, st + ln):
                t = w[j]
                u = w[j + ln]
                w[j] = (t + u) % Q
                w[j + ln] = (t - u) * z % Q
        ln <<= 1
    return [x * _INV256 % Q for x in w]


# --- Bit packing (algorithms 16 to 21) --------------------------------------------------------------------------
def _pack(vals, bits):
    acc = 0
    for i, v in enumerate(vals):
        acc |= v << (bits * i)
    return acc.to_bytes((bits * len(vals) + 7) // 8, "little")


def _unpack(b, bits):
    acc = int.from_bytes(b, "little")
    m = (1 << bits) - 1
    return [(acc >> (bits * i)) & m for i in range(256)]


def _unpack_hints(y, omega, k, o):
    """HintBitUnpack (algorithm 21). Returns the list of k lists of 256 bits, or None (the ⊥ of the standard)."""
    no_order = o.get("hint_unordered")
    repeats = o.get("hint_allows_repeats")
    from_third = o.get("hint_order_from_third")
    no_monotonic = o.get("hint_no_monotonicity")
    omega_exact = o.get("hint_rejects_exact_omega")
    limit = omega + 1 if o.get("hint_count_up_to_omega_plus_1") else omega
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        count = y[omega + i]
        if omega_exact:
            if count >= omega:
                return None
        elif count > limit:
            return None
        if count < index and not no_monotonic:
            return None
        first = index
        while index < count:
            if index > (first + 1 if from_third else first) and not no_order:
                prev = y[index - 1]
                cur = y[index]
                if (prev > cur) if repeats else (prev >= cur):
                    return None
            h[i][y[index]] = 1
            index += 1
    if not o.get("hint_no_zero_padding"):
        end = omega - 1 if o.get("hint_padding_skips_last") else omega
        for j in range(index, end):
            if y[j] != 0:
                return None
    return h


# --- Sampling (algorithms 29 and 30) ----------------------------------------------------------------------------
def _sample_in_ball(ct, tau):
    """SampleInBall (algorithm 29) over the whole of c~ (of length lambda/4)."""
    n = 8 + 256
    stream = hashlib.shake_256(ct).digest(n)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - tau, 256):
        while True:
            if pos >= n:
                n *= 2
                stream = hashlib.shake_256(ct).digest(n)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = Q - 1 if (signs >> (i + tau - 256)) & 1 else 1
    return c


def _rej_ntt(seed, accepts_q):
    """RejNTTPoly (algorithm 30). With accepts_q (mutant expanda_accepts_q) the comparison is "<= q"."""
    n = 840
    data = hashlib.shake_128(seed).digest(n)
    lim = Q + 1 if accepts_q else Q
    out = []
    p = 0
    while len(out) < 256:
        if p + 3 > n:
            n *= 2
            data = hashlib.shake_128(seed).digest(n)
        v = data[p] | (data[p + 1] << 8) | ((data[p + 2] & 0x7F) << 16)
        p += 3
        if v < lim:
            out.append(v % Q)
    return out


# --- Caches: A by rho and NTT(t1 * 2^d) by public key -----------------------------------------------------------
_MEM_A = {}
_MEM_T1 = {}
_MEM_LIMIT = 256


def _matrix(rho, k, l, o):
    """ExpandA (algorithm 32): A[r][s] = RejNTTPoly(rho || s || r)."""
    accepts_q = bool(o.get("expanda_accepts_q"))
    key = (rho, k, l, accepts_q)
    a = _MEM_A.get(key)
    if a is None:
        if len(_MEM_A) >= _MEM_LIMIT:
            _MEM_A.clear()
        a = [[_rej_ntt(rho + bytes([s, r]), accepts_q) for s in range(l)] for r in range(k)]
        _MEM_A[key] = a
    return a


def _t1_ntt(pk, k):
    r = _MEM_T1.get(pk)
    if r is None:
        if len(_MEM_T1) >= _MEM_LIMIT:
            _MEM_T1.clear()
        r = [_ntt([c << D for c in _unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10)]) for i in range(k)]
        _MEM_T1[pk] = r
    return r


# --- Norm of z --------------------------------------------------------------------------------------------------
def _norm_ok(z, g1, beta, o):
    """||z||_inf < gamma1 - beta, with z as signed integers in (-gamma1, gamma1]."""
    if o.get("z_beta_of_44"):
        beta = 78
    lim = g1 - beta
    variants = ("z_norm_less_or_equal", "z_norm_positive_only", "z_norm_lane7", "z_norm_no_last_poly",
                 "z_norm_no_coef0")
    if not any(o.get(v) for v in variants):
        return all(max(p) < lim and -min(p) < lim for p in z)
    polys = z[:-1] if o.get("z_norm_no_last_poly") else z
    for p in polys:
        for j, x in enumerate(p):
            if o.get("z_norm_lane7") and j % 8 == 7:
                continue
            if o.get("z_norm_no_coef0") and j == 0:
                continue
            if o.get("z_norm_positive_only"):
                if x >= lim:
                    return False
            elif o.get("z_norm_less_or_equal"):
                if abs(x) > lim:
                    return False
            elif abs(x) >= lim:
                return False
    return True


# --- UseHint with Decompose inside (algorithms 36 and 40) -------------------------------------------------------
def _use_hints(w, hp, g2, o):
    two_g2 = 2 * g2
    m = (Q - 1) // two_g2
    edge = o.get("decompose_edge")
    zero = o.get("usehint_r0_zero")
    out = []
    for r, hb in zip(w, hp):
        r0 = r % two_g2                       # r mod± 2*gamma2, in (-gamma2, gamma2]
        if r0 > g2 or (edge and r0 == g2):
            r0 -= two_g2
        if r - r0 == Q - 1:
            r1 = 0
            r0 -= 1
        else:
            r1 = (r - r0) // two_g2
        if hb:
            if r0 > 0 or (zero and r0 == 0):
                r1 = (r1 + 1) % m
            else:
                r1 = (r1 - 1) % m
        out.append(r1)
    return out


# --- Public interface -------------------------------------------------------------------------------------------
def verify(ps, pk, msg, ctx, sig, o=None):
    """ML-DSA.Verify (algorithm 3) -> True / False."""
    o = o or {}
    k, l, _eta, tau, beta, g1, g2, omega, lam = _params(ps)
    pk = bytes(pk)
    msg = bytes(msg)
    ctx = bytes(ctx)
    sig = bytes(sig)

    # Algorithm 3, line 1: |ctx| <= 255
    if o.get("ctx_as_c_string"):
        zero = ctx.find(b"\x00")
        if zero >= 0:
            ctx = ctx[:zero]           # MUTANT: the context is handled as a C string (strlen)
    if o.get("ctx_no_limit"):
        pass                           # MUTANT: not checked; the length is stored in a uint8 (len & 0xFF)
    elif o.get("ctx_255_rejected"):
        if len(ctx) >= 255:
            return False
    elif len(ctx) > 255:
        return False
    mprime = bytes([0, len(ctx) & 0xFF]) + ctx + msg

    # Type checks: lengths of pk and of the signature
    zbits = 1 + (g1 - 1).bit_length()
    lc = lam // 4
    npk = 32 + 320 * k
    nsig = lc + l * 32 * zbits + omega + k
    if o.get("pk_min_length"):
        if len(pk) < npk:
            return False
        pk = pk[:npk]
    elif len(pk) != npk:
        return False
    if o.get("sig_min_length"):
        if len(sig) < nsig:
            return False
        sig = sig[:nsig]
    elif len(sig) != nsig:
        return False

    # Algorithm 8: pkDecode and sigDecode
    rho = pk[:32]
    ctilde = sig[:lc]
    nz = 32 * zbits
    z = [[g1 - x for x in _unpack(sig[lc + nz * i:lc + nz * (i + 1)], zbits)] for i in range(l)]
    h = _unpack_hints(sig[lc + nz * l:], omega, k, o)
    if h is None:
        return False
    # The norm of z is checked here to save computation; the result is the same as checking it at the end.
    if not _norm_ok(z, g1, beta, o):
        return False

    a = _matrix(rho, k, l, o)
    t1h = _t1_ntt(pk, k)
    tr = _H(pk, 64)
    mu = _H(tr + mprime, 64)
    ch = _ntt(_sample_in_ball(ctilde, tau))
    zh = [_ntt([x % Q for x in p]) for p in z]
    bits_w1 = ((Q - 1) // (2 * g2) - 1).bit_length()
    chunks = []
    for i in range(k):
        acc = [-x * y for x, y in zip(ch, t1h[i])]
        for j in range(l):
            acc = [s + x * y for s, x, y in zip(acc, a[i][j], zh[j])]
        w = _intt([s % Q for s in acc])
        chunks.append(_pack(_use_hints(w, h[i], g2, o), bits_w1))
    ctilde2 = _H(mu + b"".join(chunks), lc)

    if o.get("ctilde_compares_32"):
        return ctilde[:32] == ctilde2[:32]
    if o.get("ctilde_last_byte_only"):
        return ctilde[-1] == ctilde2[-1]
    return ctilde == ctilde2


# --- Mutants ----------------------------------------------------------------------------------------------------
MUTANTS = [
    # Context (algorithm 3)
    ("ctx_no_limit",
     "|ctx| <= 255 is not checked and the length is stored in a uint8: a context of 256 bytes or more is "
     "accepted with the length byte truncated (len & 0xFF).",
     {"ctx_no_limit": True}),
    ("ctx_255_rejected",
     "Limit of the context off by one on the strict side: rejects |ctx| = 255, which is valid (`>=` instead of "
     "`>`).",
     {"ctx_255_rejected": True}),
    ("ctx_as_c_string",
     "The context is passed as a C string and its length is taken with strlen: it is cut at the first zero byte.",
     {"ctx_as_c_string": True}),
    # Lengths
    ("sig_min_length",
     "Length check of the signature with `<` instead of `!=`: accepts signatures with extra bytes at the end.",
     {"sig_min_length": True}),
    ("pk_min_length",
     "Length check of pk with `<` instead of `!=`: accepts pk with extra bytes; tr is computed over the part "
     "that was read (as when the key is parsed into a structure and encoded again).",
     {"pk_min_length": True}),
    # Hints (HintBitUnpack, algorithm 21)
    ("hint_unordered",
     "HintBitUnpack does not check that the indices of each polynomial are strictly increasing (malleable "
     "signature; it is one of the checks that Dilithium added for strong unforgeability).",
     {"hint_unordered": True}),
    ("hint_allows_repeats",
     "Order of the hints checked with `>` instead of `>=`: lets a repeated index in a row through.",
     {"hint_allows_repeats": True}),
    ("hint_order_from_third",
     "The order check starts one index late: the pair formed by the first and the second hint of each "
     "polynomial is not compared.",
     {"hint_order_from_third": True}),
    ("hint_no_zero_padding",
     "HintBitUnpack does not check that the unused index bytes (up to omega) are zero (malleable signature).",
     {"hint_no_zero_padding": True}),
    ("hint_padding_skips_last",
     "The loop that checks the zero padding stops one byte early (up to omega-1): the last index byte is not "
     "checked.",
     {"hint_padding_skips_last": True}),
    ("hint_count_up_to_omega_plus_1",
     "Bound of the cumulative counts off by one: allows a count of omega+1 and then reads the first count byte "
     "as an index.",
     {"hint_count_up_to_omega_plus_1": True}),
    ("hint_no_monotonicity",
     "No check that the cumulative count of each polynomial does not go below the previous one: if it does, "
     "that polynomial gets no hints instead of the signature being rejected.",
     {"hint_no_monotonicity": True}),
    ("hint_rejects_exact_omega",
     "Bound of the counts with `>=` instead of `>`: rejects valid signatures with exactly omega hints. FAILS "
     "WITH HONEST INPUTS when the signature reaches exactly omega hints: in 300 honest signatures per parameter "
     "set it happened once in ML-DSA-44 and once in ML-DSA-65 (of the order of 0.2 to 0.4 %).",
     {"hint_rejects_exact_omega": True}),
    # Norm of z
    ("z_norm_less_or_equal",
     "Norm of z with `<=` instead of `<`: accepts coefficients of absolute value exactly gamma1-beta.",
     {"z_norm_less_or_equal": True}),
    ("z_norm_positive_only",
     "The norm is compared signed, without the absolute value: only rejects z >= gamma1-beta; large negative "
     "values pass.",
     {"z_norm_positive_only": True}),
    ("z_norm_lane7",
     "Vectorised norm with 8 lanes of 32 bits: the final mask ignores lane 7 (coefficients 7, 15, ...).",
     {"z_norm_lane7": True}),
    ("z_norm_no_last_poly",
     "The loop of the norm goes over l-1 polynomials: the last polynomial of z is not checked.",
     {"z_norm_no_last_poly": True}),
    ("z_norm_no_coef0",
     "The loop of the norm starts at 1: coefficient 0 of each polynomial of z is not checked.",
     {"z_norm_no_coef0": True}),
    ("z_beta_of_44",
     "Copied table of constants: beta = 78 (that of ML-DSA-44) in every parameter set. In ML-DSA-65 and 87 the "
     "bound on z becomes looser; in ML-DSA-44 nothing changes.",
     {"z_beta_of_44": True}),
    # Rounding
    ("usehint_r0_zero",
     "UseHint with `r0 >= 0` instead of `r0 > 0`: with hint 1 and r0 = 0 it adds instead of subtracting. "
     "Honest signatures never set a hint where r0 = 0.",
     {"usehint_r0_zero": True}),
    ("decompose_edge",
     "Decompose with r0 in [-gamma2, gamma2) instead of (-gamma2, gamma2] (mod± with the boundary the wrong way "
     "round). FAILS WITH HONEST INPUTS if some coefficient of w' falls exactly on the boundary: of the order of "
     "0.3 to 0.5 % of the signatures by the count (256k coefficients over 2*gamma2 residues); in 900 honest "
     "signatures it failed once.",
     {"decompose_edge": True}),
    # Sampling of A
    ("expanda_accepts_q",
     "RejNTTPoly accepts the candidate equal to q (`<= q` instead of `< q`). FAILS WITH HONEST INPUTS when the "
     "stream of some entry of A contains that value: around 0.05 %, 0.09 % and 0.17 % of the keys of "
     "ML-DSA-44, 65 and 87.",
     {"expanda_accepts_q": True}),
    # Final comparison
    ("ctilde_compares_32",
     "The final comparison of c~ looks at 32 bytes (in round-3 Dilithium c~ was 32 bytes in every parameter "
     "set); in ML-DSA-65 and 87 the tail of c~ is not compared.",
     {"ctilde_compares_32": True}),
    ("ctilde_last_byte_only",
     "Constant-time comparison of c~ with `d = a[i]^b[i]` instead of `d |= ...`: only the last byte counts.",
     {"ctilde_last_byte_only": True}),
]
