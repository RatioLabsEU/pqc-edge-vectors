# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Witnesses of the blind mutants.

For each mutant, ONE input is made here (it does not come from any collection of vectors) on which:
  - the clean version (o = {}) gives the same as the reference (mlkem_ref / mldsa_ref), and
  - the mutant gives something else.
That shows that no mutant is equivalent to the standard: every one of them can be killed by some vector.

Used by selftest.py. It receives the modules already loaded (references and blind mutants).

The labels hashed with _b() and the byte strings used as messages and contexts are inputs: the results in
selftest.txt are the ones for the values written here.
"""
import hashlib


def _b(label, n):
    return hashlib.shake_256(label.encode()).digest(n)


# =================================================================================================================
# ML-KEM
# =================================================================================================================
def witnesses_mlkem(rk, ck):
    ps = "ML-KEM-768"
    k, _, _, du, dv = ck.PARAMS[ps]
    Q = rk.Q
    n1 = 32 * du * k
    nc = 32 * (du * k + dv)
    d, z, m = _b("witness-d", 32), _b("witness-z", 32), _b("witness-m", 32)
    ek, dk = rk.keygen_internal(ps, d, z)
    K, c = rk.encaps_internal(ps, ek, m)

    def ref_enc(ek_, m_):
        if len(m_) != 32 or not rk.check_ek(ps, ek_):
            return None
        return rk.encaps_internal(ps, ek_, m_)

    def ref_dec(dk_, c_):
        if len(c_) != nc or not rk.check_dk(ps, dk_):
            return None
        return rk.decaps_internal(ps, dk_, c_)

    def with_coef(data, offset, poly, j, value):
        b = bytearray(data)
        chunk = bytearray(b[offset + 384 * poly:offset + 384 * (poly + 1)])
        rk.set_coeff(chunk, j, value)
        b[offset + 384 * poly:offset + 384 * (poly + 1)] = chunk
        return bytes(b)

    def flip(data, i, bit):
        b = bytearray(data)
        b[i] ^= 1 << bit
        return bytes(b)

    # Candidates: calls (function, arguments) for each mutant
    cand = {}
    cand["ek_min_length"] = [("encaps", (ek + b"\x00", m))]
    cand["ek_no_modulus_check"] = [("encaps", (with_coef(ek, 0, 1, 100, Q + 7), m))]
    cand["ek_modulus_poly0_only"] = [("encaps", (with_coef(ek, 0, 1, 7, 4000), m))]
    cand["ek_modulus_accepts_q"] = [("encaps", (with_coef(ek, 0, 0, 2, Q), m))]
    cand["ek_modulus_even_only"] = [("encaps", (with_coef(ek, 0, 0, 3, 3500), m))]
    cand["ek_modulus_lane15"] = [("encaps", (with_coef(ek, 0, 0, 31, 3500), m))]
    cand["ek_modulus_no_coef0"] = [("encaps", (with_coef(ek, 0, 0, 0, 3500), m))]
    cand["c_min_length"] = [("decaps", (dk, c + b"\x00"))]
    cand["dk_min_length"] = [("decaps", (dk + b"\x00", c))]
    cand["dk_no_hash_check"] = [("decaps", (flip(dk, 768 * k + 32, 0), c))]
    cand["dk_hash_8_bytes"] = [("decaps", (flip(dk, 768 * k + 63, 0), c))]

    # s_hat with a 12-bit integer >= q (which the standard reduces)
    j = next(j for j in range(256) if rk.get_coeff(dk[:384], j) < 4096 - Q)
    dk_s = with_coef(dk, 0, 0, j, rk.get_coeff(dk[:384], j) + Q)
    cand["dk_strict_s"] = [("decaps", (dk_s, c))]

    # ek inside dk with an integer >= q, and h recomputed so that it passes the hash check
    j = next(j for j in range(256) if rk.get_coeff(ek[:384], j) < 4096 - Q)
    ek2 = with_coef(ek, 0, 0, j, rk.get_coeff(ek[:384], j) + Q)
    dk_e = dk[:384 * k] + ek2 + rk.H(ek2) + dk[768 * k + 64:]
    cand["dk_strict_ek"] = [("decaps", (dk_e, c))]

    # Modified ciphertexts: they serve for the FO transform and for implicit rejection
    positions = [0, 1, 16, 17, 31, n1 - 1, n1, n1 + 1, n1 + 16, nc - 2, nc - 1]
    modified = [("decaps", (dk, flip(c, i, bit))) for i in positions for bit in range(8)]
    random_c = ("decaps", (dk, _b("witness-c-random", nc)))
    for name in ("fo_c1_only", "fo_no_last_byte", "fo_last_byte_only", "fo_half_word"):
        cand[name] = modified
    for name in ("explicit_rejection", "kyber_style_rejection", "rejection_reads_h"):
        cand[name] = [random_c] + modified

    # Keys dk made so that a coefficient of w falls exactly on a threshold of Compress_1
    bits_m = [(x >> b) & 1 for x in m for b in range(8)]
    threshold = []
    for i in range(256):
        if bits_m[i] == 0:
            dk_u = _dk_with_w(rk, ps, dk, c, i, 832)
            if dk_u is not None:
                threshold.append(("decaps", (dk_u, c)))
        if len(threshold) >= 4:
            break
    cand["message_threshold_832"] = threshold
    cand["decompress_truncating"] = threshold
    lane = []
    for i in range(15, 256, 16):
        if bits_m[i] == 0:
            dk_u = _dk_with_w(rk, ps, dk, c, i, 2497)
            if dk_u is not None:
                lane.append(("decaps", (dk_u, c)))
        if len(lane) >= 4:
            break
    cand["message_threshold_lane"] = lane

    # Seeds d whose matrix A needs more than 3 blocks of SHAKE128 in some polynomial
    cand["sample_ntt_3_blocks"] = [("keygen", (_b("witness-d-%d" % i, 32), z)) for i in range(400)]

    results = {}
    for name, _desc, options in ck.MUTANTS:
        found = None
        for func, args in cand.get(name, []):
            if func == "encaps":
                ref = ref_enc(*args)
            elif func == "decaps":
                ref = ref_dec(*args)
            else:
                ref = rk.keygen_internal(ps, *args)
            clean = getattr(ck, func)(ps, *args, {})
            if clean != ref:
                results[name] = (False, "the clean version does NOT match the reference")
                break
            if getattr(ck, func)(ps, *args, options) != clean:
                found = func
                break
        if name not in results:
            results[name] = (found is not None, found or "no witness")
    return results


def _dk_with_w(rk, ps, dk, c, index, target):
    """Changes s_hat[0] of dk so that, when c is decrypted, coefficient `index` of w is exactly `target` and the
    rest stays the same. ek, h and z do not change, so dk still passes the checks of 7.3."""
    Q = rk.Q
    p = rk.PARAMS[ps]
    k, du, dv = p["k"], p["du"], p["dv"]
    c1, c2 = c[:32 * du * k], c[32 * du * k:]
    u = [[rk.decompress(du, x) for x in rk.byte_decode(du, c1[32 * du * i:32 * du * (i + 1)])] for i in range(k)]
    v = [rk.decompress(dv, x) for x in rk.byte_decode(dv, c2)]
    s_hat = [rk.byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(k)]
    acc = [0] * 256
    for j in range(k):
        acc = rk._add(acc, rk.multiply_ntts(s_hat[j], rk.ntt(u[j])))
    w = rk._sub(v, rk.ntt_inv(acc))
    t = (w[index] - target) % Q
    goal = [0] * 256
    goal[index] = t
    goal_hat = rk.ntt(goal)
    u0 = rk.ntt(u[0])
    delta = []
    for i in range(128):
        a0, a1, g = u0[2 * i], u0[2 * i + 1], rk.GAMMAS[i]
        det = (a0 * a0 - g * a1 * a1) % Q
        if det == 0:
            return None
        inv = pow(det, -1, Q)
        i0, i1 = a0 * inv % Q, (-a1) * inv % Q
        b0, b1 = goal_hat[2 * i], goal_hat[2 * i + 1]
        delta += [(b0 * i0 + b1 * i1 * g) % Q, (b0 * i1 + b1 * i0) % Q]
    s0 = [(x + y) % Q for x, y in zip(s_hat[0], delta)]
    return rk.byte_encode(12, s0) + dk[384:]


# =================================================================================================================
# ML-DSA
# =================================================================================================================
def witnesses_mldsa(rd, cd):
    Q = rd.Q

    def mprime(ctx, msg):
        return bytes([0, len(ctx) & 0xFF]) + ctx + msg

    def z_small(ps, label):
        M = rd.MLDSA(ps)
        stream = _b(label, 2 * 256 * M.l)
        return [[int.from_bytes(stream[2 * (256 * i + j):2 * (256 * i + j) + 2], "little") % 2001 - 1000
                 for j in range(256)] for i in range(M.l)]

    def no_hints(M):
        return [[0] * 256 for _ in range(M.k)]

    def sign(ps, rho, mp, z, h, raw_hints=None):
        """A "valid" signature under a pk with t1 = 0: w' = A z does not depend on c, so it is enough to compute c~
        at the end."""
        M = rd.MLDSA(ps)
        pk = rho + bytes(320 * M.k)
        mu = rd.H(rd.H(pk, 64) + mp, 64)
        a_hat = rd.expand_a(rho, M.k, M.l)
        w = [rd.intt(p) for p in rd.mat_vec(a_hat, [rd.ntt([x % Q for x in p]) for p in z])]
        w1 = [[rd.use_hint(hb, x, M.gamma2) for hb, x in zip(hp, p)] for hp, p in zip(h, w)]
        ct = rd.H(mu + M.w1_encode(w1), M.lam // 4)
        zc = b"".join(rd.bit_pack([x % Q for x in p], M.gamma1 - 1, M.gamma1) for p in z)
        hc = raw_hints if raw_hints is not None else rd.hint_bit_pack(h, M.omega, M.k)
        return pk, ct + zc + hc

    def make_case(ps, pk, msg, ctx, sig):
        return (ps, pk, msg, ctx, sig)

    cand = {}
    ps = "ML-DSA-44"
    M = rd.MLDSA(ps)
    rho = _b("witness-rho", 32)
    msg = b"witness message"
    z0 = z_small(ps, "witness-z")
    h0 = no_hints(M)

    ctx = b"A" * 256
    pk, sig = sign(ps, rho, mprime(ctx, msg), z0, h0)
    cand["ctx_no_limit"] = [make_case(ps, pk, msg, ctx, sig)]
    ctx = b"B" * 255
    pk, sig = sign(ps, rho, mprime(ctx, msg), z0, h0)
    cand["ctx_255_rejected"] = [make_case(ps, pk, msg, ctx, sig)]
    ctx = b"ab\x00cd"
    pk, sig = sign(ps, rho, mprime(ctx, msg), z0, h0)
    cand["ctx_as_c_string"] = [make_case(ps, pk, msg, ctx, sig)]

    pk, sig = sign(ps, rho, mprime(b"", msg), z0, h0)
    cand["sig_min_length"] = [make_case(ps, pk, msg, b"", sig + b"\x00")]
    cand["pk_min_length"] = [make_case(ps, pk + b"\x00", msg, b"", sig)]
    ct_bad_first = bytes([sig[0] ^ 1]) + sig[1:]
    cand["ctilde_last_byte_only"] = [make_case(ps, pk, msg, b"", ct_bad_first)]

    def raw_hints(indices_in_order, counts, extra=None):
        y = bytearray(M.omega + M.k)
        pos = 0
        for idx in indices_in_order:
            y[pos] = idx
            pos += 1
        for i, count in enumerate(counts):
            y[M.omega + i] = count
        for p, v in (extra or {}).items():
            y[p] = v
        return bytes(y)

    def with_hints(poly_indices):
        h = no_hints(M)
        for i, idxs in poly_indices.items():
            for j in idxs:
                h[i][j] = 1
        return h

    def hint(name, h, y):
        pk_, sig_ = sign(ps, rho, mprime(b"", msg), z0, h, y)
        cand[name] = [make_case(ps, pk_, msg, b"", sig_)]

    hint("hint_unordered", with_hints({0: [4, 9]}), raw_hints([9, 4], [2] * M.k))
    hint("hint_allows_repeats", with_hints({0: [5]}), raw_hints([5, 5], [2] * M.k))
    hint("hint_order_from_third", with_hints({0: [3, 7]}), raw_hints([7, 3], [2] * M.k))
    hint("hint_no_zero_padding", with_hints({0: [3]}), raw_hints([3], [1] * M.k, {5: 7}))
    hint("hint_padding_skips_last", with_hints({0: [3]}), raw_hints([3], [1] * M.k, {M.omega - 1: 1}))
    half = M.omega // 2
    hint("hint_count_up_to_omega_plus_1",
          with_hints({0: list(range(100, 100 + half)), M.k - 1: list(range(0, half + 1))}),
          raw_hints(list(range(100, 100 + half)) + list(range(0, M.omega - half)),
                 [half] * (M.k - 1) + [M.omega + 1]))
    hint("hint_no_monotonicity", with_hints({0: [3, 8]}), raw_hints([3, 8], [2, 1] + [2] * (M.k - 2)))
    hint("hint_rejects_exact_omega", with_hints({0: list(range(M.omega))}), None)

    g1, beta = M.gamma1, M.beta

    def with_z(changes, ps_=ps, rho_=rho):
        M_ = rd.MLDSA(ps_)
        z = z_small(ps_, "witness-z-" + ps_)
        for (i, j), v in changes.items():
            z[i][j] = v
        pk_, sig_ = sign(ps_, rho_, mprime(b"", msg), z, no_hints(M_))
        return [make_case(ps_, pk_, msg, b"", sig_)]

    cand["z_norm_less_or_equal"] = with_z({(0, 5): g1 - beta})
    cand["z_norm_positive_only"] = with_z({(0, 5): -(g1 - beta) - 10})
    cand["z_norm_lane7"] = with_z({(1, 7): g1 - 1})
    cand["z_norm_no_last_poly"] = with_z({(M.l - 1, 3): g1 - 1})
    cand["z_norm_no_coef0"] = with_z({(2, 0): -(g1 - 1)})
    M65 = rd.MLDSA("ML-DSA-65")
    cand["z_beta_of_44"] = with_z({(0, 0): M65.gamma1 - 100}, "ML-DSA-65")

    # c~ of 48 bytes with the tail changed (ML-DSA-65)
    pk65, sig65 = sign("ML-DSA-65", rho, mprime(b"", msg), z_small("ML-DSA-65", "z65"), no_hints(M65))
    lc = M65.lam // 4
    cand["ctilde_compares_32"] = [make_case("ML-DSA-65", pk65, msg, b"",
                                      sig65[:lc - 1] + bytes([sig65[lc - 1] ^ 1]) + sig65[lc:])]

    # A coefficient of w' with r0 = 0 (for UseHint) or with r0 = gamma2 (boundary of Decompose)
    def z_with_remainder(remainder):
        a_hat = rd.expand_a(rho, M.k, M.l)
        z = z_small(ps, "witness-z-remainder")
        w = [rd.intt(p) for p in rd.mat_vec(a_hat, [rd.ntt([x % Q for x in p]) for p in z])]
        col = [rd.intt(a_hat[i][0]) for i in range(M.k)]
        two_g2 = 2 * M.gamma2
        margin = g1 - beta - 1 - abs(z[0][0])
        for i in range(M.k):
            for j in range(256):
                a = col[i][j]
                if a == 0:
                    continue
                inv = pow(a, -1, Q)
                for n in range((Q - 1) // two_g2):
                    t = (n * two_g2 + remainder - w[i][j]) * inv % Q
                    if t > Q // 2:
                        t -= Q
                    if abs(t) < margin:
                        z[0][0] += t
                        return z, i, j
        return None

    r = z_with_remainder(0)
    if r:
        z, i, j = r
        h = no_hints(M)
        h[i][j] = 1
        pk_, sig_ = sign(ps, rho, mprime(b"", msg), z, h)
        cand["usehint_r0_zero"] = [make_case(ps, pk_, msg, b"", sig_)]
    r = z_with_remainder(M.gamma2)
    if r:
        z, i, j = r
        pk_, sig_ = sign(ps, rho, mprime(b"", msg), z, no_hints(M))
        cand["decompose_edge"] = [make_case(ps, pk_, msg, b"", sig_)]

    # A rho whose matrix A has the candidate q within what is consumed
    def has_q(seed):
        data = hashlib.shake_128(seed).digest(840)
        for pattern in (b"\x01\xe0\x7f", b"\x01\xe0\xff"):
            p = data.find(pattern)
            while p >= 0:
                if p % 3 == 0:
                    return True
                p = data.find(pattern, p + 1)
        return False

    for n in range(200000):
        rho_q = _b("witness-rho-q-%d" % n, 32)
        if any(has_q(rho_q + bytes([s, rr])) for rr in range(M.k) for s in range(M.l)):
            if cd._matrix(rho_q, M.k, M.l, {}) != cd._matrix(rho_q, M.k, M.l, {"expanda_accepts_q": True}):
                pk_, sig_ = sign(ps, rho_q, mprime(b"", msg), z0, h0)
                cand["expanda_accepts_q"] = [make_case(ps, pk_, msg, b"", sig_)]
                break

    results = {}
    for name, _desc, options in cd.MUTANTS:
        found = None
        for ps_, pk_, msg_, ctx_, sig_ in cand.get(name, []):
            ref = rd.MLDSA(ps_).verify(pk_, msg_, sig_, ctx_)
            clean = cd.verify(ps_, pk_, msg_, ctx_, sig_, {})
            if clean != ref:
                results[name] = (False, "the clean version does NOT match the reference")
                break
            mut = cd.verify(ps_, pk_, msg_, ctx_, sig_, options)
            if mut != clean:
                found = "clean %s, mutant %s" % (clean, mut)
                break
        if name not in results:
            results[name] = (found is not None, found or "no witness")
    return results
