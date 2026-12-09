#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Quality of the vectors · injected faults in ML-KEM (FIPS 203).

Same method as mutants_mldsa.py: start from our own reference (generators/mlkem_ref.py, which reproduces Wycheproof
byte for byte; see generators/selftest_mlkem.py) and inject ONE fault at a time into it (a "mutant"). Each mutant
processes every vector of every collection with the operation that the schema of the file asks for:
  mlkem_encaps_test_schema               encapsulation with a given m and the checks of 7.2 (length and modulus of ek)
  mlkem_semi_expanded_decaps_test_schema decapsulation with the expanded key and the checks of 7.3
                                         (length of c, length of dk, hash H(ek)) and implicit rejection
  mlkem_test_schema                      key generation from the seed d‖z and decapsulation (length of seed and of c)
  mlkem_keygen_seed_test_schema          key generation from the seed

Collections: W = Wycheproof (the four files of each parameter set), E3 = ours, sparse modulus,
E2c = ours, hash of the expanded key and implicit rejection; E11 and E12 = ours, rounding of the message (when present).
For each mutant and collection these are counted separately:
  FP  accepts an invalid vector (security failure)
  FN  rejects a valid vector or gives another result (another K, c, ek or dk)
  ERR the mutant breaks on that input (not counted as a detection: reported apart)
Reading past the end of a buffer is treated as an error (ERR), not as reading garbage: that is what Go, Rust or C with
memory checking would do. That is why an unchecked length is only exposed by LONG inputs.

Usage:  mutants_mlkem.py <vectors/> <Wycheproof testvectors_v1> [processes]
        ROUND=real: only the real defects with a public source (list REAL below), with the analysis by vector class.
Standard library only. No third-party library is touched: the faults are injected into our own reference.
"""
import hashlib
import json
import multiprocessing
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "generators"))
import mlkem_ref as R

Q, N = R.Q, R.N


# ----------------------------------------------------------------------------------------------------------------
# Implementation with injection points. With no options it is exactly FIPS 203 (algorithms 5 to 18 and section 7).
# ----------------------------------------------------------------------------------------------------------------
def cut(b, i, j):
    """b[i:j] without leaving the buffer: reading past the end is an error (no padding, no truncation)."""
    if j > len(b):
        raise IndexError("read past the end of the buffer (%d > %d)" % (j, len(b)))
    return b[i:j]


def byte_encode(d, f):
    """ByteEncode_d (algorithm 5), packing with OR and shifts as a real implementation does. If every value fits in d
    bits it is exactly the standard; if one equals 2^d, its extra bit lands in the next coefficient."""
    acc = 0
    for i, a in enumerate(f):
        acc |= a << (d * i)
    return (acc & ((1 << (8 * 32 * d)) - 1)).to_bytes(32 * d, "little")


def byte_decode(d, b, o, reduce=True):
    """ByteDecode_d (algorithm 6). With d = 12 the standard reduces modulo q."""
    if len(b) != 32 * d:
        raise IndexError("ByteDecode_%d with %d bytes" % (d, len(b)))
    v = int.from_bytes(b, "little")
    m = (1 << d) - 1
    f = [(v >> (d * i)) & m for i in range(N)]
    if d == 12 and reduce and not o.get("dec_no_reduce"):
        f = [a % Q for a in f]
    return f


def compress(d, x, what, o):
    """Compress_d (4.7). what: 'u' = c1 (du), 'v' = c2 (dv), 'm' = message (d = 1, when decrypting)."""
    if what == "m" and o.get("tomsg_x86") and x in (833, 2496):
        return 0                        # constant -831 instead of -832 (wolfSSL PR 11472, AVX2 and AVX-512)
    if what == "m" and o.get("tomsg_neon") and 833 <= x <= 882:
        return 0                        # lower bound 0x0373 instead of 0x0341 (wolfSSL PR 11472, NEON)
    if what == "m" and o.get("tomsg_sodium") and x == 2497:
        return 1                        # q/2 = 1664 with the multiplier that rounds down (libsodium 1.0.22)
    a = x << d
    if what in o.get("cmp_trunc", ""):
        y = a // Q
    elif what in o.get("cmp_plus1", ""):
        y = (a + Q // 2 + 1) // Q
    elif what in o.get("cmp_minus1", ""):
        y = (a + Q // 2 - 1) // Q
    else:
        y = (a + Q // 2) // Q
    return y if what in o.get("cmp_no_mod", "") else y % (1 << d)


def decompress(d, y, what, o):
    """Decompress_d (4.8). what: 'u' and 'v' when decrypting, 'm' = message when encrypting."""
    a = y * Q
    half = 1 << (d - 1)
    if what in o.get("dcmp_trunc", ""):
        return a >> d
    if what in o.get("dcmp_plus1", ""):
        return (a + half + 1) >> d
    if what in o.get("dcmp_minus1", ""):
        return (a + half - 1) >> d
    return (a + half) >> d


def sample_ntt(seed34, less_equal):
    """SampleNTT (algorithm 7). less_equal: the mutant that accepts d = q."""
    stream = hashlib.shake_128(seed34).digest(3 * 1024)
    a, p = [], 0
    while len(a) < N:
        c0, c1, c2 = stream[p], stream[p + 1], stream[p + 2]
        p += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < Q or (less_equal and d1 == Q):
            a.append(d1)
        if (d2 < Q or (less_equal and d2 == Q)) and len(a) < N:
            a.append(d2)
    return a


# Caches of pure functions (the same seed repeats from one mutant to the next). Cleared so they do not grow unbounded.
_MATRICES = {}
_CBD = {}


def matrix(rho, k, o):
    """A[i][j] = SampleNTT(rho‖j‖i) (algorithms 13 and 14)."""
    le = bool(o.get("samplentt_le"))
    key = (rho, k, le)
    a = _MATRICES.get(key)
    if a is None:
        if len(_MATRICES) > 600:
            _MATRICES.clear()
        a = _MATRICES[key] = [[sample_ntt(rho + bytes([j, i]), le) for j in range(k)] for i in range(k)]
    if o.get("matrix_ij"):
        a = [[a[j][i] for j in range(k)] for i in range(k)]
    return a


def cbd(eta, seed, n):
    """SamplePolyCBD_eta(PRF_eta(seed, n)) (algorithm 8)."""
    key = (eta, seed, n)
    f = _CBD.get(key)
    if f is None:
        if len(_CBD) > 8000:
            _CBD.clear()
        f = _CBD[key] = R.sample_poly_cbd(eta, R.PRF(eta, seed, n))
    return f


def kpke_encrypt(ps, ek, m, r, o):
    """K-PKE.Encrypt (algorithm 14)."""
    p = R.PARAMS[ps]
    k, du, dv = p["k"], p["du"], p["dv"]
    t_hat = [byte_decode(12, cut(ek, 384 * i, 384 * (i + 1)), o) for i in range(k)]
    rho = cut(ek, 384 * k, 384 * k + 32)
    a_hat = matrix(rho, k, o)
    eta_e = p["eta1"] if o.get("eta1_in_e") else p["eta2"]
    y = [cbd(p["eta1"], r, n) for n in range(k)]
    e1 = [cbd(eta_e, r, k + n) for n in range(k)]
    e2 = cbd(eta_e, r, 2 * k)
    y_hat = [R.ntt(x) for x in y]
    u = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = R._add(acc, R.multiply_ntts(a_hat[j][i], y_hat[j]))
        u.append(R._add(R.ntt_inv(acc), e1[i]))
    mu = [decompress(1, b, "m", o) for b in byte_decode(1, m, o)]
    acc = [0] * N
    for j in range(k):
        acc = R._add(acc, R.multiply_ntts(t_hat[j], y_hat[j]))
    v = R._add(R._add(R.ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode(du, [compress(du, x, "u", o) for x in pol]) for pol in u)
    c2 = byte_encode(dv, [compress(dv, x, "v", o) for x in v])
    return c1 + c2


def kpke_decrypt(ps, dk_pke, c, o):
    """K-PKE.Decrypt (algorithm 15)."""
    p = R.PARAMS[ps]
    k, du, dv = p["k"], p["du"], p["dv"]
    l1 = 32 * du * k
    u = [[decompress(du, x, "u", o) for x in byte_decode(du, cut(c, 32 * du * i, 32 * du * (i + 1)), o)]
         for i in range(k)]
    fv = byte_decode(dv, cut(c, l1, l1 + 32 * dv), o)
    v = [decompress(dv, x, "v", o) for x in fv]
    if o.get("dcmp5_wolf") and dv == 5:
        # Mask 0x00fb instead of 0x00f8 in lane 7 of each group of 8 (wolfSSL PR 10430): the 5-bit field sits 3 bits
        # to the left and picks up bits 2 and 3 of coefficient 6, which share its byte.
        for j in range(7, N, 8):
            e = (fv[j - 1] >> 2) & 3
            v[j] = ((((fv[j] << 3) | e) * Q) + 128) >> 8
    s_hat = [byte_decode(12, cut(dk_pke, 384 * i, 384 * (i + 1)), o) for i in range(k)]
    acc = [0] * N
    for j in range(k):
        acc = R._add(acc, R.multiply_ntts(s_hat[j], R.ntt(u[j])))
    w = R._sub(v, R.ntt_inv(acc))
    return byte_encode(1, [compress(1, x, "m", o) for x in w])


def length_ok(n, expected_len, what, o):
    """Type (length) check of 7.2 and 7.3; also the one of the seed d‖z."""
    if what in o.get("no_length_check", ()):
        return True
    if what in o.get("min_length", ()):
        return n >= expected_len
    return n == expected_len


MOD_PER_COEFFICIENT = ("mod_skip_last_poly", "mod_skip_first_poly", "mod_skip_head", "mod_skip_tail",
                       "mod_skip_lane8", "mod_skip_lane16", "mod_skip_odd", "mod_skip_even", "mod_skip_pos",
                       "mod_skip_reg", "mod_gt", "mod_high_nibble", "mod_bytewise")


def bad_coef(a, o):
    if o.get("mod_gt"):
        return a > Q
    if o.get("mod_high_nibble"):
        return a >= 0xE00
    if o.get("mod_bytewise"):
        return (a >> 8) >= (Q >> 8) and (a & 0xFF) >= (Q & 0xFF)
    return a >= Q


def skip(i, j, k, o):
    if "mod_skip_head" in o and j < o["mod_skip_head"]:
        return True
    if "mod_skip_tail" in o and j >= N - o["mod_skip_tail"]:
        return True
    if "mod_skip_lane8" in o and j % 8 == o["mod_skip_lane8"]:
        return True
    if "mod_skip_lane16" in o and j % 16 == o["mod_skip_lane16"]:
        return True
    if o.get("mod_skip_odd") and j % 2 == 1:
        return True
    if o.get("mod_skip_even") and j % 2 == 0:
        return True
    if "mod_skip_reg" in o and j // 16 == o["mod_skip_reg"]:
        return True
    if "mod_skip_pos" in o and (o["mod_skip_pos"][0] % k, o["mod_skip_pos"][1]) == (i, j):
        return True
    return False


def modulus_ok(ps, ek, o):
    """Modulus check of 7.2: ByteEncode12(ByteDecode12(ek[384i:384(i+1)])) == ek[384i:384(i+1)]."""
    k = R.PARAMS[ps]["k"]
    if o.get("mod_off"):
        return True
    if o.get("mod_with_rho"):
        v = int.from_bytes(ek, "little")
        return all(((v >> (12 * i)) & 0xFFF) < Q for i in range(len(ek) * 8 // 12))
    if not any(x in o for x in MOD_PER_COEFFICIENT):
        # the standard, to the letter (with dec_no_reduce the round trip always matches: an empty check)
        return all(byte_encode(12, byte_decode(12, cut(ek, 384 * i, 384 * (i + 1)), o)) == cut(ek, 384 * i, 384 * (i + 1))
                   for i in range(k))
    # the same, coefficient by coefficient (equivalent to the above: the round trip matches if and only if all < q)
    for i in range(k):
        if o.get("mod_skip_last_poly") and i == k - 1:
            continue
        if o.get("mod_skip_first_poly") and i == 0:
            continue
        f = byte_decode(12, cut(ek, 384 * i, 384 * (i + 1)), o, reduce=False)
        for j, a in enumerate(f):
            if not skip(i, j, k, o) and bad_coef(a, o):
                return False
    return True


def strcmp_equal(a, b):
    """Equality with the semantics of strcmp: stops at the first common zero byte."""
    for x, y in zip(a, b):
        if x != y:
            return False
        if x == 0:
            return True
    return len(a) == len(b)


def hash_ok(ek, h, o):
    """Hash check of 7.3: H(dk[384k:768k+32]) == dk[768k+32:768k+64]."""
    if o.get("hash_off"):
        return True
    calc = R.H(ek)
    if "hash_prefix" in o:
        n = o["hash_prefix"]
        return calc[:n] == h[:n]
    if "hash_suffix" in o:
        n = o["hash_suffix"]
        return calc[-n:] == h[-n:]
    if o.get("hash_strcmp"):
        return strcmp_equal(calc, h)
    return calc == h


CMP_OPTIONS = ("cmp_strcmp", "cmp_prefix", "cmp_skip_last_c1", "cmp_skip_last_c2", "cmp_no_c1", "cmp_no_c2",
                "cmp_skip_last_u", "cmp_avx2_1536", "cmp_len8")


def reencryption_equal(ps, c, c2, o):
    """c == c' of algorithm 18 (line 9)."""
    if not any(x in o for x in CMP_OPTIONS):
        return c == c2
    if o.get("cmp_strcmp"):
        return strcmp_equal(c, c2)
    if o.get("cmp_len8"):
        # the length difference enters the result, but "& 0xff" keeps only its low byte; then byte by byte up to the
        # expected length (reading past the end of c, IndexError = ERR)
        if (len(c) ^ len(c2)) & 0xFF:
            return False
        return all(c[i] == c2[i] for i in range(len(c2)))
    p = R.PARAMS[ps]
    l1, l = 32 * p["du"] * p["k"], len(c2)
    idx = range(l)                      # memcmp with the length of the ciphertext
    if o.get("cmp_avx2_1536") and l == 1568:
        idx = range(1536)               # mlkem_cmp_avx2 unrolled up to 48 blocks of 32 (CVE-2026-10097)
    if "cmp_prefix" in o:
        idx = range(o["cmp_prefix"])
    if o.get("cmp_no_c2"):
        idx = range(l1)
    if o.get("cmp_no_c1"):
        idx = range(l1, l)
    excluded = set()
    if o.get("cmp_skip_last_c1"):
        excluded.add(l1 - 1)
    if o.get("cmp_skip_last_c2"):
        excluded.add(l - 1)
    if o.get("cmp_skip_last_u"):
        excluded |= set(range(l1 - 32 * p["du"], l1))
    return all(c[i] == c2[i] for i in idx if i not in excluded)


def g_(b, o):
    """G (SHA3-512). sha3_wrong: effect model of a SHA-3 that gives another result (not the exact mechanism)."""
    a, b2 = R.G(b)
    if o.get("sha3_wrong"):
        a = bytes([a[0] ^ 1]) + a[1:]
    return a, b2


def keygen(ps, seed, o):
    """ML-KEM.KeyGen_internal (algorithms 16 and 13) from d‖z. Returns (dk_PKE, ek, H(ek), z) or None."""
    p = R.PARAMS[ps]
    k, eta1 = p["k"], p["eta1"]
    if not length_ok(len(seed), 64, "seed", o):
        return None
    d, z = cut(seed, 0, 32), cut(seed, 32, 64)
    rho, sigma = g_(d if o.get("g_no_k") else d + bytes([k]), o)
    a_hat = matrix(rho, k, o)
    s_hat = [R.ntt(cbd(eta1, sigma, n)) for n in range(k)]
    e_hat = [R.ntt(cbd(eta1, sigma, k + n)) for n in range(k)]
    t_hat = []
    for i in range(k):
        acc = e_hat[i]
        for j in range(k):
            acc = R._add(acc, R.multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)
    ek = b"".join(byte_encode(12, x) for x in t_hat) + rho
    dk_pke = b"".join(byte_encode(12, x) for x in s_hat)
    return dk_pke, ek, R.H(ek), z


def encaps(ps, ek, m, o):
    """ML-KEM.Encaps with a given m: checks of 7.2 and algorithm 17. Returns (K, c) or None."""
    k = R.PARAMS[ps]["k"]
    if not length_ok(len(ek), 384 * k + 32, "ek", o):
        return None
    if not modulus_ok(ps, ek, o):
        return None
    if o.get("kyber_r3"):
        m = R.H(m)
    K, r = g_(m + R.H(ek), o)
    c = kpke_encrypt(ps, ek, m, r, o)
    if o.get("kyber_r3"):
        K = R.J(K + R.H(c))
    return K, c


def decaps_internal(ps, dk_pke, ek, h, z, c, o):
    """ML-KEM.Decaps_internal (algorithm 18). Returns K (None if the mutant rejects explicitly)."""
    m2 = kpke_decrypt(ps, dk_pke, c, o)
    K2, r2 = g_(m2 + h, o)
    c2 = kpke_encrypt(ps, ek, m2, r2, o)
    if reencryption_equal(ps, c, c2, o):
        return R.J(K2 + R.H(c)) if o.get("kyber_r3") else K2
    if o.get("ir_no_rejection"):
        return K2
    if o.get("ir_explicit"):
        return None
    if o.get("ir_constant"):
        return bytes(32)
    if o.get("ir_wolf_558"):
        # wolfSSL 5.8.0 and 5.8.2 with --enable-intelasm: the ciphertext is copied over z
        return hashlib.shake_256(c[0:32] + c[104:]).digest(32)
    if o.get("ir_shake_dirty"):
        # J on a SHAKE object that is not reset (wolfSSL PR 11480). Effect model: the previous state is represented
        # as one block absorbed before z || c; the real value depends on what was left in the object
        return hashlib.shake_256(bytes(136) + z + c).digest(32)
    key = cut(dk_pke, 0, 32) if o.get("ir_with_s") else z
    if o.get("kyber_r3") or o.get("ir_hc"):
        return R.J(key + R.H(c))
    if o.get("ir_no_c"):
        return R.J(key)
    return R.J(key + c)


def import_dk(ps, dk, o):
    """Expanded key: type and hash checks of 7.3. Returns (dk_PKE, ek, h, z) or None."""
    k = R.PARAMS[ps]["k"]
    if o.get("dk_lax"):
        # model of R-MLKEM-09 (a key of another length is accepted): a constructor that slices by position, so
        # with one byte too few z has 31 bytes and with one too many the extra byte is ignored
        dk_pke, ek = dk[0:384 * k], dk[384 * k:768 * k + 32]
        h, z = dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:768 * k + 96]
        return (dk_pke, ek, h, z) if hash_ok(ek, h, o) else None
    if not length_ok(len(dk), 768 * k + 96, "dk", o):
        return None
    dk_pke = cut(dk, 0, 384 * k)
    ek = cut(dk, 384 * k, 768 * k + 32)
    h = cut(dk, 768 * k + 32, 768 * k + 64)
    z = cut(dk, 768 * k + 64, 768 * k + 96)
    if not hash_ok(ek, h, o):
        return None
    if o.get("z_zero"):
        z = bytes(32)
    if o.get("z_from_h"):
        z = h
    return dk_pke, ek, h, z


def c_length(ps):
    p = R.PARAMS[ps]
    return 32 * (p["du"] * p["k"] + p["dv"])


def decaps_expanded(ps, dk, c, o):
    """ML-KEM.Decaps with the expanded key (7.3 and algorithm 18). Returns K or None."""
    if not length_ok(len(c), c_length(ps), "c", o):
        return None
    parts = import_dk(ps, dk, o)
    if parts is None:
        return None
    return decaps_internal(ps, *parts, c, o)


def decaps_seed(ps, seed, c, o):
    """Key from the seed d‖z (without going through the import) and decapsulation. Returns (ek, K) or None."""
    parts = keygen(ps, seed, o)
    if parts is None:
        return None
    if not length_ok(len(c), c_length(ps), "c", o):
        return None
    K = decaps_internal(ps, *parts, c, o)
    return None if K is None else (parts[1], K)


# ----------------------------------------------------------------------------------------------------------------
# The mutants: (name, options, fault it represents)
# ----------------------------------------------------------------------------------------------------------------
MUTANTS = [
    # 7.2: encapsulation key
    ("ek: length not checked", {"no_length_check": ("ek",)}, "does not check the length of ek and reads whatever is there"),
    ("ek: accepts extra bytes", {"min_length": ("ek",)}, "only checks that ek is not too short"),
    ("modulus: not checked", {"mod_off": 1}, "the modulus check of 7.2 is missing (as in round-3 Kyber)"),
    ("modulus: ByteDecode12 without reduction", {"dec_no_reduce": 1},
     "decodes without reducing modulo q (poly_frombytes of Kyber r3): the round trip of 7.2 becomes an empty check"),
    ("modulus: > q instead of >= q", {"mod_gt": 1}, "accepts the coefficient equal to q"),
    ("modulus: high nibble only", {"mod_high_nibble": 1}, "only rejects values >= 0xE00 (lets q..0xDFF through)"),
    ("modulus: byte-wise comparison", {"mod_bytewise": 1},
     "compares the high and the low byte separately (high >= 0x0D and low >= 0x01): lets 0xE00 and 0xF00 through"),
    ("modulus: also scans rho", {"mod_with_rho": 1}, "the loop uses len(ek) and checks rho as if it were coefficients"),
    ("modulus: without the last polynomial", {"mod_skip_last_poly": 1}, "loop that stops one polynomial early"),
    ("modulus: without the first polynomial", {"mod_skip_first_poly": 1}, "loop that starts at 1"),
    ("modulus: without the first coefficient", {"mod_skip_head": 1}, "off-by-one at the start of each polynomial"),
    ("modulus: without the last coefficient", {"mod_skip_tail": 1}, "off-by-one at the end of each polynomial"),
    ("modulus: without the last 4 coefficients", {"mod_skip_tail": 4}, "tail of the vector loop not processed (4)"),
    ("modulus: without the last 8 coefficients", {"mod_skip_tail": 8}, "tail not processed (8)"),
    ("modulus: without the last 16 coefficients", {"mod_skip_tail": 16}, "tail not processed (16)"),
    ("modulus: without the odd coefficients", {"mod_skip_odd": 1}, "of every 3 bytes (2 coefficients) only checks the first"),
    ("modulus: without the even coefficients", {"mod_skip_even": 1}, "of every 3 bytes only checks the second"),
    ("modulus: without register 7 (112-127)", {"mod_skip_reg": 7}, "one register of 16 coefficients not checked"),
] + [
    ("modulus: without lane %d of 8" % c, {"mod_skip_lane8": c}, "one lane of a register of 8 is not checked")
    for c in (0, 3, 7)
] + [
    ("modulus: without lane %d of 16" % c, {"mod_skip_lane16": c}, "one lane of a register of 16 is not checked")
    for c in (0, 5, 10, 15)
] + [
    ("modulus: without t[%s][%d]" % ("last" if a < 0 else str(a), b), {"mod_skip_pos": (a, b)}, "a single interior position not checked")
    for a, b in ((0, 50), (0, 100), (1, 100), (-1, 128), (-1, 200))
] + [
    # 7.3: lengths, hash
    ("c: length not checked", {"no_length_check": ("c",)}, "does not check the length of the ciphertext"),
    ("c: accepts extra bytes", {"min_length": ("c",)}, "only checks that c is not too short"),
    ("dk: length not checked", {"no_length_check": ("dk",)}, "does not check the length of the expanded key"),
    ("dk: accepts extra bytes", {"min_length": ("dk",)}, "only checks that dk is not too short"),
    ("seed: length not checked", {"no_length_check": ("seed",)}, "does not check the length of d‖z"),
    ("seed: accepts extra bytes", {"min_length": ("seed",)}, "only checks that d‖z is not too short"),
    ("hash: not checked", {"hash_off": 1}, "the check H(ek) == h of 7.3 is missing"),
    ("hash: compares 16 bytes", {"hash_prefix": 16}, "truncated comparison of the hash"),
    ("hash: compares 31 bytes", {"hash_prefix": 31}, "comparison that leaves out the last byte"),
    ("hash: compares the last 16", {"hash_suffix": 16}, "comparison that starts halfway through the hash"),
    ("hash: with strcmp", {"hash_strcmp": 1}, "comparison that stops at the first zero byte"),
    # implicit rejection (algorithm 18)
    ("rejection: none", {"ir_no_rejection": 1}, "returns the decrypted K' even if the re-encryption does not match"),
    ("rejection: explicit", {"ir_explicit": 1}, "returns an error instead of J(z‖c)"),
    ("rejection: constant K", {"ir_constant": 1}, "returns 32 zero bytes"),
    ("rejection: s instead of z", {"ir_with_s": 1}, "uses the first 32 bytes of dk_PKE as z"),
    ("rejection: J(z) without c", {"ir_no_c": 1}, "does not feed the ciphertext into J"),
    ("rejection: J(z‖H(c))", {"ir_hc": 1}, "rejection of round-3 Kyber (KDF(z‖H(c)))"),
    ("import: z set to zero", {"z_zero": 1}, "does not copy z when importing the expanded key"),
    ("import: z read from h", {"z_from_h": 1}, "reads z 32 bytes early, where h is"),
    # comparison of the re-encryption (algorithm 18, line 9)
    ("re-encryption: without the last byte of c1", {"cmp_skip_last_c1": 1}, "off-by-one at the end of u"),
    ("re-encryption: without the last byte of c2", {"cmp_skip_last_c2": 1}, "off-by-one at the end of v"),
    ("re-encryption: without c2", {"cmp_no_c2": 1}, "only compares c1 (u)"),
    ("re-encryption: without c1", {"cmp_no_c1": 1}, "only compares c2 (v)"),
    ("re-encryption: without the last polynomial of c1", {"cmp_skip_last_u": 1}, "loop over the polynomials of u that stops one early"),
    ("re-encryption: compares 32 bytes", {"cmp_prefix": 32}, "memcmp with the length of K instead of that of c"),
    ("re-encryption: with strcmp", {"cmp_strcmp": 1}, "comparison that stops at the first zero byte"),
]
for _q, _qn in (("u", "c1 (du)"), ("v", "c2 (dv)"), ("m", "message (d=1)")):
    MUTANTS += [
        ("Compress %s: truncates" % _qn, {"cmp_trunc": _q}, "rounds down instead of to the nearest"),
        ("Compress %s: rounding +1" % _qn, {"cmp_plus1": _q}, "rounding constant (q+1)/2 instead of (q-1)/2"),
        ("Compress %s: rounding -1" % _qn, {"cmp_minus1": _q}, "rounding constant (q-3)/2 instead of (q-1)/2"),
        ("Compress %s: no mod 2^d" % _qn, {"cmp_no_mod": _q}, "the value 2^d spills into the next coefficient when packing"),
        ("Decompress %s: truncates" % _qn, {"dcmp_trunc": _q}, "rounds down instead of to the nearest"),
        ("Decompress %s: rounding +1" % _qn, {"dcmp_plus1": _q}, "rounding constant 2^(d-1)+1"),
    ]
    if _q != "m":                       # with d = 1, "rounding -1" is the same as truncating
        MUTANTS.append(("Decompress %s: rounding -1" % _qn, {"dcmp_minus1": _q}, "rounding constant 2^(d-1)-1"))
MUTANTS += [
    # other points of the standard
    ("key generation: G(d) without k", {"g_no_k": 1}, "the domain separation by k of algorithm 13 is missing"),
    ("matrix: rho‖i‖j", {"matrix_ij": 1}, "SampleNTT indices in the wrong order (A transposed)"),
    ("SampleNTT: accepts d = q", {"samplentt_le": 1}, "rejection sampling with <= instead of <"),
    ("ML-KEM-512: e1 and e2 with eta1", {"eta1_in_e": 1}, "uses eta1 = 3 where the standard requires eta2 = 2"),
    ("round-3 Kyber", {"kyber_r3": 1}, "m = H(m) and K = KDF(K‖H(c)): the version before the standard"),
]


# Real defects with a public source. Each one carries in brackets its identifier and its public source (CVE, RUSTSEC,
# pull request, commit, or a note in RatioLabsEU/pqc-field-notes); the description gives the affected versions and the
# step of FIPS 203 they break. Each defect is modelled as documented, with its trigger condition; those known only by
# their effect say so.
REAL = [
    ("real: 1024 re-encryption check without the last 32 bytes", {"cmp_avx2_1536": 1},
     "[R-MLKEM-01 · CVE-2026-10097; wolfSSL PR 10430] mlkem_cmp_avx2 compares 1536 of 1568 bytes; ML-KEM-1024 only (alg. 18, l. 9): "
     "wolfSSL 5.7.0-5.9.1 with AVX2"),
    ("real: re-encryption check on the first 32 bytes only", {"cmp_prefix": 32},
     "[R-MLKEM-02 · CVE-2026-6330] incomplete NEON comparison; modelled as only bytes 0-31 counting, in the three "
     "parameter sets (alg. 18, l. 9): wolfSSL 5.7.4-5.9.1 on ARM64"),
    ("real: Decompress_5 with mask 0x00fb", {"dcmp5_wolf": 1},
     "[R-MLKEM-03 · wolfSSL PR 10430] lane 7 of every 8 of v in ML-KEM-1024 receives 2 bits of coefficient 6 "
     "(alg. 15, l. 4): wolfSSL up to 5.9.1 with AVX2"),
    ("real: without the checks of 7.2 and 7.3", {"mod_off": 1, "hash_off": 1},
     "[R-MLKEM-04 · RUSTSEC-2026-0585; pqc-field-notes 2026-mlkem-input-validation] neither the modulus of ek nor "
     "the hash of dk: pqcrypto-mlkem <= 0.1.1, liboqs 0.12.0"),
    ("real: modulus check that never fails", {"dec_no_reduce": 1},
     "[R-MLKEM-05 · pqc-field-notes 2026-noble-mlkem-modulus-check, 2026-own-implementations] ByteDecode12 without reduction: the round trip "
     "of 7.2 never fails; @noble/post-quantum < 0.6.0, keeper-mlkem 1.0.2"),
    ("real: without the modulus check", {"mod_off": 1},
     "[R-MLKEM-06 · pqc-field-notes 2026-ssh-hybrid-kex-conformance] encapsulates without calling the encapsulation "
     "key check (7.2) that its copy of libcrux has: Dropbear 2026.94"),
    ("real: without the hash check of dk", {"hash_off": 1},
     "[R-MLKEM-07 · pqc-field-notes 2026-mlkem-npm-dk-hash-check, 2026-zig-mlkem-dk-hash-check, "
     "2026-own-implementations] does not compare H(ek) with the h stored in dk (7.3): mlkem (npm) 2.7.1, the Zig "
     "standard library from 0.16.0, libsodium 1.0.22, cipherlib 0.7.2, quick-mlkem768 0.1.1"),
    ("real: length of dk not checked", {"dk_lax": 1},
     "[R-MLKEM-09 · Crucible, symbolic.software/blog/2026-03-23-crucible] accepts a decapsulation key one byte "
     "longer or shorter (7.3, 2): Bouncy Castle Java 1.80"),
    ("real: rejection key without z", {"ir_wolf_558": 1},
     "[R-MLKEM-11 · pqc-field-notes 2026-wolfssl-mlkem-rejection-secret] returns SHAKE256(c[0:32] || c[104:]) "
     "instead of J(z||c) (alg. 18, l. 7): wolfSSL 5.8.0 and 5.8.2 with --enable-intelasm"),
    ("real: SHA-3 with a wrong result", {"sha3_wrong": 1},
     "[R-MLKEM-12 · RUSTSEC-2025-0133] unverified fallback of vxarq_u64 on aarch64: corrupted SHA-3 "
     "(effect model); libcrux 0.0.3"),
    ("real: Compress_1 with w = 833 or 2496", {"tomsg_x86": 1},
     "[R-MLKEM-13 · wolfSSL PR 11472] mlkem_to_msg AVX2 and AVX-512 with -831 instead of -832: the coefficients 833 "
     "and 2496 give 0 (alg. 15, l. 7); wolfSSL before 5.9.4"),
    ("real: Compress_1 with w in 833..882", {"tomsg_neon": 1},
     "[R-MLKEM-14 · wolfSSL PR 11472] mlkem_to_msg NEON with lower bound 883 instead of 833: the coefficients "
     "833 to 882 give 0 (alg. 15, l. 7); wolfSSL before 5.9.4 on ARM64"),
    ("real: rejection key with SHAKE not reset", {"ir_shake_dirty": 1},
     "[R-MLKEM-15 · wolfSSL PR 11480] mlkem_derive_secret does not reset SHAKE in Intel builds without AVX2 "
     "(alg. 18, l. 7; effect model): wolfSSL before 5.9.4"),
    ("real: Compress_1 with w = 2497", {"tomsg_sodium": 1},
     "[R-MLKEM-16 · libsodium 769cda104fd5] poly_tomsg gives 1 instead of 0 with w = 2497 (alg. 15, l. 7); "
     "libsodium 1.0.22"),
]


# ----------------------------------------------------------------------------------------------------------------
# Collections and evaluation
# ----------------------------------------------------------------------------------------------------------------
TYPES = {"mlkem_encaps_test_schema.json": "encaps", "mlkem_semi_expanded_decaps_test_schema.json": "decaps",
         "mlkem_test_schema.json": "seed", "mlkem_keygen_seed_test_schema.json": "keygen"}


def load(vect, wyche):
    cols = []
    for n in ("512", "768", "1024"):
        for suf in ("test", "encaps_test", "keygen_seed_test", "semi_expanded_decaps_test"):
            cols.append(("W", os.path.join(wyche, "mlkem_%s_%s.json" % (n, suf))))
        cols.append(("E3", os.path.join(vect, "e3", "mlkem_%s_encaps_sparse_modulus_test.json" % n)))
        cols.append(("E2c", os.path.join(vect, "e2c", "mlkem_%s_semi_expanded_decaps_hash_check_test.json" % n)))
        e11 = os.path.join(vect, "e11", "mlkem_%s_semi_expanded_decaps_rounding_test.json" % n)
        if os.path.exists(e11):     # rounding boundaries of Compress_1 with a chosen secret vector
            cols.append(("E11", e11))
        e12 = os.path.join(vect, "e12", "mlkem_%s_semi_expanded_decaps_every_w_test.json" % n)
        if os.path.exists(e12):     # every value of w
            cols.append(("E12", e12))
    return cols


def run(kind, ps, t, o):
    """Returns (obtained, expected). obtained None = rejects."""
    x = lambda key: bytes.fromhex(t.get(key, ""))
    if kind == "encaps":
        return encaps(ps, x("ek"), x("m"), o), (x("K"), x("c"))
    if kind == "decaps":
        return decaps_expanded(ps, x("dk"), x("c"), o), x("K")
    if kind == "seed":
        got = decaps_seed(ps, x("seed"), x("c"), o)
        if got is not None and "ek" not in t:
            got = (b"", got[1])
        return got, (x("ek"), x("K"))
    parts = keygen(ps, x("seed"), o)
    got = None if parts is None else (parts[1], parts[0] + parts[1] + parts[2] + parts[3])
    return got, (x("ek"), x("dk"))


def task(arg):
    (col, path), (mi, (mn, o, _)) = arg
    d = json.load(open(path, encoding="utf-8"))
    kind = TYPES[d["schema"]]
    fname = os.path.basename(path)[:-5]
    n = fp = fn = err = 0
    ex = []
    seen, det = {}, {}                 # classes seen and classes that detect (printed only in the real round)
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            acceptable = t["result"] == "acceptable"
            if acceptable and col not in ("E11", "E12"):
                continue                # E11: "acceptable" means returning K or refusing; any other value detects (below)
            n += 1
            cl = (col, t["result"], ",".join(t.get("flags", [])), re.sub(r"\d+", "#", t.get("comment", ""))[:110])
            seen[cl] = seen.get(cl, 0) + 1
            try:
                got, expected = run(kind, ps, t, o)
            except Exception as e:      # the mutant breaks: counted apart, it is not a detection
                err += 1
                ex.append(("ERR", "%s tcId %s (%s)" % (fname, t["tcId"], type(e).__name__)))
                det[cl + ("ERR",)] = det.get(cl + ("ERR",), 0) + 1
                continue
            if acceptable:
                if got is not None and got != expected:
                    fn += 1
                    ex.append(("FN", "%s tcId %s (%s)" % (fname, t["tcId"], t.get("comment", "")[:60])))
                    det[cl] = det.get(cl, 0) + 1
            elif t["result"] != "valid":
                if got is not None:
                    fp += 1
                    ex.append(("FP", "%s tcId %s (%s)" % (fname, t["tcId"], t.get("comment", "")[:60])))
                    det[cl] = det.get(cl, 0) + 1
            elif got != expected:
                fn += 1
                ex.append(("FN", "%s tcId %s (%s)" % (fname, t["tcId"], t.get("comment", "")[:60])))
                det[cl] = det.get(cl, 0) + 1
    first_ex = {}
    for category, text in ex:
        first_ex.setdefault(category, text)
    return mi, col, n, fp, fn, err, first_ex, seen, det


def main(vect, wyche, processes):
    cols = load(vect, wyche)
    round_name = os.environ.get("ROUND")
    mutant_list = REAL if round_name == "real" else MUTANTS
    everything = [("reference without fault", {}, "control: must give 0 everywhere")] + mutant_list
    # by file and then by mutant: each process repeats a file and reuses its caches
    args = [(c, (i, m)) for c in cols for i, m in enumerate(everything)]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(task, args, chunksize=1)
    tab = {}
    classes_seen, classes_detected = {}, {}
    for mi, col, n, fp, fn, err, first_ex, seen, det in res:
        e = tab.setdefault(mi, {}).setdefault(col, [0, 0, 0, 0, {}])
        e[0] += n
        e[1] += fp
        e[2] += fn
        e[3] += err
        for category, text in first_ex.items():
            e[4].setdefault(category, text)
        if mi == 0:
            for k, v in seen.items():
                classes_seen[k] = classes_seen.get(k, 0) + v
        dm = classes_detected.setdefault(mi, {})
        for k, v in det.items():
            dm[k] = dm.get(k, 0) + v
    cs = ("W", "E3", "E2c", "E11", "E12")
    print("Each cell: accepts invalid / rejects valid or gives another result / breaks (FP/FN/ERR).")
    print()
    print("| Mutant | Fault it represents | %s | Detected by |" % " | ".join(cs))
    print("|---|---|%s---|" % ("---|" * len(cs)))
    summary = {"only W": 0, "only ours": 0, "both": 0, "none": 0}
    groups = {k: [] for k in summary}
    for i, (mn, o, what) in enumerate(everything):
        c = {k: tab[i].get(k, [0, 0, 0, 0, {}]) for k in cs}
        det = {k: c[k][1] + c[k][2] for k in cs}
        if i == 0:
            who = "control OK" if sum(det.values()) + sum(c[k][3] for k in cs) == 0 else "CONTROL FAILED"
        else:
            own = sum(det[k] for k in cs if k != "W")
            who = "both" if det["W"] and own else "only W" if det["W"] else "only ours" if own else "none"
            summary[who] += 1
            groups[who].append(mn)
        cell = lambda x: "%d/%d/%d" % (x[1], x[2], x[3])
        print("| %s | %s | %s | %s |" % (mn, what, " | ".join(cell(c[k]) for k in cs),
                                         who.upper() if who == "none" else who))
    print()
    t0 = tab[0]
    print("Vectors per collection: " + ", ".join("%s %d" % (k, t0.get(k, [0])[0]) for k in cs))
    print("Mutants: %d. %s" % (len(mutant_list), "; ".join("%s: %d" % kv for kv in summary.items())))
    print()
    print("First vector that detects each mutant (or on which it breaks), per collection:")
    print()
    for i, (mn, o, what) in enumerate(everything):
        parts = []
        for k in cs:
            p = tab[i].get(k, [0, 0, 0, 0, {}])[4]
            parts += ["%s %s %s" % (k, category, p[category]) for category in ("FP", "FN", "ERR") if category in p]
        if parts:
            print("- %s: %s" % (mn, "; ".join(parts)))
    if round_name == "real":
        print_classes(everything, classes_seen, classes_detected)


def print_classes(everything, classes_seen, classes_detected, ours=("E3", "E2c", "E11", "E12")):
    """Only in the real round: which vector classes detect each real defect, and which of our classes detect none.
    Class = collection, expected result, flags and comment with the digits replaced by #.
    A class marked ERR is that of the vectors on which the mutant breaks (not counted as a detection)."""
    print()
    print("## Vector classes that detect each real defect")
    print()
    for i, (mn, o, what) in enumerate(everything):
        if i == 0:
            continue
        dm = classes_detected.get(i, {})
        print("- **%s**: %s" % (mn, "none" if not dm else ""))
        for k, v in sorted(dm.items(), key=lambda kv: (kv[0][0] != "W", -kv[1]))[:14]:
            print("  - %s · %s · %s · \"%s\"%s: %d" % (k[0], k[1], k[2] or "-", k[3], " · ERR" if len(k) > 4 else "", v))
        if len(dm) > 14:
            print("  - ... and %d more classes" % (len(dm) - 14))
    print()
    print("## Our vector classes and how many real defects they detect")
    print()
    print("| Collection | Result | Flags | Comment (digits = #) | Vectors | Real defects it detects |")
    print("|---|---|---|---|---|---|")
    for k, v in sorted(classes_seen.items()):
        if k[0] not in ours:
            continue
        who = [everything[i][2].split("]")[0].lstrip("[").split(" · ")[0] for i in range(1, len(everything))
                 if any(kd[:4] == k and len(kd) == 4 for kd in classes_detected.get(i, {}))]
        print("| %s | %s | %s | %s | %d | %s |" % (k[0], k[1], k[2] or "-", k[3].replace("|", "/"), v,
                                                ", ".join(who) if who else "**none**"))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 8)
