#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Vector quality: faults injected into ML-DSA verification.

Idea: a vector is good if it exposes a plausible fault. We start from our own reference (generators/mldsa_ref.py,
which agrees with Wycheproof on every vector) and inject ONE fault at a time (a "mutant"): a missing check, a bound
moved by one, a lane that is not checked... Each mutant verifies every vector of each collection. A mutant is
"detected" by a collection if its verdict differs from the expected one on at least one vector.

Collections: W = Wycheproof (mldsa_*_verify_test.json), E4 = ours, by lane, E7 = ours, HashML-DSA,
E10 = domain separation and context in pure ML-DSA, E13 = boundaries of Decompose.
"acceptable" vectors do not count (the standard does not fix their result).

Usage:  mutants_mldsa.py <vectors/> <Wycheproof testvectors_v1> [processes]
        ROUND=fine | lenient | real (documented real defects, each with its public source, plus the analysis by class)
Standard library only. No third-party library is touched: the faults are injected into our own reference.
"""
import glob
import json
import multiprocessing
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "generators"))
import mldsa_ref as R


# ----------------------------------------------------------------------------------------------------------------
# Verifier with injection points. With no options it is exactly Algorithm 8 (and Algorithms 3 and 5) of FIPS 204.
# ----------------------------------------------------------------------------------------------------------------
def use_hint_m(h, r, g2, o):
    m = (R.Q - 1) // (2 * g2)
    r1, r0 = R.decompose(r, g2)
    if h == 1:
        if o.get("hint_r0_zero_unchanged") and r0 == 0:
            return r1                   # with r0 = 0 it does not adjust (tink-go, according to Wycheproof PR 234)
        pos = r0 >= 0 if o.get("hint_r0_ge") else r0 > 0
        if o.get("hint_always_up"):
            pos = True
        if pos:
            return r1 + 1 if o.get("hint_no_wrap_up") else (r1 + 1) % m
        return r1 - 1 if o.get("hint_no_wrap_down") else (r1 - 1) % m
    return r1


def hint_unpack_m(y, omega, k, o):
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        # hint_last_no_limit: the counter of the last row is not bounded by omega (RUSTSEC-2026-0076). Reading past
        # the signature raises IndexError: it is counted as ERR, which is the real symptom (a panic).
        unbounded = o.get("hint_last_no_limit") and i == k - 1
        if not o.get("hint_no_limit") and (y[omega + i] < index or (y[omega + i] > omega and not unbounded)):
            return None
        if y[omega + i] > omega and not unbounded:   # without the check, at least do not read outside the vector
            return None
        first = index
        while index < y[omega + i]:
            if not o.get("hint_no_order") and index > first:
                # hint_dup_ok: "<=" instead of "<" when requiring increasing indices (CVE-2026-24850): accepts repeats
                if (y[index - 1] > y[index]) if o.get("hint_dup_ok") else (y[index - 1] >= y[index]):
                    return None
            h[i][y[index]] = 1
            index += 1
    if not o.get("hint_no_padding"):
        for i in range(index, omega):
            if y[i] != 0:
                return None
    return h


def norm_ok(s, z, o):
    bound = s.gamma1 if o.get("norm_gamma1") else s.gamma1 - s.beta
    if o.get("norm_2g1"):               # gamma1 computed as 2 << e instead of 1 << e (RUSTSEC-2026-0077)
        bound = 2 * s.gamma1 - s.beta
    if o.get("norm_off"):
        return True
    for pi, p in enumerate(z):
        if o.get("norm_skip_last_poly") and pi == len(z) - 1:
            continue
        if o.get("norm_skip_first_poly") and pi == 0:
            continue
        for j, c in enumerate(p):
            if "norm_skip_pos" in o and any((a % len(z), b) == (pi, j) for a, b in o["norm_skip_pos"]):
                continue
            if "norm_skip_reg" in o and (o["norm_skip_reg"][0] % len(z)) == pi and j // 16 == o["norm_skip_reg"][1]:
                continue
            if "norm_skip_lane16" in o and j % 16 == o["norm_skip_lane16"]:
                continue
            if "norm_skip_lane8" in o and j % 8 == o["norm_skip_lane8"]:
                continue
            if "norm_skip_lane4" in o and j % 4 == o["norm_skip_lane4"]:
                continue
            if "norm_skip_tail" in o and j >= 256 - o["norm_skip_tail"]:
                continue
            if "norm_skip_head" in o and j < o["norm_skip_head"]:
                continue
            v = R.centered(c)
            if o.get("norm_only_positive"):
                bad = v >= bound
            elif o.get("norm_only_negative"):
                bad = -v >= bound
            elif (o.get("norm_le") or ("norm_le_from" in o and pi >= o["norm_le_from"])
                  or ("norm_le_poly" in o and o["norm_le_poly"] % len(z) == pi)
                  or ("norm_le_lane16" in o and j % 16 == o["norm_le_lane16"])):
                bad = abs(v) > bound        # inclusive comparison: everywhere, or only in part of z
            else:
                bad = abs(v) >= bound
            if bad:
                return False
    return True


def verify_mu(s, pk, mu, sig, o):
    if len(pk) != s.pk_bytes or len(sig) != s.sig_bytes:
        return False
    rho, t1 = s.pk_decode(pk)
    c = s.lam // 4
    n = 32 * s.zbits
    ctilde = sig[:c]
    z = [R.bit_unpack(sig[c + n * i:c + n * (i + 1)], s.gamma1 - 1, s.gamma1) for i in range(s.l)]
    h = hint_unpack_m(sig[c + n * s.l:], s.omega, s.k, o)
    if h is None:
        return False
    a_hat = R.expand_a(rho, s.k, s.l)
    ch = R.ntt(R.sample_in_ball(ctilde, s.tau))
    az = R.mat_vec(a_hat, [R.ntt(p) for p in z])
    ct1 = [R.pmul(ch, R.ntt([x << R.D for x in p])) for p in t1]
    w = [R.intt(R.psub(a, b)) for a, b in zip(az, ct1)]
    w1 = [[use_hint_m(hb, x, s.gamma2, o) for hb, x in zip(hp, p)] for hp, p in zip(h, w)]
    if any(x < 0 or x > s.w1max for p in w1 for x in p):
        return False                    # a mutant without wrap-around gives a value that cannot be encoded: rejected
    expected = R.H(mu + s.w1_encode(w1), c)
    k = o.get("ctilde_prefix")
    equal = ctilde[:k] == expected[:k] if k else ctilde == expected
    return norm_ok(s, z, o) and equal


def verify(s, pk, msg, sig, ctx, o, ph=None):
    if len(ctx) > 255:
        if o.get("ctx_only_256"):           # rejects only the length 256
            if len(ctx) == 256:
                return False
        elif o.get("ctx_bit8"):             # looks only at bit 8 of the length
            if len(ctx) & 0x100:
                return False
        elif not o.get("ctx_wrap"):
            return False
        ln = len(ctx) % 256
    else:
        ln = len(ctx)
    pk_dec = pk
    if o.get("pk_len_lax"):             # pk length not checked: what is there is decoded (zero-padded or cut) and
        pk_dec = (pk + bytes(s.pk_bytes))[:s.pk_bytes]  # tr = H(pk) is computed over the bytes as received
    elif len(pk) != s.pk_bytes:
        return False
    if ph is None:
        if o.get("ctx_max253") and len(ctx) + 2 > 255:  # compares the length of the prefix, not the context, with 255
            return False
        if o.get("msg_empty") and len(msg) == 0:        # rejects the empty message
            return False
        if o.get("msg_trunc") and len(msg) > o["msg_trunc"]:
            msg = msg[:o["msg_trunc"]]                  # processes only the first bytes of the message
    if ph is None:
        dom = 1 if o.get("pure_dom1") else 0
        mp = bytes([dom, ln]) + (b"" if o.get("ctx_ignored") else ctx) + msg
        if o.get("ctx_ignored"):
            mp = bytes([dom, 0]) + msg
    else:
        dom = 0 if o.get("hash_dom0") else 1
        oid = R.prehash_oid(ph)
        if o.get("hash_no_oid"):
            oid = b""
        elif o.get("hash_oid_no_der"):
            oid = oid[2:]
        dig = R.prehash_digest(ph, msg)
        if o.get("hash_shake128_16") and ph == "SHAKE-128":
            import hashlib
            dig = hashlib.shake_128(msg).digest(16)
        if o.get("hash_no_hash"):
            dig = msg
        mp = bytes([dom, 0 if o.get("ctx_ignored") else ln]) + (b"" if o.get("ctx_ignored") else ctx) + oid + dig
    tr = R.H(pk, 64)
    if o.get("sha3_wrong"):               # modelled as its effect: SHA-3 gives a wrong result (not the exact mechanism)
        tr = bytes([tr[0] ^ 1]) + tr[1:]
    return verify_mu(s, pk_dec, R.H(tr + mp, 64), sig, o)


# ----------------------------------------------------------------------------------------------------------------
# The mutants: (name, options, the fault it represents)
# ----------------------------------------------------------------------------------------------------------------
MUTANTS = [
    ("norm: not checked", {"norm_off": 1}, "the ||z|| check is missing (the defect of the AVX2 verifier)"),
    ("norm: <= instead of <", {"norm_le": 1}, "accepts the exact value of the bound"),
    ("norm: bound gamma1", {"norm_gamma1": 1}, "uses gamma1 instead of gamma1 - beta"),
    ("norm: positive side only", {"norm_only_positive": 1}, "does not check the negative side"),
    ("norm: negative side only", {"norm_only_negative": 1}, "does not check the positive side"),
    ("norm: without the last polynomial", {"norm_skip_last_poly": 1}, "loop that stops one polynomial early"),
    ("norm: without the first polynomial", {"norm_skip_first_poly": 1}, "loop that starts at 1"),
    ("norm: without the last 4 coefficients", {"norm_skip_tail": 4}, "tail of the vector loop not processed (4)"),
    ("norm: without the last 8 coefficients", {"norm_skip_tail": 8}, "tail not processed (8)"),
    ("norm: without the last 16 coefficients", {"norm_skip_tail": 16}, "tail not processed (16)"),
    ("norm: without the last coefficient", {"norm_skip_tail": 1}, "off by one at the end"),
    ("norm: without the first coefficient", {"norm_skip_head": 1}, "off by one at the start"),
] + [
    ("norm: without lane %d of 16" % k, {"norm_skip_lane16": k}, "one lane of a 16-lane register is not checked")
    for k in (0, 5, 10, 15)
] + [
    ("norm: without lane %d of 8" % k, {"norm_skip_lane8": k}, "one lane of an 8-lane register is not checked")
    for k in (0, 3, 7)
] + [
    ("norm: without lane %d of 4" % k, {"norm_skip_lane4": k}, "one lane of a 4-lane register is not checked")
    for k in (0, 3)
] + [
    ("hint: r0 >= 0 instead of > 0", {"hint_r0_ge": 1}, "UseHint decides wrongly when r0 = 0"),
    ("hint: no wrap-around upwards", {"hint_no_wrap_up": 1}, "UseHint does not reduce m-1 + 1 to 0"),
    ("hint: no wrap-around downwards", {"hint_no_wrap_down": 1}, "UseHint does not reduce 0 - 1 to m-1"),
    ("hint: always adds", {"hint_always_up": 1}, "UseHint ignores the sign of r0"),
    ("hint: order not checked", {"hint_no_order": 1}, "accepts repeated or unordered indices"),
    ("hint: padding not checked", {"hint_no_padding": 1}, "accepts non-zero bytes after the indices"),
    ("hint: bounds not checked", {"hint_no_limit": 1}, "accepts counters that go backwards"),
    ("c~: compares only 16 bytes", {"ctilde_prefix": 16}, "truncated comparison of the challenge"),
    ("c~: compares only 31 bytes", {"ctilde_prefix": 31}, "comparison that leaves out the last byte"),
    ("context: length 256 as 0", {"ctx_wrap": 1}, "does not reject a context longer than 255 bytes"),
    ("context: ignored", {"ctx_ignored": 1}, "verifies as if the context were empty"),
    ("pure: separator 1", {"pure_dom1": 1}, "uses the pre-hash domain separator in a pure signature"),
    ("pre-hash: separator 0", {"hash_dom0": 1}, "uses the separator of pure signatures"),
    ("pre-hash: no OID", {"hash_no_oid": 1}, "M' without the identifier of the hash function"),
    ("pre-hash: OID without DER", {"hash_oid_no_der": 1}, "OID without tag or length"),
    ("pre-hash: SHAKE128 with 128 bits", {"hash_shake128_16": 1}, "wrong output length of the XOF"),
    ("pre-hash: message not hashed", {"hash_no_hash": 1}, "M' with the message instead of the digest"),
]

# Second round: narrow faults, at a single position or in a single register (polynomial -1 = the last one)
FINE = [("norm: without z[%s][%d]" % ("last" if a < 0 else str(a), b), {"norm_skip_pos": [(a, b)]}, "a single position not checked")
        for a, b in ((0, 0), (0, 1), (0, 15), (0, 16), (0, 100), (0, 240), (0, 255), (1, 0), (1, 100), (1, 255),
                     (-1, 0), (-1, 15), (-1, 100), (-1, 240), (-1, 254), (-1, 255))]
FINE += [("norm: without register %d of z[%s]" % (b, "last" if a < 0 else str(a)), {"norm_skip_reg": (a, b)},
          "a whole 16-coefficient register not checked") for a, b in ((0, 0), (0, 7), (0, 15), (1, 0), (1, 7), (1, 15), (-1, 0), (-1, 7), (-1, 15))]



# Lenient verifiers: they do the correct thing and ALSO accept a variant. Only an invalid vector built with that
# variant exposes them.
LENIENT = [("lenient: " + n, dict(o, lax=1), "also accepts: " + q) for n, o, q in [
    ("exact bound of z", {"norm_le": 1}, "a coefficient equal to gamma1 - beta"),
    ("unordered hints", {"hint_no_order": 1}, "repeated or unordered hint indices"),
    ("non-zero padding in the hints", {"hint_no_padding": 1}, "non-zero bytes left over"),
    ("hint counters that go backwards", {"hint_no_limit": 1}, "a counter smaller than the previous one"),
    ("challenge compared on 31 bytes", {"ctilde_prefix": 31}, "the last byte of the challenge altered"),
    ("context of 256 as 0", {"ctx_wrap": 1}, "a long context with its length reduced modulo 256"),
    ("context ignored", {"ctx_ignored": 1}, "a signature made with another context"),
    ("separator 1 in pure", {"pure_dom1": 1}, "a pure signature with the pre-hash separator"),
    ("separator 0 in pre-hash", {"hash_dom0": 1}, "a pre-hash signature with the separator of pure signatures"),
    ("pre-hash without OID", {"hash_no_oid": 1}, "M' without identifier"),
    ("OID without DER", {"hash_oid_no_der": 1}, "OID without tag or length"),
    ("SHAKE128 with 128 bits", {"hash_shake128_16": 1}, "XOF with another output length"),
    ("message not hashed", {"hash_no_hash": 1}, "M' with the message in clear"),
]]


# Documented real defects. Each one carries in brackets an identifier and its public source (CVE, RUSTSEC, pull
# request, issue or commit), then the step of FIPS 204 it breaks and the versions affected. Each defect is modelled
# as documented, with its trigger condition; those known only by their effect say so.
REAL = [
    ("real: no norm check on z", {"norm_off": 1},
     "[R-MLDSA-01 · pq-crystals/dilithium#113; RUSTSEC-2026-0586, RUSTSEC-2026-0593; pqc-field-notes "
     "2026-mldsa-avx2-verifier] AVX2 verifier without ||z|| < gamma1 - beta (Alg. 8, line 13): "
     "liboqs 0.12-0.15, PQClean avx2, pqcrypto-mldsa 0.1.2, oqs 0.11.0"),
    ("real: UseHint rounds up at r0 = 0", {"hint_r0_ge": 1},
     "[R-MLDSA-02 · pq-crystals bba9534 / RUSTSEC-2026-0125] AVX2 UseHint adds 1 when h = 1 and r0 = 0 "
     "(Alg. 40, line 4): pq-crystals and its copies, libcrux <= 0.0.8"),
    ("real: UseHint does not adjust at r0 = 0", {"hint_r0_zero_unchanged": 1},
     "[R-MLDSA-11 · C2SP/wycheproof#234] UseHint returns r1 when h = 1 and r0 = 0 (Alg. 40, line 4): "
     "the tink-go defect that motivated the use_hint(1, 0) vectors"),
    ("real: z bound with 2·gamma1", {"norm_2g1": 1},
     "[R-MLDSA-03 · RUSTSEC-2026-0077] bound 2·gamma1 - beta (2 << e instead of 1 << e): no decoded z "
     "exceeds it; libcrux-ml-dsa <= 0.0.7"),
    ("real: counter of the last row not bounded", {"hint_last_no_limit": 1},
     "[R-MLDSA-04 · RUSTSEC-2026-0076] HintBitUnpack does not bound the counter of the last row by omega "
     "(Alg. 21, line 4): read past the signature and panic; libcrux-ml-dsa <= 0.0.7"),
    ("real: repeated hint indices", {"hint_dup_ok": 1},
     '[R-MLDSA-05 · CVE-2026-24850] "<=" instead of "<" between hint indices (Alg. 21, line 9): '
     "RustCrypto ml-dsa up to 0.1.0-rc.3 (regression from commit b01c3b7)"),
    ("real: contexts of 254 and 255 rejected", {"ctx_max253": 1},
     "[R-MLDSA-07 · backbone-hq/pqcrypto-rust#1] compares the length of the prefix (context + 2) with 255: "
     "rejects valid signatures with a context of 254 or 255 bytes (Alg. 3, line 1); pqcrypto 1.0.0 from PyPI"),
    ("real: empty message rejected", {"msg_empty": 1},
     "[R-MLDSA-08 · emmansun/gmsm#680] verification returns false for an empty message; gmsm v0.45.4"),
    ("real: message cut at 16 MiB", {"msg_trunc": 16 * 1024 * 1024},
     '[R-MLDSA-09 · CVE-2025-15469] one-shot "openssl dgst" silently truncates the input to 16 MB; '
     "OpenSSL 3.5.0-3.5.4 and 3.6.0"),
    ("real: SHA-3 with a wrong result", {"sha3_wrong": 1},
     "[R-MLDSA-10 · RUSTSEC-2025-0133] unverified fallback of vxarq_u64 on aarch64: corrupted SHA-3 "
     "(modelled as its effect); libcrux 0.0.3"),
]


def load(vect, wyche):
    cols = []
    for p in ("44", "65", "87"):
        cols.append(("W", "ML-DSA-" + p, os.path.join(wyche, "mldsa_%s_verify_test.json" % p), None))
        cols.append(("E4", "ML-DSA-" + p, os.path.join(vect, "e4", "mldsa_%s_verify_lanes_test.json" % p), None))
        cols.append(("E7", "ML-DSA-" + p, os.path.join(vect, "e7", "hash_ml_dsa_%s_verify_test.json" % p), "hash"))
        dom = os.path.join(vect, "e10", "mldsa_%s_verify_domain_test.json" % p)
        if os.path.exists(dom):     # domain separation and context in pure ML-DSA: a column of its own
            cols.append(("E10", "ML-DSA-" + p, dom, None))
        dec = os.path.join(vect, "e13", "mldsa_%s_verify_decompose_test.json" % p)
        if os.path.exists(dec):     # boundaries of Decompose
            cols.append(("E13", "ML-DSA-" + p, dec, None))
    return cols


def vector_class(path, t):
    """Class of a vector for the analysis of the "real" round: family, result, flags and comment without digits."""
    fam = os.path.basename(os.path.dirname(path))
    fam = "W" if fam.startswith("testvectors") else fam.upper()
    return (fam, t["result"], ",".join(t.get("flags", [])), re.sub(r"\d+", "#", t.get("comment", ""))[:110])


def task(arg):
    (col, name, path, mode), (mi, (mn, o, _)) = arg
    s = R.MLDSA(name)
    d = json.load(open(path, encoding="utf-8"))
    n = fp = fn = err = 0
    seen, detected = {}, {}                          # classes seen and classes that detect (only for "real")
    for g in d["testGroups"]:
        pk = bytes.fromhex(g["publicKey"])
        ph = g.get("hashAlg") if mode == "hash" else None
        for t in g["tests"]:
            if t["result"] == "acceptable":
                continue
            n += 1
            cl = vector_class(path, t)
            seen[cl] = seen.get(cl, 0) + 1
            a = (pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]), bytes.fromhex(t.get("ctx", "")))
            try:
                got = verify(s, a[0], a[1], a[2], a[3], o, ph)
                if o.get("lax") and not got:        # lenient verifier: the correct result OR the variant
                    got = verify(s, a[0], a[1], a[2], a[3], {}, ph)
            except Exception:                        # the mutant breaks: counted apart, not as a detection
                err += 1
                cl = cl + ("ERR",)
                detected[cl] = detected.get(cl, 0) + 1
                continue
            expected = t["result"] == "valid"
            if got and not expected:
                fp += 1
                detected[cl] = detected.get(cl, 0) + 1
            elif expected and not got:
                fn += 1
                detected[cl] = detected.get(cl, 0) + 1
    return mi, col, name, n, fp, fn, err, seen, detected


def main(vect, wyche, processes):
    cols = load(vect, wyche)
    round_name = os.environ.get("ROUND")
    mutants = (FINE if round_name == "fine" else LENIENT if round_name == "lenient" else REAL if round_name == "real"
               else MUTANTS)
    everything = [("reference without fault", {}, "control: must give 0 everywhere")] + mutants
    args = [(c, (i, m)) for i, m in enumerate(everything) for c in cols]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(task, args, chunksize=1)
    table = {}
    classes_seen, classes_detected = {}, {}
    for mi, col, name, n, fp, fn, err, seen, detected in res:
        e = table.setdefault(mi, {}).setdefault(col, [0, 0, 0, 0])
        e[0] += n; e[1] += fp; e[2] += fn; e[3] += err
        if mi == 0:
            for k, v in seen.items():
                classes_seen[k] = classes_seen.get(k, 0) + v
        dm = classes_detected.setdefault(mi, {})
        for k, v in detected.items():
            dm[k] = dm.get(k, 0) + v
    print("Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).")
    print()
    names = [k for k in ("W", "E4", "E7", "E10", "E13") if k in table[0]]
    ours = [k for k in names if k != "W"]
    print("| Mutant | Fault it represents | %s | Detected by |" % " | ".join(names))
    print("|---|---|%s---|" % ("---|" * len(names)))
    summary = {"W only": 0, "ours only": 0, "both": 0, "nobody": 0}
    for i, (mn, o, what) in enumerate(everything):
        t = table[i]
        det = {k: t[k][1] + t[k][2] for k in names}
        if i == 0:
            who = "control OK" if sum(det.values()) + sum(t[k][3] for k in t) == 0 else "CONTROL WRONG"
        else:
            own = sum(det[k] for k in ours)
            who = "both" if det["W"] and own else "W only" if det["W"] else "ours only" if own else "nobody"
            summary[who] += 1
        cell = lambda x: "%d/%d/%d" % (x[1], x[2], x[3])
        print("| %s | %s | %s | %s |" % (mn, what, " | ".join(cell(t[k]) for k in names),
                                         who.upper() if who == "nobody" else who))
    print()
    print('Vectors per collection (excluding "acceptable"): ' + ", ".join("%s %d" % (k, table[0][k][0]) for k in names))
    print("Mutants: %d. %s" % (len(mutants), "; ".join("%s: %d" % kv for kv in summary.items())))
    if round_name == "real":
        print_classes(everything, classes_seen, classes_detected)


def print_classes(everything, classes_seen, classes_detected, ours=("E4", "E7", "E10", "E13")):
    """Only in the "real" round: which vector classes detect each real defect, and which of our classes detect none.
    Class = family (W or one of our directories), expected result, flags, and comment with the digits replaced by #.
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
            print('  - %s · %s · %s · "%s"%s: %d' % (k[0], k[1], k[2] or "-", k[3], " · ERR" if len(k) > 4 else "", v))
        if len(dm) > 14:
            print("  - ... and %d more classes" % (len(dm) - 14))
    print()
    print("## Our vector classes and the real defects they detect")
    print()
    print("| Family | Result | Flags | Comment (digits = #) | Vectors | Real defects it detects |")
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
