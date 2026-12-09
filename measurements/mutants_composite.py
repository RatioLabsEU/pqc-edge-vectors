#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Vector quality: faults injected into Composite ML-DSA verification (RFC 10073), family E8.

As in the other studies: one fault at a time is injected into our reference verifier (composite_ref.py) and we look
at which collection detects it. Columns:

  RFC  the public vectors: Appendix E of RFC 10073, two valid signatures per algorithm (read from the text)
  E8   ours (vectors/e8/), without the "acceptable" ones

Three classes of mutant: "always" (breaks the normal path: any valid signature detects it), "lenient" (does the
correct thing and also accepts something else: only a coherent negative detects it) and "traditional" (a rule of the
traditional half relaxed). Each cell: accepts invalid / rejects valid / breaks.

The option keys and values of the mutants. In "rep" (M') and "rep_lax" (M' also accepted): label = own, sibling (of
the sibling algorithm), short (without "COMPSIG-") or none; ctx = ok, ignored or truncated (to 255 bytes); ph = ok,
none (message not hashed), a hash name or a SHAKE256 output length. "ml" and "ml_lax" are tuples (message: R for M',
or M; ML-DSA context: label, empty or app (the application context); interface: pure, internal or hash (HashML-DSA)).
"tr" and "tr_lax" say what the traditional half signs: R (M'), M, PH (PH(M)), HR (SHA-512(M')) or XR (SHAKE256(M',
64)). "comb": and (both halves), or (either half), ml or tr (only that half). Keys: order (halves in the other order),
traditional_only (only the traditional half), traditional_optional (traditional half optional), ctx_long / ctx_wrap
(context longer than 255 bytes allowed / length byte wrapped), ec_raw (raw r || s), ec_no_range (r and s not
range-checked), ed_non_canonical (S not canonical), ed_tail (trailing bytes), rsa_long (signature length),
rsa_no_range (s >= n), rsa_type (padding type), rsa_padding (padding not fully checked), pss_salt (salt lengths).

Usage:  mutants_composite.py <vectors/> <rfc10073.txt> [processes]
"""
import base64
import glob
import hashlib
import json
import multiprocessing
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "generators"))
import composite_ref as C
import gen_e8_composite_verify as G8


# ----------------------------------------------------------------------------------------------------------------
# Verifier with options
# ----------------------------------------------------------------------------------------------------------------
def representation(c, msg, ctx, p):
    """M' with the variations in p: prefix, label, lenbyte, ph, ctx."""
    a = c.a
    mode = p.get("ctx", "ok")
    if mode == "ignored":
        ctx = b""
    elif mode == "truncated":
        ctx = ctx[:255]
    label = p.get("label", "own")
    label = {"own": a["label"], "sibling": C.ALGS[G8.sibling(c.name)]["label"], "short": a["label"][8:],
             "none": b""}[label]
    ph = p.get("ph", "ok")
    if ph == "ok":
        tail = C.digest(a["ph"], msg)
    elif ph == "none":
        tail = msg
    elif isinstance(ph, int):
        tail = hashlib.shake_256(msg).digest(ph)
    else:
        tail = C.digest(ph, msg)
    return (p.get("prefix", C.PREFIX) + label + (bytes([len(ctx) & 0xFF]) if p.get("lenbyte", True) else b"")
            + ctx + tail)


def traditional(c, o, tpk, m, sig):
    """The traditional half, with the rules that o relaxes."""
    kind = c.kind
    if kind in ("Ed25519", "Ed448"):
        ed = C.Edwards(kind)
        if o.get("ed_non_canonical") and len(sig) == 2 * ed.len:
            S = int.from_bytes(sig[ed.len:], "little") % ed.L
            sig = sig[:ed.len] + S.to_bytes(ed.len, "little")
        if o.get("ed_tail") and len(sig) > 2 * ed.len:
            sig = sig[:2 * ed.len]
        return ed.verify(tpk, m, sig)
    if kind == "ecdsa":
        cv = C.Curve(c.par[0])
        Q = cv.decode(tpk)
        if Q is None:
            return False
        try:
            r, s = C.der_two_ints(sig)
        except C.DerError:
            if o.get("ec_raw") and len(sig) == 2 * cv.size:
                r, s = int.from_bytes(sig[:cv.size], "big"), int.from_bytes(sig[cv.size:], "big")
            else:
                return False
        if o.get("ec_no_range"):
            r, s = r % cv.n, s % cv.n
        return any(cv.verify(Q, h, m, r, s) for h in [c.par[1]] + o.get("ec_hash", []))
    key = C.rsa_parse_public(tpk)
    if key is None or key[0].bit_length() != c.par[0]:
        return False
    n, e = key
    k = (n.bit_length() + 7) // 8
    if o.get("rsa_long"):
        sig = sig[-k:] if len(sig) > k and not any(sig[:-k]) else sig[:k] if len(sig) > k else sig
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        if not o.get("rsa_no_range"):
            return False
        s %= n
    em = pow(s, e, n).to_bytes(k, "big")
    kinds = [kind] + o.get("rsa_type", [])
    for kd in kinds:
        if kd == "pkcs15":
            for h in [c.par[1]] + o.get("rsa_hash", []):
                if em == C.emsa_pkcs1(h, m, k):
                    return True
                if o.get("rsa_padding"):      # looks for the DigestInfo after 00 01 FF..FF 00 and ignores what follows
                    t = C.DIGEST_INFO[h] + C.digest(h, m)
                    i = em.find(b"\x00", 2)
                    if em[:2] == b"\x00\x01" and i >= 10 and set(em[2:i]) == {0xFF} and em[i + 1:i + 1 + len(t)] == t:
                        return True
        else:
            salt = c.par[2] if kind == "pss" else C.HLEN[c.par[1]]
            for h in [c.par[1]] + o.get("rsa_hash", []):
                for sl in [salt] + o.get("pss_salt", []):
                    if C.emsa_pss_verify(h, m, em, n.bit_length() - 1, sl):
                        return True
    return False


def verify(c, o, pk, msg, sig, ctx, memo):
    m = c.m
    if len(ctx) > 255 and not o.get("ctx_long"):
        return False
    if len(pk) < m.pk_bytes:
        return False
    mpk, tpk = pk[:m.pk_bytes], pk[m.pk_bytes:]
    splits = []
    if len(sig) >= m.sig_bytes:
        splits.append((sig[:m.sig_bytes], sig[m.sig_bytes:]))
        if o.get("order"):
            splits.append((sig[len(sig) - m.sig_bytes:], sig[:len(sig) - m.sig_bytes]))
    elif o.get("traditional_only"):
        splits.append((b"", sig))

    def ml(signature, message, mctx, mode="pure"):
        key = ("ml", signature, message, mctx, mode)
        if key not in memo:
            if mode == "pure":
                memo[key] = len(mctx) <= 255 and m.verify(mpk, message, signature, mctx)
            elif mode == "internal":
                memo[key] = m.verify_internal(mpk, message, signature)
            else:
                memo[key] = m.hash_verify(mpk, message, signature, mctx, "SHA2-512")
        return memo[key]

    def tr(signature, message):
        key = ("tr", signature, message,
               tuple(sorted((k, str(v)) for k, v in o.items() if k[:2] in ("ed", "ec", "rs", "ps"))))
        if key not in memo:
            memo[key] = traditional(c, o, tpk, message, signature)
        return memo[key]

    for p in [o.get("rep", {})] + o.get("rep_lax", []):
        if len(ctx) > 255 and "ctx" not in p and not o.get("ctx_wrap"):
            continue
        R = representation(c, msg, ctx, p)
        for msig, tsig in splits:
            modes = [o.get("ml", ("R", "label", "pure"))] + o.get("ml_lax", [])
            okm = False
            for src, mctx, mode in modes:
                message = R if src == "R" else msg
                cc = {"label": c.a["label"], "empty": b"", "app": ctx}[mctx]
                if len(msig) == m.sig_bytes and ml(msig, message, cc, mode):
                    okm = True
                    break
            okt = False
            for src in [o.get("tr", "R")] + o.get("tr_lax", []):
                message = {"R": R, "M": msg, "PH": C.digest(c.a["ph"], msg), "HR": hashlib.sha512(R).digest(),
                           "XR": hashlib.shake_256(R).digest(64)}[src]
                if tr(tsig, message):
                    okt = True
                    break
            comb = o.get("comb", "and")
            if (comb == "and" and okm and okt) or (comb == "or" and (okm or okt)) or (comb == "ml" and okm) \
                    or (comb == "tr" and okt) or (o.get("traditional_optional") and okm and not tsig):
                return True
    return False


# ----------------------------------------------------------------------------------------------------------------
# Mutants
# ----------------------------------------------------------------------------------------------------------------
S, P, T = "always", "lenient", "traditional"
MUTANTS = [
    (S, "M': no prefix", {"rep": {"prefix": b""}}),
    (S, "M': prefix ...2024", {"rep": {"prefix": C.PREFIX[:-1] + b"4"}}),
    (S, "M': no label", {"rep": {"label": "none"}}),
    (S, "M': label without COMPSIG-", {"rep": {"label": "short"}}),
    (S, "M': no context length byte", {"rep": {"lenbyte": False}}),
    (S, "M': message not hashed", {"rep": {"ph": "none"}}),
    (S, "M': context ignored", {"rep": {"ctx": "ignored"}}),
    (S, "ML-DSA with the empty context instead of the label", {"ml": ("R", "empty", "pure")}),
    (S, "ML-DSA with the application context", {"ml": ("R", "app", "pure")}),
    (S, "ML-DSA over M and not over M'", {"ml": ("M", "label", "pure")}),
    (S, "traditional over M and not over M'", {"tr": "M"}),
    (S, "traditional over PH(M)", {"tr": "PH"}),
    (S, "halves in the other order", {"order": 1, "rep": {}, "only_order": 1}),
    (P, "also accepts no prefix", {"rep_lax": [{"prefix": b""}]}),
    (P, "also accepts the prefix ...2024", {"rep_lax": [{"prefix": C.PREFIX[:-1] + b"4"}]}),
    (P, "also accepts the label of another algorithm", {"rep_lax": [{"label": "sibling"}]}),
    (P, "also accepts the label without COMPSIG-", {"rep_lax": [{"label": "short"}]}),
    (P, "also accepts no label", {"rep_lax": [{"label": "none"}]}),
    (P, "also accepts no length byte", {"rep_lax": [{"lenbyte": False}]}),
    (P, "also accepts the message not hashed", {"rep_lax": [{"ph": "none"}]}),
    (P, "also accepts a SHA-256 pre-hash", {"rep_lax": [{"ph": "SHA256"}]}),
    (P, "also accepts a SHA-384 pre-hash", {"rep_lax": [{"ph": "SHA384"}]}),
    (P, "also accepts a SHA-512 pre-hash", {"rep_lax": [{"ph": "SHA512"}]}),
    (P, "also accepts 32 bytes of SHAKE256", {"rep_lax": [{"ph": 32}]}),
    (P, "also accepts 114 bytes of SHAKE256", {"rep_lax": [{"ph": 114}]}),
    (P, "also accepts the empty context", {"rep_lax": [{"ctx": "ignored"}]}),
    (P, "256-byte context: length wrapped to 0", {"ctx_long": 1, "ctx_wrap": 1}),
    (P, "256-byte context: uses the first 255", {"ctx_long": 1, "rep": {"ctx": "truncated"}}),
    (P, "ML-DSA: also accepts the empty context", {"ml_lax": [("R", "empty", "pure")]}),
    (P, "ML-DSA: also accepts the application context", {"ml_lax": [("R", "app", "pure")]}),
    (P, "ML-DSA: also accepts a stand-alone signature of M, empty context", {"ml_lax": [("M", "empty", "pure")]}),
    (P, "ML-DSA: also accepts a stand-alone signature of M with the label", {"ml_lax": [("M", "label", "pure")]}),
    (P, "ML-DSA: also accepts the internal interface", {"ml_lax": [("R", "label", "internal")]}),
    (P, "ML-DSA: also accepts HashML-DSA", {"ml_lax": [("R", "label", "hash")]}),
    (P, "traditional: also accepts a signature of M", {"tr_lax": ["M"]}),
    (P, "traditional: also accepts a signature of PH(M)", {"tr_lax": ["PH"]}),
    (P, "traditional: also accepts a signature of SHA-512(M')", {"tr_lax": ["HR"]}),
    (P, "traditional: also accepts a signature of SHAKE256(M', 64)", {"tr_lax": ["XR"]}),
    (P, "one verifying half is enough", {"comb": "or"}),
    (P, "only the ML-DSA half is checked", {"comb": "ml"}),
    (P, "only the traditional half is checked", {"comb": "tr", "traditional_only": 1}),
    (P, "no traditional half: taken as valid", {"traditional_optional": 1}),
    (P, "also accepts the halves in the other order", {"order": 1}),
    (T, "ECDSA: r and s not range-checked", {"ec_no_range": 1}),
    (T, "ECDSA: also accepts raw r || s", {"ec_raw": 1}),
    (T, "ECDSA: also accepts SHA-256, SHA-384 and SHA-512", {"ec_hash": ["SHA256", "SHA384", "SHA512"]}),
    (T, "EdDSA: S not checked to be canonical", {"ed_non_canonical": 1}),
    (T, "EdDSA: ignores what follows the signature", {"ed_tail": 1}),
    (T, "RSA: accepts PSS and PKCS1-v1_5", {"rsa_type": ["pss", "pkcs15"]}),
    (T, "RSA-PSS: any salt length", {"pss_salt": [0, 20, 32, 48, 64]}),
    (T, "RSA: also accepts SHA-256, SHA-384 and SHA-512", {"rsa_hash": ["SHA256", "SHA384", "SHA512"]}),
    (T, "RSA-PKCS1: padding not fully checked", {"rsa_padding": 1}),
    (T, "RSA: signature not range-checked", {"rsa_no_range": 1}),
    (T, "RSA: signature length not checked", {"rsa_long": 1}),
]
for _i, (_c, _n, _o) in enumerate(MUTANTS):
    if _o.pop("only_order", None):            # always active: only the other order
        _o["order_only"] = 1


def verify_m(c, o, pk, msg, sig, ctx, memo):
    if o.get("order_only"):
        m = c.m
        if len(sig) < m.sig_bytes:
            return False
        sig = sig[len(sig) - m.sig_bytes:] + sig[:len(sig) - m.sig_bytes]
        o = {k: v for k, v in o.items() if k not in ("order_only", "order")}
    return verify(c, o, pk, msg, sig, ctx, memo)


# ----------------------------------------------------------------------------------------------------------------
def public_vectors(rfc):
    t = open(rfc, encoding="utf-8").read()
    t = t[t.index("Appendix E.  Test Vectors\n", t.index("Appendix D.  Message Representative Examples\n\n")):]
    t = t[t.index("\n   {\n"):]
    lines = []
    for l in t.splitlines():
        if re.match(r"^[A-Z][A-Za-z-]+, et al\.|^RFC 10073 |^\x0c", l):     # page footers and headers
            continue
        if l and not l.startswith("   "):
            break
        lines.append(l.strip())
    doc = json.loads("".join(lines))
    m, ctx = base64.b64decode(doc["m"]), base64.b64decode(doc["ctx"])
    out = {}
    for t in doc["tests"]:
        name = t["tcId"][3:]
        if name in C.ALGS:
            pk = base64.b64decode(t["pk"])
            out[name] = [(pk, m, b"", base64.b64decode(t["s"]), "valid", "RFC s"),
                         (pk, m, ctx, base64.b64decode(t["sWithContext"]), "valid", "RFC sWithContext")]
    return out


def task(arg):
    name, path, pub = arg
    c = C.Composite(name)
    d = json.load(open(path, encoding="utf-8"))
    ours = []
    for g in d["testGroups"]:
        pk = bytes.fromhex(g["publicKey"])
        for t in g["tests"]:
            if t["result"] != "acceptable":
                ours.append((pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["ctx"]), bytes.fromhex(t["sig"]),
                             t["result"], "tcId %d %s" % (t["tcId"], t["comment"][:70])))
    memo = {}
    res = {}
    for mi, (_cl, _mn, o) in enumerate([("", "control", {})] + MUTANTS):
        for col, vs in (("RFC", pub), ("E8", ours)):
            fp = fn = err = 0
            first = {}
            for pk, msg, ctx, sig, expected, com in vs:
                try:
                    got = verify_m(c, o, pk, msg, sig, ctx, memo)
                except Exception as e:
                    err += 1
                    first.setdefault("ERR", "%s (%s)" % (com, type(e).__name__))
                    continue
                if got and expected == "invalid":
                    fp += 1
                    first.setdefault("FP", com)
                elif not got and expected == "valid":
                    fn += 1
                    first.setdefault("FN", com)
            res[(mi, col)] = (len(vs), fp, fn, err, first)
    return name, res


def main(vect, rfc, processes):
    pub = public_vectors(rfc)
    args = []
    for name in C.ALGS:
        path = os.path.join(vect, "e8", "composite_" + name.lower().replace("-", "_") + "_verify_test.json")
        args.append((name, path, pub[name]))
    with multiprocessing.Pool(processes) as pool:
        everything = dict(pool.map(task, args, chunksize=1))
    cols = ("RFC", "E8")
    print("Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR), summed over the 18 algorithms.")
    print()
    print("| Class | Mutant | RFC | E8 | Algorithms where E8 detects it | Detected by |")
    print("|---|---|---|---|---|---|")
    summary = {}
    examples = []
    for mi, (cl, mn, o) in enumerate([("", "reference without a fault", {})] + MUTANTS):
        total = {k: [0, 0, 0, 0] for k in cols}
        algs = 0
        ex = None
        for name in C.ALGS:
            for k in cols:
                n, fp, fn, err, first = everything[name][(mi, k)]
                for i, v in enumerate((n, fp, fn, err)):
                    total[k][i] += v
                if k == "E8" and fp + fn:
                    algs += 1
                    ex = ex or (name, first)
        det = {k: total[k][1] + total[k][2] for k in cols}
        if mi == 0:
            who = "control correct" if not any(sum(total[k][1:]) for k in cols) else "CONTROL WRONG"
        else:
            who = "both" if det["RFC"] and det["E8"] else "RFC only" if det["RFC"] else "E8 only" if det["E8"] else "NONE"
            summary.setdefault(cl, {}).setdefault(who, 0)
            summary[cl][who] += 1
            if ex:
                examples.append("- %s: %s, %s" % (mn, ex[0], "; ".join("%s %s" % kv for kv in ex[1].items())))
        cell = lambda x: "%d/%d/%d" % (x[1], x[2], x[3])
        print("| %s | %s | %s | %s | %s | %s |" % (cl or "-", mn, cell(total["RFC"]), cell(total["E8"]),
                                                "%d of %d" % (algs, len(C.ALGS)) if mi else "-", who))
        if mi == 0:
            vectors = "Vectors with a fixed result: RFC %d, E8 %d" % (total["RFC"][0], total["E8"][0])
    print()
    print(vectors)
    for cl in (S, P, T):
        r = summary.get(cl, {})
        print('Mutants of class "%s": %d. %s' % (cl, sum(r.values()), "; ".join("%s: %d" % kv for kv in sorted(r.items()))))
    print()
    print("First E8 vector that detects each mutant (in the first algorithm where it happens):")
    print()
    print("\n".join(examples))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 8)
