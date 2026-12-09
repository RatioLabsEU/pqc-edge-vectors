#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Vector quality: faults injected into XMSS and XMSS^MT verification (family E15).

Same method as mutants_lms.py: start from our own reference (generators/xmss_ref.py, which agrees with the 399 public
vectors of Botan) and inject ONE fault at a time. A short round: the mutants were written by the authors of the
vectors, so it measures regression, not detection power.

Collections:
  PB   = Botan's public test data (src/tests/data/pubkey/xmss_verify.vec and xmss_invalid.vec). XMSS only.
  E15  = ours, without the "acceptable" ones.
A "lenient" mutant accepts the correct thing OR its variant (it does not break valid signatures). For each mutant and
collection: FP accepts an invalid vector / FN rejects a valid one / ERR breaks.

The option keys of the mutants: padding_n (n-byte padding), sig_prefix / sig_suffix (uses the start / the end of a
longer signature), idx_mask (index masked), idx_address (index split as an address), checksum_unshifted (checksum not
shifted), checksum_zero (checksum at zero), root_no_last / root_no_first / root_8_bytes (partial root comparison),
msg_c_string (message as a C string), scheme_confused (scheme confusion), lax (lenient).

Usage:  mutants_xmss.py <vectors/> <Botan data directory> [processes]
"""
import glob
import json
import multiprocessing
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "generators"))
import selftest_xmss as S
import xmss_ref as X


def verify(name, pk, msg, sig, o):
    """xmss_ref.verify with injection points. Without options it is the strict reference."""
    p = X.Params(name)
    n = p.n
    if o.get("padding_n") and n == 24:                      # R-XMSS-01: toByte(i, 24) instead of toByte(i, 4)
        p._p = [i.to_bytes(24, "big") for i in range(5)]
    if o.get("sig_prefix") and len(sig) > p.sig_len:
        sig = sig[:p.sig_len]
    if o.get("sig_suffix") and len(sig) > p.sig_len:
        sig = sig[-p.sig_len:]
    if len(pk) != p.pk_len or len(sig) != p.sig_len:
        return False
    if int.from_bytes(pk[:4], "big") != p.oid:
        return False
    root, seed = pk[4:4 + n], pk[4 + n:]
    idx = int.from_bytes(sig[:p.idx_bytes], "big")
    if idx >> p.h and not (o.get("idx_mask") or o.get("idx_address")):
        return False
    r = sig[p.idx_bytes:p.idx_bytes + n]
    if o.get("msg_c_string") and b"\x00" in msg:
        msg = msg[:msg.index(b"\x00")]
    node = p.H_msg(r + root + idx.to_bytes(n, "big"), msg)
    body = sig[p.idx_bytes + n:]
    if o.get("idx_mask"):
        idx &= (1 << p.h) - 1
    orig = X.base_w_msg
    first = [True]

    def digits(pp, m):
        d = orig(pp, m)
        if first[0]:
            first[0] = False
            csum = sum(X.W - 1 - x for x in d[:pp.len1])
            if o.get("checksum_unshifted"):
                return d[:pp.len1] + [csum >> 12, (csum >> 8) & 15, (csum >> 4) & 15]
            if o.get("checksum_zero"):
                return d[:pp.len1] + [0, 0, 0]
        return d
    X.base_w_msg = digits
    try:
        for layer in range(p.d):
            il, idx = idx & ((1 << p.th) - 1), idx >> p.th
            if not p.mt:
                il, idx = (il, idx) if (o.get("idx_address")) else (il | (idx << p.th), 0)
            parts = X._split(body[layer * p.red_len:(layer + 1) * p.red_len], n)
            node = X.root_from_sig(p, il, parts[:p.len], parts[p.len:], node, seed, layer, idx)
    finally:
        X.base_w_msg = orig
    a, b = node, root
    if o.get("root_no_last"):
        a, b = a[:-1], b[:-1]
    if o.get("root_no_first"):
        a, b = a[1:], b[1:]
    if o.get("root_8_bytes"):
        a, b = a[:8], b[:8]
    return a == b


def other_scheme(name, pk, msg, sig):
    """The set of the other scheme with the same identifier and the same key length, if there is one."""
    p = X.Params(name)
    for nm, (oid, fn, n, h, d) in X.SETS.items():
        if nm.startswith("XMSSMT") != p.mt and oid == p.oid and n == p.n:
            return X.verify(nm, pk, msg, sig)
    return False


def verdict(name, pk, msg, sig, o):
    got = verify(name, pk, msg, sig, o)
    if o.get("lax") and not got:
        got = verify(name, pk, msg, sig, {})
    if o.get("scheme_confused") and not got:
        got = other_scheme(name, pk, msg, sig)
    return got


MUTANTS = [
    ("reference without a fault", {}, "control: must give 0 everywhere"),
    ("n-byte padding in the 192-bit sets", {"padding_n": 1},
     "[R-XMSS-01 · Bouncy Castle commit f7ec83d450, real defect] toByte(i, 24) instead of toByte(i, 4): Bouncy Castle"
     " 1.87 and earlier"),
    ("signature with bytes after it", {"sig_prefix": 1}, "does not check the length: uses the start of the signature"),
    ("signature with bytes before it", {"sig_suffix": 1}, "uses the end of the signature"),
    ("index masked to h bits", {"idx_mask": 1},
     "reduces the index instead of rejecting it; the message digest uses it whole"),
    ("index split into leaf and tree", {"idx_address": 1},
     "XMSS as one-layer XMSS^MT, without the range check: the reference implementation, liboqs and wolfSSL"),
    ("checksum not shifted", {"checksum_unshifted": 1, "lax": 1},
     "lenient: also accepts the checksum without the shift of Algorithm 5"),
    ("no checksum", {"checksum_zero": 1, "lax": 1}, "lenient: also accepts the checksum chains at zero"),
    ("root without the last byte", {"root_no_last": 1}, "the root comparison ends one byte early"),
    ("root without the first byte", {"root_no_first": 1}, "the comparison starts at byte 1"),
    ("root: only 8 bytes", {"root_8_bytes": 1}, "memcmp with the size of a pointer"),
    ("message as a C string", {"msg_c_string": 1}, "the message is cut at the first zero byte"),
    ("accepts the other scheme", {"scheme_confused": 1},
     "lenient: with the same identifier it also tries XMSS^MT (or XMSS)"),
]


def load(vect, botan):
    v = []
    params = None
    for com, r in S.records(os.path.join(botan, "xmss_verify.vec")):
        params = r.get("Params", params)
        v.append(("PB", "XMSS-" + params, bytes.fromhex(r["PublicKey"]), bytes.fromhex(r["Msg"]),
                  bytes.fromhex(r["Signature"]), True, "PB valid"))
    params = None
    for com, r in S.records(os.path.join(botan, "xmss_invalid.vec")):
        params = r.get("Params", params)
        v.append(("PB", "XMSS-" + params, bytes.fromhex(r["PublicKey"]), bytes.fromhex(r["Msg"]),
                  bytes.fromhex(r["InvalidSignature"]), False, com))
    for path in sorted(glob.glob(os.path.join(vect, "e15", "*_verify_test.json"))):
        for g in json.load(open(path, encoding="utf-8"))["testGroups"]:
            for t in g["tests"]:
                if t["result"] != "acceptable":
                    v.append(("E15", g["parameterSet"], bytes.fromhex(g["publicKey"]), bytes.fromhex(t["msg"]),
                              bytes.fromhex(t["sig"]), t["result"] == "valid", t["flags"][-1]))
    return v


VECT = []


def task(mi):
    o = MUTANTS[mi][1]
    res = {}
    classes = {}
    for col, name, pk, msg, sig, expected, cls in VECT:
        e = res.setdefault(col, [0, 0, 0, 0])
        e[0] += 1
        try:
            got = verdict(name, pk, msg, sig, o)
        except Exception:
            e[3] += 1
            continue
        if got and not expected:
            e[1] += 1
            classes[(col, cls)] = classes.get((col, cls), 0) + 1
        elif expected and not got:
            e[2] += 1
            classes[(col, "valid")] = classes.get((col, "valid"), 0) + 1
    return mi, res, classes


def main(vect, botan, processes):
    global VECT
    VECT = load(vect, botan)
    with multiprocessing.Pool(processes) as pool:
        out = sorted(pool.map(task, range(len(MUTANTS)), chunksize=1))
    print("# E15 · faults injected into XMSS and XMSS^MT verification")
    print()
    print("Output of `python3 -B measurements/mutants_xmss.py vectors <botan>/src/tests/data/pubkey 8`. PB = Botan's"
          " public data")
    print('(XMSS only); E15 = ours, without the "acceptable" ones. Each cell: accepts invalid / rejects valid / breaks.')
    print()
    print("| Mutant | Fault it models | PB | E15 | Detected by | E15 classes that detect it |")
    print("|---|---|---|---|---|---|")
    summary = {"PB only": 0, "E15 only": 0, "both": 0, "none": 0}
    for mi, res, classes in out:
        mn, o, what = MUTANTS[mi]
        d = {k: res[k][1] + res[k][2] for k in ("PB", "E15")}
        if mi == 0:
            who = "control correct" if sum(d.values()) + res["PB"][3] + res["E15"][3] == 0 else "CONTROL WRONG"
        else:
            who = "both" if d["PB"] and d["E15"] else "PB only" if d["PB"] else "E15 only" if d["E15"] else "none"
            summary[who] += 1
        cl = ", ".join("%s (%d)" % (c, n) for (col, c), n in sorted(classes.items()) if col == "E15")
        print("| %s | %s | %s | %s | %s | %s |" % (mn, what, "%d/%d/%d" % tuple(res["PB"][1:]),
                                                "%d/%d/%d" % tuple(res["E15"][1:]),
                                                who.upper() if who == "none" else who, cl or "-"))
    print()
    print("Vectors per collection: PB %d, E15 %d" % (out[0][1]["PB"][0], out[0][1]["E15"][0]))
    print("Mutants: %d. %s" % (len(MUTANTS) - 1, "; ".join("%s: %d" % kv for kv in summary.items())))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 8)
