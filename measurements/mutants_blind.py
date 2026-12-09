#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Quality of the vectors · "blind" mutants.

The mutants of mutants_mlkem.py and mutants_mldsa.py were written together with the vectors, so what they measure is
circular. The 48 variants in blind/ (24 for ML-KEM in blind/blind_mlkem.py, 24 for ML-DSA verification in
blind/blind_mldsa.py) were written from the reference implementations and the standards alone, with no access to any
test vector. Each mutant is ONE plausible implementation fault that survives ordinary tests (blind/selftest.txt).

Here every mutant is run through the collections and we count which ones detect it:
  ML-KEM   W = Wycheproof (the four files of each parameter set); ours: E3, E2c, E11 and E12
  ML-DSA   W = Wycheproof (mldsa_*_verify_test.json); ours: E4, E10 and E13   (not E7: the blind mutants do not do
           HashML-DSA)
"acceptable" vectors do not count, except in E11 and E12, where what is allowed is returning K or refusing: any other
value detects.

Usage:  mutants_blind.py <vectors/> <Wycheproof testvectors_v1> [processes]
Standard library only.
"""
import json
import multiprocessing
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "blind"))
import blind_mldsa as CD
import blind_mlkem as CK

TYPES = {"mlkem_encaps_test_schema.json": "encaps", "mlkem_semi_expanded_decaps_test_schema.json": "decaps",
         "mlkem_test_schema.json": "seed", "mlkem_keygen_seed_test_schema.json": "keygen"}
ACCEPTABLE_COUNTS = ("E11", "E12")


def load(vect, wyche):
    kem, dsa = [], []
    for n in ("512", "768", "1024"):
        for suf in ("test", "encaps_test", "keygen_seed_test", "semi_expanded_decaps_test"):
            kem.append(("W", os.path.join(wyche, "mlkem_%s_%s.json" % (n, suf))))
        kem.append(("E3", os.path.join(vect, "e3", "mlkem_%s_encaps_sparse_modulus_test.json" % n)))
        kem.append(("E2c", os.path.join(vect, "e2c", "mlkem_%s_semi_expanded_decaps_hash_check_test.json" % n)))
        kem.append(("E11", os.path.join(vect, "e11", "mlkem_%s_semi_expanded_decaps_rounding_test.json" % n)))
        kem.append(("E12", os.path.join(vect, "e12", "mlkem_%s_semi_expanded_decaps_every_w_test.json" % n)))
    for p in ("44", "65", "87"):
        dsa.append(("W", os.path.join(wyche, "mldsa_%s_verify_test.json" % p)))
        dsa.append(("E4", os.path.join(vect, "e4", "mldsa_%s_verify_lanes_test.json" % p)))
        dsa.append(("E10", os.path.join(vect, "e10", "mldsa_%s_verify_domain_test.json" % p)))
        dsa.append(("E13", os.path.join(vect, "e13", "mldsa_%s_verify_decompose_test.json" % p)))
    return kem, dsa


def kem_run(kind, ps, t, o):
    """(obtained, expected); obtained None = rejects."""
    x = lambda key: bytes.fromhex(t.get(key, ""))
    if kind == "encaps":
        return CK.encaps(ps, x("ek"), x("m"), o), (x("K"), x("c"))
    if kind == "decaps":
        return CK.decaps(ps, x("dk"), x("c"), o), x("K")
    s = x("seed")
    if len(s) != 64:
        return None, None
    ek, dk = CK.keygen(ps, s[:32], s[32:], o)
    if kind == "keygen":
        return (ek, dk), (x("ek"), x("dk"))
    K = CK.decaps(ps, dk, x("c"), o)
    return (None if K is None else ((ek if "ek" in t else b""), K)), (x("ek"), x("K"))


def task(arg):
    alg, col, path, mi, o = arg
    d = json.load(open(path, encoding="utf-8"))
    n = fp = fn = err = 0
    first = ""
    for g in d["testGroups"]:
        ps = g.get("parameterSet") or d.get("algorithm")
        if alg == "dsa":
            ps = "ML-DSA-" + os.path.basename(path).split("_")[1]
            pk = bytes.fromhex(g["publicKey"])
        for t in g["tests"]:
            acceptable = t["result"] == "acceptable"
            if acceptable and col not in ACCEPTABLE_COUNTS:
                continue
            n += 1
            try:
                if alg == "kem":
                    got, expected = kem_run(TYPES[d["schema"]], ps, t, o)
                    if acceptable:
                        bad = "FN" if (got is not None and got != expected) else ""
                    elif t["result"] != "valid":
                        bad = "FP" if got is not None else ""
                    else:
                        bad = "FN" if got != expected else ""
                else:
                    got = CD.verify(ps, pk, bytes.fromhex(t["msg"]), bytes.fromhex(t.get("ctx", "")), bytes.fromhex(t["sig"]), o)
                    bad = ("FP" if got else "") if t["result"] != "valid" else ("" if got else "FN")
            except Exception as e:           # the mutant breaks: counted apart, it is not a detection
                err += 1
                continue
            if bad == "FP":
                fp += 1
            elif bad == "FN":
                fn += 1
            if bad and not first:
                first = "%s tcId %s: %s" % (os.path.basename(path)[:-5], t["tcId"], t.get("comment", "")[:70])
    return alg, col, mi, n, fp, fn, err, first


def table(title, alg, cols, mutants, res, ours):
    t, ex = {}, {}
    for a, col, mi, n, fp, fn, err, first in res:
        if a != alg:
            continue
        e = t.setdefault(mi, {}).setdefault(col, [0, 0, 0, 0])
        e[0] += n; e[1] += fp; e[2] += fn; e[3] += err
        if first and col != "W":
            ex.setdefault(mi, first)
    names = ["W"] + ours
    print("## %s" % title)
    print()
    print("Each cell: accepts invalid / rejects valid or gives another result / breaks (FP/FN/ERR).")
    print()
    print("| Blind mutant | Fault it represents | %s | Detected by |" % " | ".join(names))
    print("|---|---|%s---|" % ("---|" * len(names)))
    summary = {"only W": 0, "only ours": 0, "both": 0, "none": 0}
    for i, (mn, what, o) in enumerate(mutants):
        x = t[i]
        det = {k: x[k][1] + x[k][2] for k in names}
        if i == 0:
            who = "control OK" if sum(det.values()) + sum(x[k][3] for k in names) == 0 else "CONTROL FAILED"
        else:
            p = sum(det[k] for k in ours)
            who = "both" if det["W"] and p else "only W" if det["W"] else "only ours" if p else "none"
            summary[who] += 1
        print("| %s | %s | %s | %s |" % (mn, what.replace("|", "\\|"), " | ".join("%d/%d/%d" % tuple(x[k][1:]) for k in names),
                                     who.upper() if who == "none" else who))
    print()
    print("Vectors per collection: " + ", ".join("%s %d" % (k, t[0][k][0]) for k in names))
    print("Blind mutants: %d. %s" % (len(mutants) - 1, "; ".join("%s: %d" % kv for kv in summary.items())))
    print()
    return summary


def main(vect, wyche, processes):
    kem, dsa = load(vect, wyche)
    mk = [("clean version", "control: must give 0 everywhere", {})] + list(CK.MUTANTS)
    md = [("clean version", "control: must give 0 everywhere", {})] + list(CD.MUTANTS)
    args = [("kem", c, r, i, m[2]) for c, r in kem for i, m in enumerate(mk)]
    args += [("dsa", c, r, i, m[2]) for c, r in dsa for i, m in enumerate(md)]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(task, args, chunksize=1)
    print("# Blind mutants: which vectors detect them")
    print()
    print("Mutants written without access to any test vector (blind/; method and self-test in the header of this script")
    print("and in blind/selftest.txt). Output of `python3 -B measurements/mutants_blind.py vectors <Wycheproof testvectors_v1> 8`.")
    print()
    a = table("ML-KEM", "kem", kem, mk, res, ["E3", "E2c", "E11", "E12"])
    b = table("ML-DSA, verification", "dsa", dsa, md, res, ["E4", "E10", "E13"])
    tot = {k: a[k] + b[k] for k in a}
    print("Total: %d blind mutants. %s" % (sum(tot.values()), "; ".join("%s: %d" % kv for kv in tot.items())))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 8)
