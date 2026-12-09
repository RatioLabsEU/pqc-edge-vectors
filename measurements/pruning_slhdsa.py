#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Vector quality: pruning of E1 and E7 (SLH-DSA), the smallest subset that detects the same faults.

For each parameter set we compute which mutants (the always-active ones and the lenient ones of mutants_slhdsa.py)
each of our vectors detects, and a greedy algorithm chooses the fewest vectors that detect everything the whole
collection detects. "acceptable" vectors do not enter the computation (the standard does not fix their result): they
are counted apart, because their use is a different one.

It is a bound, not a recipe: a vector may deserve to stay even if no mutant of the list tells it apart.

Usage:  pruning_slhdsa.py <vectors/> [processes] [parameter set ...]
Writes the chosen vectors of each parameter set to pruning_slhdsa.json, next to this script.
"""
import glob
import json
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutants_slhdsa as MU

ALL = MU.MUTANTS + MU.LENIENT


def cases(vect, pset):
    out = []
    for fam, pattern, pre in (("E1", "e1/*_verify_test.json", False), ("E7", "e7/hash_slh_dsa_*_verify_test.json", True)):
        for f in sorted(glob.glob(os.path.join(vect, pattern))):
            d = json.load(open(f, encoding="utf-8"))
            if d["algorithm"] != pset:
                continue
            for g in d["testGroups"]:
                for t in g["tests"]:
                    out.append((fam, t["tcId"], "hash" if pre else "pure", g.get("hashAlg") or g.get("sha"),
                                g["publicKey"], t["msg"], t.get("ctx", ""), t["sig"], t["result"],
                                t.get("comment", "")))
    return out


def task(arg):
    vect, pset, mi = arg
    mn, o, _ = ALL[mi]
    s = MU.M(pset, o)
    ok = MU.M(pset, {}) if o.get("lax") else None
    kills = []
    for fam, tc, mode, ha, pk, msg, ctx, sig, res, com in cases(vect, pset):
        if res == "acceptable":
            continue
        pk, msg, ctx, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(ctx), bytes.fromhex(sig)
        try:
            ver = lambda x: x.hash_verify(msg, sig, ctx, ha, pk) if mode == "hash" else x.verify(msg, sig, ctx, pk)
            got = ver(s)
            if ok is not None and not got:
                got = ver(ok)
        except Exception:
            continue
        if bool(got) != (res == "valid"):
            kills.append((fam, tc))
    return pset, mi, kills


def main(vect, processes, sets):
    sets = sets or list(MU.R.PARAMS)
    args = [(vect, j, mi) for j in sets for mi in range(len(ALL))]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(task, args, chunksize=1)
    print('| Parameter set | Vectors | Signature bytes | "Acceptable" | Mutants detected | Smallest set that detects the same | Its bytes | Saving |')
    print("|---|---|---|---|---|---|---|---|")
    tot = [0, 0, 0, 0]
    detail = {}
    chosen_all = {}
    for j in sets:
        cs = cases(vect, j)
        weight = {(c[0], c[1]): len(c[7]) // 2 for c in cs}
        acc = sum(1 for c in cs if c[8] == "acceptable")
        kills = {mi: set(m) for jj, mi, m in res if jj == j and m}
        pending = set(kills)
        chosen = []
        while pending:
            best = max(weight, key=lambda v: (sum(1 for mi in pending if v in kills[mi]), -weight[v]))
            covers = {mi for mi in pending if best in kills[mi]}
            if not covers:
                break
            chosen.append(best)
            pending -= covers
        b0 = sum(weight.values())
        b1 = sum(weight[v] for v in chosen)
        tot[0] += len(cs); tot[1] += b0; tot[2] += len(chosen); tot[3] += b1
        com = {(c[0], c[1]): c[9] for c in cs}
        detail[j] = ["%s %d: %s" % (v[0], v[1], com[v][:90]) for v in chosen]
        chosen_all[j] = [[v[0], v[1]] for v in chosen]
        print("| %s | %d | %d | %d | %d of %d | %d | %d | %d %% |" % (
            j, len(cs), b0, acc, len(kills), len(ALL), len(chosen), b1, round(100 * (1 - b1 / b0))))
    print("| **Total** | %d | %d | | | %d | %d | %d %% |" % (tot[0], tot[1], tot[2], tot[3], round(100 * (1 - tot[3] / tot[1]))))
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pruning_slhdsa.json"), "w", encoding="utf-8") as f:
        json.dump(chosen_all, f, indent=1)
    print()
    j = sets[0]
    print("Vectors chosen in %s:" % j)
    for x in detail[j]:
        print("- " + x)


if __name__ == "__main__":
    a = sys.argv[1:]
    main(a[0], int(a[1]) if len(a) > 1 else 8, a[2:])
