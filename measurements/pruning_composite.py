#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Vector quality: pruning of E8 (composite signatures). How many vectors of each file are needed to detect the same
injected faults as the whole file (mutants_composite.py), and which ones.

Greedy cover over the "mutant × vector" matrix: each step picks the vector that detects the most mutants not yet
detected. It is an upper bound on the minimum, not the exact minimum. The "acceptable" vectors do not take part: by
definition they detect nothing; whether they stay or go is decided by another criterion.

A limit to keep in mind: the pruning is relative to THIS list of mutants, written by the authors of the vectors. A
vector that is "redundant" here may be the only one that detects a fault we did not think of.

Usage:  pruning_composite.py <vectors/> [processes]      Writes pruning_composite.json next to this script.
"""
import json
import multiprocessing
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mutants_composite as M

C = M.C


def task(arg):
    name, path = arg
    c = C.Composite(name)
    d = json.load(open(path, encoding="utf-8"))
    vs = []
    for g in d["testGroups"]:
        pk = bytes.fromhex(g["publicKey"])
        for t in g["tests"]:
            if t["result"] != "acceptable":
                vs.append((t["tcId"], pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["ctx"]), bytes.fromhex(t["sig"]),
                           t["result"], t["comment"], t["flags"]))
    memo = {}
    kills = {}                                            # tcId -> mutants it detects
    for mi, (_cl, _mn, o) in enumerate(M.MUTANTS):
        for tc, pk, msg, ctx, sig, expected, _com, _fl in vs:
            got = M.verify_m(c, o, pk, msg, sig, ctx, memo)
            if got != (expected == "valid"):
                kills.setdefault(tc, set()).add(mi)
    everything = set().union(*kills.values()) if kills else set()
    missing, chosen = set(everything), []
    while missing:
        tc = max(sorted(kills), key=lambda t: len(kills[t] & missing))
        chosen.append((tc, sorted(kills[tc] & missing)))
        missing -= kills[tc]
    info = {tc: (res, com, fl) for tc, _pk, _m, _c, _s, res, com, fl in vs}
    return name, len(vs), len(everything), [(tc, info[tc][0], info[tc][1], n) for tc, n in chosen]


def main(vect, processes):
    args = [(n, os.path.join(vect, "e8", "composite_" + n.lower().replace("-", "_") + "_verify_test.json")) for n in C.ALGS]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(task, args, chunksize=1)
    output = {}
    print("| Algorithm | Vectors with a fixed result | Mutants the file detects | Vectors that suffice |")
    print("|---|---|---|---|")
    tot = [0, 0]
    for name, n, nm, chosen in res:
        print("| %s | %d | %d of %d | %d |" % (name, n, nm, len(M.MUTANTS), len(chosen)))
        tot[0] += n
        tot[1] += len(chosen)
        output[name] = [tc for tc, _r, _c, _n in chosen]
    print()
    print("Total: %d vectors with a fixed result; %d (%.0f %%) suffice to detect the same %d mutants."
          % (tot[0], tot[1], 100.0 * tot[1] / tot[0], len(M.MUTANTS)))
    print()
    name, n, nm, chosen = res[3]
    print("Example, %s (in the order the cover picks them; in parentheses, the new mutants each one detects):" % name)
    print()
    for tc, r, com, new in chosen:
        print("- tcId %d (%s, %d): %s" % (tc, r, len(new), com[:110]))
    with open(os.path.join(HERE, "pruning_composite.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(output, indent=1) + "\n")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 8)
