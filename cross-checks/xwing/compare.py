# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Compares the output of an X-Wing adapter with the expected results.
Adapter output, one line per vector:  D <tcId> <K hex | ERR[:why]>   and   E <tcId> <c hex>:<K hex> | ERR[:why]
Usage: compare.py <vectors text file> <adapter output> <name> [e14 directory]"""
import collections
import json
import os
import sys

T, R, name = sys.argv[1], sys.argv[2], sys.argv[3]
E = sys.argv[4] if len(sys.argv) > 4 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "vectors", "e14")
com = {}
for kind, f in (("D", "xwing_decaps_test.json"), ("E", "xwing_encaps_test.json")):
    for g in json.load(open(os.path.join(E, f), encoding="utf-8"))["testGroups"]:
        for t in g["tests"]:
            com[(kind, str(t["tcId"]))] = t["comment"]
got = {}
for l in open(R):
    p = l.split()
    if len(p) >= 3 and p[0] in ("D", "E"):
        got[(p[0], p[1])] = p[2]
c = collections.Counter()
why = collections.Counter()
bad = []
for l in open(T):
    p = l.split()
    kind, tc, res = p[0], p[1], p[2]
    want = p[5].lower() if kind == "D" else (p[5] + ":" + p[6]).lower()
    g = got.get((kind, tc), "MISSING")
    err = g.startswith("ERR")
    if g == "MISSING":
        st = "no result"
    elif res == "invalid":
        st = "ok" if err else "INVALID ACCEPTED"
    elif res == "valid":
        st = "ok" if g.lower() == want else ("valid refused" if err else "DIFFERENT RESULT")
    else:
        st = "returns K" if g.lower() == want else ("refuses" if err else "DIFFERENT RESULT")
    c[(kind, res, st)] += 1
    if err:
        why[(kind, res, g)] += 1
    if st not in ("ok", "returns K", "refuses"):
        bad.append((kind, tc, res, st, g[:40], com[(kind, tc)][:110]))
print("== %s" % name)
for kind, label in (("D", "decapsulation"), ("E", "encapsulation")):
    print("   %s: " % label + "; ".join("%s %s: %d" % (r, s, n) for (k, r, s), n in sorted(c.items()) if k == kind))
    w = ["%s %s: %d" % (r, g, n) for (k, r, g), n in sorted(why.items()) if k == kind]
    if w:
        print("      reasons the adapter gives: " + "; ".join(w))
for b in bad:
    print("   %s tcId %s (%s) %s [%s]  %s" % b)
