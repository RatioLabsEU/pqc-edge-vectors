# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Compares the output of an XMSS adapter with the expected results of E15.
Adapter output, one line per vector:  <id> valid | invalid[:detail] | keyreject[:detail] | na[:why]
Usage: compare.py <vectors text file> <adapter output> <name> <e15 directory>"""
import collections
import glob
import json
import os
import sys

T, R, name, E = sys.argv[1:5]
info = {}
for path in glob.glob(os.path.join(E, "*_verify_test.json")):
    short = os.path.basename(path).replace("_verify_test.json", "")
    for g in json.load(open(path, encoding="utf-8"))["testGroups"]:
        for t in g["tests"]:
            info["%s#%d" % (short, t["tcId"])] = (t["flags"], t["comment"])
got = {}
for l in open(R, encoding="utf-8", errors="replace"):
    p = l.split()
    if len(p) >= 2:
        got[p[0]] = p[1]
c = collections.Counter()
acc = collections.defaultdict(collections.Counter)
bad = []
sets = collections.Counter()
for l in open(T):
    p = l.split()
    vid, res, ps = p[0], p[1], p[4]
    g = got.get(vid, "MISSING")
    kind = g.split(":")[0]
    if kind == "na":
        c[("na", g)] += 1
        continue
    sets[ps] += 1
    accepted = kind == "valid"
    if g == "MISSING":
        st = "no result"
    elif res == "valid":
        st = "ok" if accepted else "VALID REJECTED"
    elif res == "invalid":
        st = "ok" if not accepted else "INVALID ACCEPTED"
    else:
        st = "accepts" if accepted else "rejects"
        acc[info[vid][0][-1]][st] += 1
    c[(res, st)] += 1
    if st in ("no result", "VALID REJECTED", "INVALID ACCEPTED"):
        bad.append((vid, res, st, g, ",".join(info[vid][0]), info[vid][1][:120]))
print("== %s" % name)
print("   parameter sets run: %s" % (", ".join("%s (%d)" % kv for kv in sorted(sets.items())) or "none"))
print("   " + "; ".join("%s %s: %d" % (r, s, n) for (r, s), n in sorted(c.items()) if r != "na"))
if acc:
    print("   acceptable, by flag: " + "; ".join("%s %s" % (f, "/".join("%s %d" % kv for kv in sorted(v.items()))) for f, v in sorted(acc.items())))
na = collections.Counter()
for (r, why), n in c.items():
    if r == "na":
        na[why] += n
if na:
    print("   not run: " + "; ".join("%s %d" % kv for kv in sorted(na.items())))
for b in bad:
    print("   %s (%s) %s [%s] %s  %s" % b)
