"""E8: compares what each implementation did with the expected result.
Usage: compare.py <file written by to_text.py> <name>=<adapter output> ...
valid -> must verify; invalid -> must not verify (a key that does not load counts as a rejection);
acceptable -> what the implementation does is recorded. N = the implementation does not have that algorithm.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import collections
import sys

vect = [l.rstrip("\n").split("|") for l in open(sys.argv[1], encoding="utf-8")]
agree = collections.Counter()
for arg in sys.argv[2:]:
    name, path = arg.split("=", 1)
    try:
        out = {(c[0], c[1]): c[2] for c in (l.strip().split("|") for l in open(path, encoding="utf-8")) if len(c) == 3}
    except OSError:
        print("== %s: no output" % name)
        continue
    print("== %s" % name)
    tot = collections.Counter()
    for alg in sorted({v[0] for v in vect}):
        count, notes = collections.Counter(), []
        for a, _oid, tc, res, _pk, _m, _ctx, _s, com in (v for v in vect if v[0] == alg):
            r = out.get((a, tc), "?")
            if r == "N":
                count["not supported"] += 1
            elif r == "?":
                count["NO RESULT"] += 1
            elif res == "valid":
                if r == "V":
                    count["pass"] += 1
                    agree[(a, tc)] += 1
                else:
                    count["VALID REJECTED"] += 1
                    notes.append("VALID REJECTED tcId %s (%s) %s" % (tc, r, com[:110]))
            elif res == "invalid":
                if r in "FK":
                    count["pass"] += 1
                    agree[(a, tc)] += 1
                else:
                    count["INVALID ACCEPTED"] += 1
                    notes.append("INVALID ACCEPTED tcId %s %s" % (tc, com[:110]))
            else:
                what = {"V": "accepts", "F": "rejects", "K": "key not loaded"}[r]
                count["acceptable: " + what] += 1
                notes.append("acceptable tcId %s -> %s: %s" % (tc, what, com[:90]))
        tot.update(count)
        print("  %-40s %s" % (alg, "; ".join("%s=%d" % kv for kv in sorted(count.items()))))
        for n in notes:
            print("      " + n)
    print("  TOTAL %s" % "; ".join("%s=%d" % kv for kv in sorted(tot.items())))
fixed = [v for v in vect if v[3] != "acceptable"]
rep = collections.Counter(agree[(v[0], v[2])] for v in fixed)
print("== Vectors with a fixed result: %d. Implementations that agree with the expected result: %s"
      % (len(fixed), ", ".join("%d vectors with %d" % (n, k) for k, n in sorted(rep.items()))))
