"""Summarizes the result of one E9 adapter: the expected result against the one obtained.

Usage: summarize_lms.py <vectors_lms.txt> <res.txt> <name> <e9 directory> [--rfc8554-files] [--sha256-files]
                        [--against <res.txt> <name>]

  <vectors_lms.txt>  the file written by to_text_lms.py (it carries the expected result of each vector)
  <res.txt>          the output of the adapter: "<id> <status>" per line
  --rfc8554-files    also print the counts over the five files of RFC 8554 only (SHA-256, m = 32: w1 w2 w4 w8 multi)
  --sha256-files     also print the counts over the files without SHAKE256 (for an implementation without SHAKE256)
  --against          also count the vectors whose status (before any ":") differs from another result file

A status "invalid:<detail>" (an exception, a panic, an error code) counts as a rejection, and so does "keyreject".
Standard library only.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import collections
import glob
import json
import os
import re
import sys


def short(p):
    b = os.path.basename(p).replace("hss_lms_sha256_m32_", "").replace("_verify_test.json", "")
    return {"h5_w1": "w1", "h5_w2": "w2", "h5_w4": "w4", "h5_w8": "w8", "multilevel": "multi"}.get(b, b)


def st(s):
    return s.split(":")[0]


def counts(ids, exp, res):
    c = collections.Counter((exp[i], st(res.get(i, "MISSING"))) for i in ids)
    return ("valid: accepted %d, rejected %d | invalid: rejected %d, ACCEPTED %d | acceptable: accepted %d, rejected %d"
            " | not applicable %d | no result %d" % (
                c[("valid", "valid")], sum(n for (e, o), n in c.items() if e == "valid" and o in ("invalid", "keyreject")),
                sum(n for (e, o), n in c.items() if e == "invalid" and o in ("invalid", "keyreject")),
                c[("invalid", "valid")], c[("acceptable", "valid")],
                sum(n for (e, o), n in c.items() if e == "acceptable" and o in ("invalid", "keyreject")),
                sum(n for (e, o), n in c.items() if o == "na"), sum(n for (e, o), n in c.items() if o == "MISSING")))


def kind(s):
    s = re.sub(r"LMOTS_\w+", "LMOTS_x", s)
    s = re.sub(r"LMS_\w+", "LMS_x", s)
    s = re.sub(r"0x[0-9A-Fa-f]+", "0x..", s)
    return re.sub(r"\d+", "N", s)[:140]


def main(argv):
    T, R, name, E = argv[:4]
    opts = argv[4:]
    exp = {l.split()[0]: l.split()[1] for l in open(T)}
    res = {l.split()[0]: l.split(None, 1)[1].strip() for l in open(R) if len(l.split()) > 1}
    info = {}
    for p in sorted(glob.glob(os.path.join(E, "*_verify_test.json"))):
        for g in json.load(open(p, encoding="utf-8"))["testGroups"]:
            for t in g["tests"]:
                info["%s#%d" % (short(p), t["tcId"])] = (t["comment"], ",".join(t.get("flags", [])))
    print("== %s: %d results" % (name, len(res)))
    print("   " + counts(list(exp), exp, res))
    subsets = []
    if "--rfc8554-files" in opts:
        subsets.append(("the RFC 8554 files (SHA-256, m = 32)", lambda i: i.split("#")[0] in ("w1", "w2", "w4", "w8", "multi")))
    if "--sha256-files" in opts:
        subsets.append(("the files without SHAKE256 (SHA-256 with m = 32 and m = 24, and the mixed file)",
                        lambda i: "shake" not in i.split("#")[0]))
    for label, cond in subsets:
        sub = [i for i in exp if cond(i)]
        print("   only the %d vectors of %s: %s" % (len(sub), label, counts(sub, exp, res)))
        det = collections.Counter("%s %s" % (exp[i], res[i]) for i in sub if ":" in res.get(i, ""))
        if det:
            print("     details there (expected result and status):", dict(det.most_common(8)))
    for title, cond in (("INVALID ACCEPTED", lambda i: exp[i] == "invalid" and st(res.get(i, "")) == "valid"),
                        ("valid rejected", lambda i: exp[i] == "valid" and st(res.get(i, "")) in ("invalid", "keyreject"))):
        L = [i for i in exp if cond(i)]
        if L:
            print("   %s (%d):" % (title, len(L)))
            for (k, fl), n in collections.Counter((kind(info[i][0]), info[i][1]) for i in L).most_common(12):
                print("     %3d [%s] %s" % (n, fl, k))
            print("     vectors: " + " ".join(L))
    det = collections.Counter(res[i] for i in res if ":" in res[i])
    if det:
        print("   details:", dict(det.most_common(8)))
    if "--against" in opts:
        k = opts.index("--against")
        other, oname = opts[k + 1], opts[k + 2]
        ref = {l.split()[0]: l.split(None, 1)[1].strip() for l in open(other) if len(l.split()) > 1}
        dif = [i for i in exp if st(res.get(i, "?")) != st(ref.get(i, "?"))]
        print("   vectors with a different status from %s: %d" % (oname, len(dif)))


if __name__ == "__main__":
    main(sys.argv[1:])
