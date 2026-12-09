# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""How the E10 candidates (tcIds 7, 17 and 18) relate to the Wycheproof ML-DSA verify vectors.

  A. Wycheproof hint tests: flags, comments and, where the counters are in range, which bytes of the hint padding
     (positions from the last counter to omega - 1) are non-zero.
  B. Wycheproof tests that carry a ctx field.
  C. Which measured faults each E10 vector detects, one vector at a time: the 24 blind ML-DSA mutants
     (measurements/blind/blind_mldsa.py) on all 18 vectors of each E10 file, and the general, lenient and real rounds
     of measurements/mutants_mldsa.py on tcIds 7, 17 and 18. The W cell of each fault is copied from the measurement
     tables (mutants_blind.md, mutants_mldsa.md, mutants_mldsa_lenient.md, mutants_mldsa_real.md).
  D. The hint-padding faults run on the Wycheproof files before and after the merge.

Nothing is written; the report goes to standard output.
Usage: python3 -B compare_with_wycheproof.py <pqc-edge-vectors root> <original testvectors_v1> <merged testvectors_v1>
Standard library only. Run with -B so that no __pycache__ is written into the pqc-edge-vectors tree.
"""
import json
import multiprocessing
import os
import re
import sys

PARAMS = {"44": (4, 80, 2420), "65": (6, 55, 3309), "87": (8, 75, 4627)}     # k, omega, signature bytes
CANDIDATES = (7, 17, 18)
ROOT = None
CD = MM = None


def setup(root):
    global ROOT, CD, MM
    ROOT = root
    sys.path.insert(0, os.path.join(root, "measurements", "blind"))
    sys.path.insert(0, os.path.join(root, "measurements"))
    import blind_mldsa
    import mutants_mldsa
    CD, MM = blind_mldsa, mutants_mldsa


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ranges(xs):
    out, i = [], 0
    while i < len(xs):
        j = i
        while j + 1 < len(xs) and xs[j + 1] == xs[j] + 1:
            j += 1
        out.append(str(xs[i]) if i == j else "%d-%d" % (xs[i], xs[j]))
        i = j + 1
    return ",".join(out) or "none"


def section_a(wyche):
    print("## A. Wycheproof hint tests (InvalidHintsEncoding, or 'hint' in the comment)")
    for ps in ("44", "65", "87"):
        k, omega, nsig = PARAMS[ps]
        d = load(os.path.join(wyche, "mldsa_%s_verify_test.json" % ps))
        for g in d["testGroups"]:
            for t in g["tests"]:
                if "InvalidHintsEncoding" not in t["flags"] and "hint" not in t["comment"].lower():
                    continue
                sig = bytes.fromhex(t["sig"])
                y = sig[nsig - omega - k:] if len(sig) == nsig else b""
                if not y:
                    pad = "signature of another length"
                elif any(y[omega + i] > omega or (i and y[omega + i] < y[omega + i - 1]) for i in range(k)):
                    pad = "counters out of range or decreasing: padding not defined"
                else:
                    used = y[omega + k - 1]
                    nz = [j for j in range(used, omega) if y[j]]
                    pad = "indices in use %d of %d; non-zero padding bytes at %s%s" % (
                        used, omega, ranges(nz), (" (values %s)" % sorted(set(y[j] for j in nz))) if nz else "")
                print("ML-DSA-%s tcId %d [%s] %s %s | %s | %s" % (ps, t["tcId"], g["source"]["name"], t["result"],
                                                             t["flags"], t["comment"], pad))
    print()


def section_b(wyche):
    print("## B. Wycheproof tests with a ctx field")
    for ps in ("44", "65", "87"):
        d = load(os.path.join(wyche, "mldsa_%s_verify_test.json" % ps))
        n = 0
        for g in d["testGroups"]:
            for t in g["tests"]:
                n += 1
                if "ctx" not in t:
                    continue
                ctx = bytes.fromhex(t["ctx"])
                print("ML-DSA-%s tcId %d [%s] %s %s | ctx %d bytes, zero bytes: %d | %s"
                      % (ps, t["tcId"], g["source"]["name"], t["result"], t["flags"], len(ctx), ctx.count(0),
                         t["comment"]))
        print("ML-DSA-%s: %d tests in all" % (ps, n))
    print()


def md_w_cells(name, section=None):
    """Mutant name -> (W cell, 'Detected by' cell) from a measurement table."""
    cells, on = {}, section is None
    with open(os.path.join(ROOT, "measurements", name), encoding="utf-8") as f:
        for line in f:
            if section and line.startswith("## "):
                on = line.strip() == section
            if on and line.startswith("| ") and not line.startswith("|---"):
                c = [x.strip() for x in re.split(r"(?<!\\)\|", line.strip().strip("|"))]      # a cell may hold an escaped bar
                cells[c[0]] = (c[2], c[-1])
    return cells


def blind_task(arg):
    mi, ps, = arg
    _, _, o = ([("clean version", "", {})] + list(CD.MUTANTS))[mi]
    d = load(os.path.join(ROOT, "vectors", "e10", "mldsa_%s_verify_domain_test.json" % ps))
    g = d["testGroups"][0]
    pk = bytes.fromhex(g["publicKey"])
    hits = []
    for t in g["tests"]:
        try:
            got = CD.verify("ML-DSA-" + ps, pk, bytes.fromhex(t["msg"]), bytes.fromhex(t.get("ctx", "")),
                               bytes.fromhex(t["sig"]), o)
        except Exception:
            hits.append((t["tcId"], "ERR"))
            continue
        if got != (t["result"] == "valid"):
            hits.append((t["tcId"], "FP" if got else "FN"))
    return mi, ps, hits


def mm_task(arg):
    rnd, mi, ps = arg
    _, o, _ = getattr(MM, rnd)[mi]
    s = MM.R.MLDSA("ML-DSA-" + ps)
    d = load(os.path.join(ROOT, "vectors", "e10", "mldsa_%s_verify_domain_test.json" % ps))
    g = d["testGroups"][0]
    pk = bytes.fromhex(g["publicKey"])
    hits = []
    for t in g["tests"]:
        if t["tcId"] not in CANDIDATES:
            continue
        a = (pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]), bytes.fromhex(t.get("ctx", "")))
        try:
            got = MM.verify(s, a[0], a[1], a[2], a[3], o, None)
            if o.get("lax") and not got:               # lenient verifier, as in mutants_mldsa.task
                got = MM.verify(s, a[0], a[1], a[2], a[3], {}, None)
        except Exception:
            hits.append((t["tcId"], "ERR"))
            continue
        if got != (t["result"] == "valid"):
            hits.append((t["tcId"], "FP" if got else "FN"))
    return rnd, mi, ps, hits


def merged_task(arg):
    label, path, kind, o = arg
    d = load(path)
    ps = os.path.basename(path).split("_")[1]
    s = MM.R.MLDSA("ML-DSA-" + ps) if kind == "mm" else None
    fp = fn = err = 0
    who = []
    for g in d["testGroups"]:
        pk = bytes.fromhex(g["publicKey"])
        for t in g["tests"]:
            msg, sig, ctx = bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]), bytes.fromhex(t.get("ctx", ""))
            try:
                got = CD.verify("ML-DSA-" + ps, pk, msg, ctx, sig, o) if kind == "blind" else \
                    MM.verify(s, pk, msg, sig, ctx, o, None)
            except Exception:
                err += 1
                continue
            if got != (t["result"] == "valid"):
                if got:
                    fp += 1
                else:
                    fn += 1
                who.append(t["tcId"])
    return label, os.path.basename(path), fp, fn, err, who


def show(title, names, w_cells, results):
    print(title)
    print("fault | E10 vectors that detect it (tcId:FP/FN/ERR per set) | W cell in the table | 'Detected by' in the table")
    for mi, nm in enumerate(names):
        per = ["%s: %s" % (ps, " ".join("%d:%s" % h for h in results.get((mi, ps), [])) or "-") for ps in ("44", "65", "87")]
        if not any(results.get((mi, ps)) for ps in ("44", "65", "87")):
            continue
        w, by = w_cells.get(nm, ("?", "?"))
        print("%s | %s | W %s | %s" % (nm, "; ".join(per), w, by))
    print()


def main(root, wyche, merged, procs=8):
    setup(root)
    section_a(wyche)
    section_b(wyche)

    with multiprocessing.Pool(procs, initializer=setup, initargs=(root,)) as pool:
        blind_names = ["clean version"] + [m[0] for m in CD.MUTANTS]
        res = pool.map(blind_task, [(mi, ps) for mi in range(len(blind_names)) for ps in ("44", "65", "87")], chunksize=1)
        br = {(mi, ps): hits for mi, ps, hits in res}
        rounds = [("MUTANTS", "mutants_mldsa.md"), ("LENIENT", "mutants_mldsa_lenient.md"), ("REAL", "mutants_mldsa_real.md")]
        args = [(rnd, mi, ps) for rnd, _ in rounds for mi in range(len(getattr(MM, rnd))) for ps in ("44", "65", "87")]
        mr = {}
        for rnd, mi, ps, hits in pool.map(mm_task, args, chunksize=1):
            mr.setdefault(rnd, {})[(mi, ps)] = hits

        print("## C. Measured faults that E10 vectors detect, vector by vector")
        print("(only faults that some E10 vector detects are listed; FP = accepts an invalid vector, FN = rejects a valid one)")
        print()
        show("### Blind ML-DSA mutants (blind_mldsa.MUTANTS), all 18 E10 vectors per set; W from mutants_blind.md",
             blind_names, md_w_cells("mutants_blind.md", "## ML-DSA, verification"), br)
        for rnd, md in rounds:
            names = [m[0] for m in getattr(MM, rnd)]
            show("### mutants_mldsa.%s, E10 tcIds 7, 17, 18 only; W from %s" % (rnd, md), names, md_w_cells(md), mr[rnd])
        for tc in CANDIDATES:
            found = sorted({blind_names[mi] for (mi, ps), h in br.items() for x in h if x[0] == tc} |
                           {getattr(MM, rnd)[mi][0] for rnd in mr for (mi, ps), h in mr[rnd].items() for x in h if x[0] == tc})
            print("E10 tcId %d detects: %s" % (tc, "; ".join(found) if found else "no measured fault"))
        print()

        print("## D. Hint-padding faults on the Wycheproof files, before and after the merge")
        faults = [("blind hint_padding_skips_last", "blind", {"hint_padding_skips_last": True}),
                  ("blind hint_no_zero_padding", "blind", {"hint_no_zero_padding": True}),
                  ("mutants_mldsa 'hint: padding not checked'", "mm", {"hint_no_padding": 1})]
        args = [(lab + " | " + when, os.path.join(base, "mldsa_%s_verify_test.json" % ps), kind, o)
                for lab, kind, o in faults for when, base in (("before", wyche), ("after", merged))
                for ps in ("44", "65", "87")]
        for label, name, fp, fn, err, who in pool.map(merged_task, args, chunksize=1):
            print("%s | %s | FP/FN/ERR %d/%d/%d | tcIds %s" % (label, name, fp, fn, err, who or "-"))
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3]))
