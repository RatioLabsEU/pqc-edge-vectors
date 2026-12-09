#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""What C2SP/wycheproof pull request 291 ("mldsa: expand verification boundary coverage", 21 vectors, head commit
6785171fb7; third-party work, not merged) adds, and what it leaves uncovered, compared with E4 and E10.

The idea of the long-context vectors of E10 (contexts of 257 and 512 bytes, signed with the length byte reduced
modulo 256) comes from that pull request.

Same method as mutants_mldsa.py, with all its fault lists (general, fine, lenient and real) and a few more aimed at
what that pull request says it covers: an inclusive comparison of the norm in only part of z, and a check of the
context length that looks only at the value 256 or at bit 8. Columns:

  W     Wycheproof at the pinned commit (without the pull request)
  P291  only the 21 new vectors of the pull request
  E4    ours, by lane (vectors/e4/)
  E10   ours, domain separation, context and UseHint (vectors/e10/)
  E7    ours, HashML-DSA (vectors/e7/), so that the pre-hash faults do not come out as "nobody"

The P291 vectors are not part of this repository. To obtain them, take testvectors_v1/mldsa_{44,65,87}_verify_test.json
at commit 6785171fb7 of https://github.com/C2SP/wycheproof (the head of pull request 291) and keep in each file only
the tests whose tcId is greater than the last tcId of the same file at the pinned Wycheproof commit (c0cfeee06548),
dropping the test groups left empty (7 tests per parameter set). Save them in one directory as
only_new_mldsa_{44,65,87}_verify_test.json.

Usage:  compare_pr291.py <vectors/> <wycheproof/testvectors_v1> <directory with only_new_mldsa_*_verify_test.json> [processes]
"""
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutants_mldsa as M

NEW = [("norm inclusive from polynomial 1", {"norm_le_from": 1}, 'the fault that pull request 291 simulates: strict in z[0], "<=" in the rest')]
NEW += [("norm inclusive only in z[%s]" % ("last" if i < 0 else i), {"norm_le_poly": i}, '"<=" in a single polynomial')
        for i in (0, 1, 2, 3, -1)]
NEW += [("norm inclusive only in lane %d of 16" % j, {"norm_le_lane16": j}, '"<=" in one vector lane')
        for j in (0, 7, 15)]
NEW += [("context: only the length 256 is rejected", {"ctx_only_256": 1}, "257 or more passes, with the length modulo 256"),
        ("context: only bit 8 of the length is checked", {"ctx_bit8": 1}, "512 passes, with the length modulo 256")]
COLS = ("W", "P291", "E4", "E10", "E7")


def main(vect, wyche, pr, processes):
    cols = []
    for p in ("44", "65", "87"):
        n = "ML-DSA-" + p
        cols += [("W", n, os.path.join(wyche, "mldsa_%s_verify_test.json" % p), None),
                 ("P291", n, os.path.join(pr, "only_new_mldsa_%s_verify_test.json" % p), None),
                 ("E4", n, os.path.join(vect, "e4", "mldsa_%s_verify_lanes_test.json" % p), None),
                 ("E10", n, os.path.join(vect, "e10", "mldsa_%s_verify_domain_test.json" % p), None),
                 ("E7", n, os.path.join(vect, "e7", "hash_ml_dsa_%s_verify_test.json" % p), "hash")]
    lists = [("general", M.MUTANTS), ("fine", M.FINE), ("lenient", M.LENIENT), ("real", M.REAL), ("new", NEW)]
    everything = [("-", ("reference without fault", {}, "control"))] + [(cl, m) for cl, l in lists for m in l]
    args = [(c, (i, m)) for i, (_cl, m) in enumerate(everything) for c in cols]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(M.task, args, chunksize=4)
    table = {}
    for mi, col, _name, n, fp, fn, err, _t, _d in res:
        e = table.setdefault(mi, {}).setdefault(col, [0, 0, 0, 0])
        e[0] += n; e[1] += fp; e[2] += fn; e[3] += err
    cell = lambda x: "%d/%d/%d" % (x[1], x[2], x[3])
    print("Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).")
    print()
    print("| List | Mutant | W | P291 | E4 | E10 | E7 | What pull request 291 changes |")
    print("|---|---|---|---|---|---|---|---|")
    count = {}
    for i, (cl, (mn, _o, _q)) in enumerate(everything):
        t = table[i]
        d = {k: t[k][1] + t[k][2] for k in COLS}
        if i == 0:
            what = "control OK" if not any(sum(t[k][1:]) for k in COLS) else "CONTROL WRONG"
        else:
            ours = d["E4"] + d["E10"] + d["E7"]
            if d["W"]:
                what = "already detected by Wycheproof"
            elif d["P291"] and ours:
                what = "new in Wycheproof; ours already detected it"
            elif d["P291"]:
                what = "**only pull request 291**"
            elif ours:
                what = "**still only ours**"
            else:
                what = "NOBODY"
            count[what] = count.get(what, 0) + 1
        print("| %s | %s | %s | %s | %s | %s | %s | %s |" % (cl, mn, cell(t["W"]), cell(t["P291"]), cell(t["E4"]),
                                                          cell(t["E10"]), cell(t["E7"]), what))
    print()
    print('Vectors (excluding "acceptable"): ' + ", ".join("%s %d" % (k, table[0][k][0]) for k in COLS))
    print("Mutants: %d. %s" % (len(everything) - 1, "; ".join("%s: %d" % kv for kv in sorted(count.items()))))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 8)
