# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Runs every test of the merged Wycheproof files mldsa_{44,65,87}_verify_test.json through our reference verifier.

Same reading of a Wycheproof verify file as generators/selftest_mldsa.py of pqc-edge-vectors (msg, ctx, sig of each
test; publicKey of its group), without the sign_seed part. Every test, old and new, must get its expected result.
The tests of the group with our source are also listed one by one.

Usage: python3 -B selftest_merged.py <merged testvectors_v1 directory> <pqc-edge-vectors generators directory>
Exit code 1 if any test gets another result. Standard library only (mldsa_ref.py is standard library only).
"""
import json
import os
import sys

OUR_SOURCE = "github/RatioLabsEU/pqc-edge-vectors/hint-padding"


def main(d, generators):
    sys.path.insert(0, generators)
    import mldsa_ref as R

    bad = 0
    for ps in ("44", "65", "87"):
        s = R.MLDSA("ML-DSA-" + ps)
        name = "mldsa_%s_verify_test.json" % ps
        with open(os.path.join(d, name), encoding="utf-8") as f:
            data = json.load(f)
        n = wrong = 0
        counts = {}
        ours = []
        for g in data["testGroups"]:
            pk = bytes.fromhex(g["publicKey"])
            for t in g["tests"]:
                n += 1
                got = s.verify(pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]), bytes.fromhex(t.get("ctx", "")))
                ok = got == (t["result"] == "valid")
                counts[t["result"]] = counts.get(t["result"], 0) + 1
                if not ok:
                    wrong += 1
                    print("  MISMATCH %s tcId %d: expected %s, verifier says %s; %s"
                          % (name, t["tcId"], t["result"], got, t["comment"][:70]))
                if g["source"]["name"] == OUR_SOURCE:
                    ours.append("  new test tcId %d (%s): expected %s, verifier says %s -> %s; flags %s"
                                % (t["tcId"], g["source"]["name"] + " " + g["source"]["version"], t["result"],
                                   "accept" if got else "reject", "OK" if ok else "MISMATCH", t["flags"]))
        print("%s: numberOfTests %d, %d tests run (%s), %d mismatches"
              % (name, data["numberOfTests"], n, ", ".join("%d %s" % (v, k) for k, v in sorted(counts.items())), wrong),
              flush=True)
        for line in ours:
            print(line)
        bad += wrong
    print("total mismatches:", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
