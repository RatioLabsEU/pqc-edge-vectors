# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Converts the E15 JSON files into one line per vector for the adapters:

    <id> <expected result> <X|M> <OID of the parameter set under test> <parameter set> <public key> <message> <signature>

hex, '-' for an empty field; X = XMSS, M = XMSS^MT; <id> is <file name without _verify_test.json>#<tcId>.
The OID of each parameter set comes from generators/xmss_ref.py.
Usage: to_text.py <e15 directory> <output file>. Standard library only.
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "generators"))
import xmss_ref as X


def main(src, out):
    n = 0
    with open(out, "w", encoding="ascii", newline="\n") as f:
        for path in sorted(glob.glob(os.path.join(src, "*_verify_test.json"))):
            d = json.load(open(path, encoding="utf-8"))
            short = os.path.basename(path).replace("_verify_test.json", "")
            for g in d["testGroups"]:
                ps = g["parameterSet"]
                for t in g["tests"]:
                    f.write("%s#%d %s %s %d %s %s %s %s\n" % (short, t["tcId"], t["result"], "M" if ps.startswith("XMSSMT") else "X",
                                                           X.SETS[ps][0], ps, g["publicKey"] or "-", t["msg"] or "-", t["sig"] or "-"))
                    n += 1
    print(out, n, "vectors")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
