"""E8: the working group's reference implementation in Python (lamps-wg/draft-composite-sigs, src/
generate_test_vectors.py; ML-DSA from dilithium-py and the traditional half from "cryptography").
Usage: ref_lamps.py <directory with generate_test_vectors.py> <file written by to_text.py>
Output: algorithm|tcId|V (verifies), F (does not verify) or K (the public key does not load).

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import sys

sys.path.insert(0, sys.argv[1])
import generate_test_vectors as G

for line in open(sys.argv[2], encoding="utf-8"):
    c = line.rstrip("\n").split("|")
    name, tc = c[0], c[2]
    pk, msg, ctx, sig = (bytes.fromhex(x) for x in c[4:8])
    try:
        s = G.getNewInstanceByName("id-" + name)
        s.loadPK(pk)
    except Exception:
        print("%s|%s|K" % (name, tc), flush=True)
        continue
    try:
        r = s.verify(sig, msg, ctx)
        print("%s|%s|%s" % (name, tc, "F" if r is False else "V"), flush=True)
    except Exception:
        print("%s|%s|F" % (name, tc), flush=True)
