#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Quality of the vectors: which boundaries of Power2Round (FIPS 204, algorithm 35) the keys generated from a seed in a
collection of ML-DSA vectors hit.

Power2Round splits t into t1·2^13 + t0 with t0 in (−4096, 4096]. The boundaries are t0 = +4096 (the largest; it is
where "(t + 4095) >> 13" and "(t + 4096) >> 13" give a different t1) and t0 = −4095 (the smallest). For each seed the
key is generated with our own reference and the coefficients of t on each boundary are counted.

Usage:  coverage_power2round.py <file with groups that carry privateSeed> [...]
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "generators"))
import mldsa_ref as R


def boundaries(s, seed):
    pk, sk = s.keygen_internal(seed)
    t0 = s.sk_decode(sk)[5]
    top = sum(1 for p in t0 for c in p if R.centered(c) == 4096)
    bottom = sum(1 for p in t0 for c in p if R.centered(c) == -4095)
    return top, bottom


def main(files):
    for f in files:
        d = json.load(open(f, encoding="utf-8"))
        name = d.get("algorithm")
        if name not in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            name = "ML-DSA-" + os.path.basename(f).split("_")[1]
        s = R.MLDSA(name)
        seeds = sorted({g["privateSeed"] for g in d["testGroups"] if len(g.get("privateSeed", "")) == 64})
        with_a = with_b = ta = tb = 0
        for x in seeds:
            a, b = boundaries(s, bytes.fromhex(x))
            ta += a; tb += b; with_a += a > 0; with_b += b > 0
        print("%s: %d seeds | with some t0 = +4096: %d (%d coefficients) | with some t0 = −4095: %d (%d coefficients)"
              % (os.path.basename(f), len(seeds), with_a, ta, with_b, tb))


if __name__ == "__main__":
    main(sys.argv[1:])
