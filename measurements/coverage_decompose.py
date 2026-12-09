#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Quality of the vectors: which boundaries of Decompose the ML-DSA verification vectors of a collection hit.

For each vector whose signature decodes, compute w' = A z - c t1 2^d (FIPS 204, algorithm 8) with our own reference
and check whether some coefficient falls exactly on one of the boundaries that family E13 enumerates. Every vector is
checked, valid or not: a verifier computes w' all the same.

Usage:  coverage_decompose.py <file mldsa_NN_verify*.json> [...]
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "generators"))
import mldsa_ref as R
import gen_e13_mldsa_decompose as G


def main(files):
    for f in files:
        d = json.load(open(f, encoding="utf-8"))
        name = d.get("algorithm") or ""
        if name not in G.NAMES:
            name = "ML-DSA-" + os.path.basename(f).split("_")[1]
        mk = G.Maker(name)
        s = mk.s
        hits, n, used = {}, 0, 0
        for g in d["testGroups"]:
            pk = bytes.fromhex(g["publicKey"])
            if len(pk) != s.pk_bytes:
                n += len(g["tests"])
                continue
            rho, t1 = s.pk_decode(pk)
            a_hat = R.expand_a(rho, s.k, s.l)
            t1h = [R.ntt([c << R.D for c in p]) for p in t1]
            for t in g["tests"]:
                n += 1
                sig = bytes.fromhex(t["sig"])
                if len(sig) != s.sig_bytes:
                    continue
                ctilde, z, h = s.sig_decode(sig)
                if h is None:
                    continue
                used += 1
                ch = R.ntt(R.sample_in_ball(ctilde, s.tau))
                az = R.mat_vec(a_hat, [R.ntt(p) for p in z])
                w = [R.intt(R.psub(a, R.pmul(ch, b))) for a, b in zip(az, t1h)]
                for p in w:
                    for r in p:
                        c = mk.cell(r % R.Q)
                        if c is not None:
                            hits.setdefault(c, t["tcId"])
        all_cells = mk.cells()
        print("%s: %d vectors, %d with a decodable signature | boundaries hit: %d of %d%s"
              % (os.path.basename(f), n, used, len(hits), len(all_cells),
                 (" (" + ", ".join("%s by tcId %s" % kv for kv in sorted(hits.items())) + ")") if hits else ""))


if __name__ == "__main__":
    main(sys.argv[1:])
