#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Writes a directory shaped like Wycheproof's `testvectors_v1`, but with the vectors of this repository, so that the
ML-KEM and ML-DSA families can be run through the test programs published in RatioLabsEU/pqc-field-notes (tests/)
without changing them. Those programs read $WORK/wycheproof/testvectors_v1 and do not clone Wycheproof again if the
directory already exists.

Usage:  overlay.py <vectors/ directory> <output directory, testvectors_v1>

Files written (the names the converters of the test programs expect):
  mlkem_<P>_encaps_test.json                 E3
  mlkem_<P>_semi_expanded_decaps_test.json   E2c, E11 and E12
  mldsa_<P>_verify_test.json                 E4, E10 and E13 (if present)
It does not write mlkem_<P>_test.json (decapsulation from a seed): no family here is of that kind, and the converters
skip the file when it is missing.

tcId: renumbered with an offset per family so that they do not collide (E3 +0, E2c +20000, E11 +30000, E4 +40000,
E10 +50000, E12 +60000, E13 +70000), and the comment starts with the family. E11 and E12 are "acceptable" in their
files: here they are written as "valid" with the mark E11-ACCEPTABLE or E12-ACCEPTABLE, because the test programs only
know valid and invalid. Refusing the key is then reported as a valid vector that fails (with "error"); returning
another secret is reported as a valid vector that fails with "different result", and only that is a failure.
Standard library only.
"""
import json
import os
import sys

base, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)


def read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def mark(d, fam, offset, acceptable_as_valid=False):
    for g in d["testGroups"]:
        for t in g["tests"]:
            t["tcId"] = t["tcId"] + offset
            label = fam
            if acceptable_as_valid and t["result"] == "acceptable":
                t["result"] = "valid"
                label = fam + "-ACCEPTABLE"
            t["comment"] = label + " " + t.get("comment", "")
    return d["testGroups"]


def write(name, template, groups):
    d = dict(template)
    d["testGroups"] = groups
    d["numberOfTests"] = sum(len(g["tests"]) for g in groups)
    with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
        json.dump(d, f, indent=1)
        f.write("\n")
    return d["numberOfTests"]


for p in ("512", "768", "1024"):
    e3 = read(os.path.join(base, "e3", "mlkem_%s_encaps_sparse_modulus_test.json" % p))
    n = write("mlkem_%s_encaps_test.json" % p, e3, mark(e3, "E3", 0))
    e2 = read(os.path.join(base, "e2c", "mlkem_%s_semi_expanded_decaps_hash_check_test.json" % p))
    e11 = read(os.path.join(base, "e11", "mlkem_%s_semi_expanded_decaps_rounding_test.json" % p))
    e12 = read(os.path.join(base, "e12", "mlkem_%s_semi_expanded_decaps_every_w_test.json" % p))
    m = write("mlkem_%s_semi_expanded_decaps_test.json" % p, e2,
              mark(e2, "E2c", 20000) + mark(e11, "E11", 30000, True) + mark(e12, "E12", 60000, True))
    print("ML-KEM-%s: encapsulation %d, decapsulation with expanded key %d" % (p, n, m))
for p in ("44", "65", "87"):
    e4 = read(os.path.join(base, "e4", "mldsa_%s_verify_lanes_test.json" % p))
    e10 = read(os.path.join(base, "e10", "mldsa_%s_verify_domain_test.json" % p))
    groups = mark(e4, "E4", 40000) + mark(e10, "E10", 50000)
    f13 = os.path.join(base, "e13", "mldsa_%s_verify_decompose_test.json" % p)
    if os.path.exists(f13):
        groups += mark(read(f13), "E13", 70000)
    n = write("mldsa_%s_verify_test.json" % p, e4, groups)
    print("ML-DSA-%s: verification %d" % (p, n))
