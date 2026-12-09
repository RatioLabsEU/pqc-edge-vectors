#!/usr/bin/env python3
"""Converts ML-KEM vectors of this repository into the text format that the ML-KEM test programs of
RatioLabsEU/pqc-field-notes read (tests/major-libraries/mlkem_to_text.py writes the same format from Wycheproof):

  E|tcId|expected|m|ek|c|K|comment           encapsulation
  X|tcId|expected|dk|c|K||comment            decapsulation with the expanded key

Usage:  to_text_mlkem.py e3-e2c <vectors/ directory> <output directory>
            E3 (encapsulation) and E2c (decapsulation), one file mlkem_<512|768|1024>.txt each
        to_text_mlkem.py e11|e12 <vectors/ directory> <output directory>
            E11 (decapsulation at the rounding boundaries), one file mlkem_<512|768|1024>.txt each. Every E11 vector
            is written as "valid": the key passes FIPS 203, Section 7.3, and the result is the K of the encapsulation.
            The JSON files mark 26 of the 27 as "acceptable" (a library may also refuse the key); with this file a
            refusal is counted as a failure, so it shows.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import glob
import json
import os
import sys


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def com(fam, t):
    return ("OWN %s %s %s" % (fam, t.get("comment", ""), ",".join(t.get("flags", [])))).replace("|", "/").strip()


def e3_e2c(base, out_dir):
    for p in ("512", "768", "1024"):
        lines = []
        for f in sorted(glob.glob(os.path.join(base, "e3", "mlkem_%s_*.json" % p))):
            for g in load(f)["testGroups"]:
                for t in g["tests"]:
                    lines.append("|".join(["E", str(t["tcId"]), t["result"], t["m"], t["ek"], t["c"], t["K"], com("E", t)]))
        for f in sorted(glob.glob(os.path.join(base, "e2c", "mlkem_%s_*.json" % p))):
            for g in load(f)["testGroups"]:
                for t in g["tests"]:
                    lines.append("|".join(["X", str(t["tcId"]), t["result"], t["dk"], t["c"], t.get("K", ""), "", com("E", t)]))
        with open(os.path.join(out_dir, "mlkem_%s.txt" % p), "w", encoding="utf-8", newline="\n") as o:
            o.write("\n".join(lines) + "\n")
        print("mlkem_%s.txt" % p, len(lines))


def rounding(fam, base, out_dir):
    for f in sorted(glob.glob(os.path.join(base, fam, "*.json"))):
        d = load(f)
        p = d["testGroups"][0]["parameterSet"].split("-")[-1]
        n = 0
        with open(os.path.join(out_dir, "mlkem_%s.txt" % p), "w", encoding="utf-8", newline="\n") as o:
            for g in d["testGroups"]:
                for t in g["tests"]:
                    o.write("|".join(["X", str(t["tcId"]), "valid", t["dk"], t["c"], t["K"], "", com(fam.upper(), t)]) + "\n")
                    n += 1
        print("mlkem_%s.txt" % p, n)


if __name__ == "__main__":
    os.makedirs(sys.argv[3], exist_ok=True)
    if sys.argv[1] in ("e11", "e12"):
        rounding(sys.argv[1], sys.argv[2], sys.argv[3])
    else:
        e3_e2c(sys.argv[2], sys.argv[3])
