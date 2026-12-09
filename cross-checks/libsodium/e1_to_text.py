#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Converts the E1 files (SLH-DSA) to the 17-field text format that the SLH-DSA test program of RatioLabsEU/pqc-field-notes
reads (tests/slh-dsa/c/slhdsa_harness.h; the format is described in tests/slh-dsa/c/acvp_to_text.py).

Usage:  e1_to_text.py <vectors/ directory> <output directory>

Writes one file per parameter set, <output>/SLH-DSA-SHA2-128s.txt and so on:
  sv|E1-v<tcId>|set|external|pure|-|none|expected||pk|||msg|ctx||sig|comment
  sg|E1-s<tcId>|set|external|pure|<1 deterministic, 0 with rnd>|none|expected|sk|pk||rnd|msg|ctx||sig|comment
The comment starts with "E1" to tell these vectors apart from NIST's. Standard library only.
"""
import glob
import json
import os
import sys


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def com(t):
    return ("E1 " + t.get("comment", "") + " " + ",".join(t.get("flags", []))).replace("|", "/").strip()


def main(base, out):
    os.makedirs(out, exist_ok=True)
    by_set = {}
    for f in sorted(glob.glob(os.path.join(base, "e1", "*_verify_test.json"))):
        d = load(f)
        for g in d["testGroups"]:
            for t in g["tests"]:
                by_set.setdefault(d["algorithm"], []).append("|".join([
                    "sv", "E1-v%d" % t["tcId"], d["algorithm"], "external", "pure", "-", "none", t["result"], "",
                    g["publicKey"].upper(), "", "", t["msg"].upper(), t.get("ctx", "").upper(), "", t["sig"].upper(),
                    com(t)]))
    for f in sorted(glob.glob(os.path.join(base, "e1", "*_sign_test.json"))):
        d = load(f)
        for g in d["testGroups"]:
            for t in g["tests"]:
                by_set.setdefault(d["algorithm"], []).append("|".join([
                    "sg", "E1-s%d" % t["tcId"], d["algorithm"], "external", "pure", "0" if "rnd" in t else "1", "none",
                    t["result"], g["privateKey"].upper(), (g["publicKey"] or "").upper(), "", t.get("rnd", "").upper(),
                    t["msg"].upper(), t.get("ctx", "").upper(), "", t["sig"].upper(), com(t)]))
    for name, lines in by_set.items():
        with open(os.path.join(out, name + ".txt"), "w", encoding="utf-8", newline="\n") as o:
            o.write("\n".join(lines) + "\n")
        print(name + ".txt", len(lines))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
