#!/usr/bin/env python3
"""Converts the SLH-DSA JSON vectors of E1 and the HashSLH-DSA part of E7 into the text format of the other-language
programs of the published harness tests/slh-dsa of RatioLabsEU/pqc-field-notes (Rust, Java, Go, Python, C#, Dart,
Swift), so that they can be run through those implementations.

Usage:  to_text_languages.py <vectors/ directory> <output directory>
Writes, with one file <set>.txt in each:
  e-verify/       V lines of E1 and E7 with result "valid" or "invalid"
  e-acceptable/   V lines of E7 with result "acceptable", written as expected = 1: a library may accept them or
                  refuse, so a rejection there is NOT a discrepancy
  e-sign-f/, e-sign-s/   G lines of E1 and E7 (without the "acceptable" ones), apart because signing with the "s"
                  sets is slow
Format (the one of tests/slh-dsa/common/acvp_to_text.py):
  G|tcId|set|interface|prehash|hashAlg|det|expected|sk|pk|addrnd|msg|ctx|sig|comment
  V|tcId|set|interface|prehash|hashAlg|expected|pk|msg|ctx|sig|comment

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import glob
import json
import os
import sys


def kind(path):
    """The letter of the identifier: v for the verification file, vn and vk for the two root-comparison files (a
    replaced authentication node, a root changed in the key), s for the signing file."""
    name = os.path.basename(path)
    return "s" if "_sign_" in name else "vn" if "root_compare" in name else "vk" if "root_changed" in name else "v"


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def com(fam, t):
    return ("OWN %s %s %s" % (fam, t.get("comment", ""), ",".join(t.get("flags", [])))).replace("|", "/").strip()


def main(base, out_dir):
    out = {}

    def put(folder, set_name, line):
        out.setdefault((folder, set_name), []).append(line)

    for fam, pattern in (("E1", os.path.join(base, "e1", "*_test.json")),
                         ("E7", os.path.join(base, "e7", "hash_slh_dsa_*_test.json"))):
        for f in sorted(glob.glob(pattern)):
            d = load(f)
            set_name, sign = d["algorithm"], "sign" in d["schema"]
            for g in d["testGroups"]:
                ph, ha = ("preHash", g["hashAlg"]) if fam == "E7" else ("pure", "none")
                for t in g["tests"]:
                    acc = t["result"] == "acceptable"
                    exp = "0" if t["result"] == "invalid" else "1"
                    ident = "%s-%s%d" % (fam, kind(f), t["tcId"])
                    if sign:
                        if acc:
                            continue
                        put("e-sign-" + set_name[-1], set_name, "|".join([
                            "G", ident, set_name, "external", ph, ha, "0" if "rnd" in t else "1", exp, g["privateKey"],
                            g.get("publicKey") or "", t.get("rnd", ""), t["msg"], t.get("ctx", ""), t["sig"],
                            com(fam, t)]))
                    else:
                        put("e-acceptable" if acc else "e-verify", set_name, "|".join([
                            "V", ident, set_name, "external", ph, ha, exp, g["publicKey"], t["msg"], t.get("ctx", ""),
                            t["sig"], com(fam, t)]))
    count = {}
    for (folder, set_name), lines in sorted(out.items()):
        os.makedirs(os.path.join(out_dir, folder), exist_ok=True)
        with open(os.path.join(out_dir, folder, set_name + ".txt"), "w", encoding="utf-8", newline="\n") as o:
            o.write("\n".join(lines) + "\n")
        count[folder] = count.get(folder, 0) + len(lines)
    for k, v in count.items():
        print(k, v)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
