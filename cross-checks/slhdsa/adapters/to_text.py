#!/usr/bin/env python3
"""Converts the JSON vectors of E1 and E7 (and E3 and E2c) into the text formats that the C test programs read.

Usage:  to_text.py <vectors/ directory> <output directory>

SLH-DSA (E1), the 17-field format of the published harness tests/slh-dsa/c/slhdsa_harness.h of
RatioLabsEU/pqc-field-notes, one file <set>.txt:
  sv|E1-v<tcId>|set|external|pure|-|none|expected||pk|||msg|ctx||sig|comment    (vn and vk for the two
                                                                                 root-comparison files)
  sg|E1-s<tcId>|set|external|pure|<1 deterministic, 0 with rnd>|none|expected|sk|pk||rnd|msg|ctx||sig|comment
The comment starts with "OWN E": the harness then labels these vectors OWN (not NIST).
HashSLH-DSA (family E7), the same 17-field format, with "preHash", the hash function in field 7 and PH(M) in field 15:
  hash_<set>.txt               the "valid" and "invalid" vectors
  hash_acceptable_<set>.txt    the "acceptable" vectors, written as "valid": a library may accept them or refuse
HashML-DSA (family E7), for hashmldsa_core.h, one file hashmldsa_<44|65|87>.txt (verification only):
  tcId|expected|hashAlg|public key|message|context|PH(M)|signature|comment
ML-KEM (E3 and E2c), one file mlkem_<512|768|1024>_E.txt:
  E|tcId|expected|m|ek|c|K|comment           encapsulation (E3)
  X|tcId|expected|dk|c|K||comment            decapsulation with the expanded key (E2c)

PH(M) is computed with the reference code in generators/ (slhdsa_ref.py, mldsa_ref.py). Standard library only.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "generators"))


def kind(path):
    """The letter of the identifier: v for the verification file, vn and vk for the two root-comparison files (a
    replaced authentication node, a root changed in the key), s for the signing file."""
    name = os.path.basename(path)
    return "s" if "_sign_" in name else "vn" if "root_compare" in name else "vk" if "root_changed" in name else "v"


def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def com(t):
    return ("OWN E " + t.get("comment", "") + " " + ",".join(t.get("flags", []))).replace("|", "/").strip()


def main(base, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    count = {}
    for p in ("512", "768", "1024"):
        lines = []
        for f in sorted(glob.glob(os.path.join(base, "e3", "mlkem_%s_*.json" % p))):
            for g in load(f)["testGroups"]:
                for t in g["tests"]:
                    lines.append("|".join(["E", str(t["tcId"]), t["result"], t["m"], t["ek"], t["c"], t["K"], com(t)]))
        for f in sorted(glob.glob(os.path.join(base, "e2c", "mlkem_%s_*.json" % p))):
            for g in load(f)["testGroups"]:
                for t in g["tests"]:
                    lines.append("|".join(["X", str(t["tcId"]), t["result"], t["dk"], t["c"], t.get("K", ""), "", com(t)]))
        if lines:
            name = "mlkem_%s_E.txt" % p
            with open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="\n") as o:
                o.write("\n".join(lines) + "\n")
            count[name] = len(lines)
    per_set = {}
    for f in sorted(glob.glob(os.path.join(base, "e1", "*_verify*_test.json"))):
        d = load(f)
        for g in d["testGroups"]:
            for t in g["tests"]:
                per_set.setdefault(d["algorithm"], []).append("|".join([
                    "sv", "E1-%s%d" % (kind(f), t["tcId"]), d["algorithm"], "external", "pure", "-", "none", t["result"], "",
                    g["publicKey"].upper(), "", "", t["msg"].upper(), t.get("ctx", "").upper(), "", t["sig"].upper(),
                    com(t)]))
    for f in sorted(glob.glob(os.path.join(base, "e1", "*_sign_test.json"))):
        d = load(f)
        for g in d["testGroups"]:
            for t in g["tests"]:
                per_set.setdefault(d["algorithm"], []).append("|".join([
                    "sg", "E1-s%d" % t["tcId"], d["algorithm"], "external", "pure", "0" if "rnd" in t else "1", "none",
                    t["result"], g["privateKey"].upper(), (g["publicKey"] or "").upper(), "", t.get("rnd", "").upper(),
                    t["msg"].upper(), t.get("ctx", "").upper(), "", t["sig"].upper(), com(t)]))
    for set_name, lines in per_set.items():
        with open(os.path.join(out_dir, set_name + ".txt"), "w", encoding="utf-8", newline="\n") as o:
            o.write("\n".join(lines) + "\n")
        count[set_name + ".txt"] = len(lines)
    hashes = {}
    for f in sorted(glob.glob(os.path.join(base, "e7", "hash_slh_dsa_*_test.json"))):
        import slhdsa_ref
        d = load(f)
        sign = "sign" in d["schema"]
        for g in d["testGroups"]:
            for t in g["tests"]:
                ph = slhdsa_ref.prehash_digest(g["hashAlg"], bytes.fromhex(t["msg"])).hex().upper()
                acc = t["result"] == "acceptable"
                name = ("hash_acceptable_" if acc else "hash_") + d["algorithm"] + ".txt"
                hashes.setdefault(name, []).append("|".join([
                    "sg" if sign else "sv", "E7-%s%d" % ("s" if sign else "v", t["tcId"]), d["algorithm"],
                    "external", "preHash", "1" if sign else "-", g["hashAlg"], "valid" if acc else t["result"],
                    g["privateKey"].upper() if sign else "", g["publicKey"].upper(), "", "", t["msg"].upper(),
                    t.get("ctx", "").upper(), ph, t["sig"].upper(), com(t)]))
    for name, lines in hashes.items():
        with open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="\n") as o:
            o.write("\n".join(lines) + "\n")
        count[name] = len(lines)
    for f in sorted(glob.glob(os.path.join(base, "e7", "hash_ml_dsa_*_verify_test.json"))):
        import mldsa_ref
        d = load(f)
        lines = []
        for g in d["testGroups"]:
            for t in g["tests"]:
                ph = mldsa_ref.prehash_digest(g["hashAlg"], bytes.fromhex(t["msg"])).hex()
                lines.append("|".join([str(t["tcId"]), t["result"], g["hashAlg"], g["publicKey"], t["msg"],
                                       t.get("ctx", ""), ph, t["sig"], com(t)]))
        name = "hashmldsa_%s.txt" % d["algorithm"].split("-")[-1]
        with open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="\n") as o:
            o.write("\n".join(lines) + "\n")
        count[name] = len(lines)
    for k, v in count.items():
        print(k, v)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
