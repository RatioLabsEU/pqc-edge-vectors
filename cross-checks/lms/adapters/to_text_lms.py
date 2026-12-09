"""Converts the E9 JSON files into one line per vector for the adapters:

    <id> <expected result> <public key> <message> <signature>

hex, '-' for an empty field; <id> is <short file name>#<tcId>. The short name of the five files of RFC 8554 (SHA-256,
m = 32) is w1, w2, w4, w8 or multi; the other files keep their name without "_verify_test.json".
Usage: to_text_lms.py <e9 directory> <output file>. Standard library only.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import glob
import json
import os
import sys


def short(path):
    b = os.path.basename(path).replace("hss_lms_sha256_m32_", "").replace("_verify_test.json", "")
    return {"h5_w1": "w1", "h5_w2": "w2", "h5_w4": "w4", "h5_w8": "w8", "multilevel": "multi"}.get(b, b)


def main(src, out):
    n = 0
    with open(out, "w", encoding="ascii", newline="\n") as f:
        for path in sorted(glob.glob(os.path.join(src, "*_verify_test.json"))):
            d = json.load(open(path, encoding="utf-8"))
            for g in d["testGroups"]:
                for t in g["tests"]:
                    f.write("%s#%d %s %s %s %s\n" % (short(path), t["tcId"], t["result"], g["publicKey"] or "-",
                                                     t["msg"] or "-", t["sig"] or "-"))
                    n += 1
    print(out, n, "vectors")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
