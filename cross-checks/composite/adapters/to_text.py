"""E8: converts the composite signature JSON files into lines
   algorithm|OID|tcId|result|public key|message|context|signature|comment
(what the adapters and compare.py read).   Usage: to_text.py <directory of JSON files> <output file>

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import glob
import json
import os
import re
import sys

with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as o:
    for f in sorted(glob.glob(os.path.join(sys.argv[1], "composite_*_verify_test.json"))):
        d = json.load(open(f, encoding="utf-8"))
        name = d["algorithm"][len("Composite-"):]
        oid = re.search(r"OID ([0-9.]+),", d["header"][0]).group(1)
        for g in d["testGroups"]:
            for t in g["tests"]:
                o.write("|".join([name, oid, str(t["tcId"]), t["result"], g["publicKey"], t["msg"], t["ctx"], t["sig"],
                                  (",".join(t["flags"]) + " " + t["comment"]).replace("|", "/")]) + "\n")
