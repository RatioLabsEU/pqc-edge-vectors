# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Converts the E14 JSON files into one line per vector for the adapters (hex, '-' for an empty field):
    D <tcId> <result> <sk> <c> <K>
    E <tcId> <result> <ek> <eseed> <c> <K>
Usage: to_text.py <e14 directory> <output file>. Standard library only."""
import json
import os
import sys

h = lambda s: s or "-"
with open(sys.argv[2], "w", encoding="ascii", newline="\n") as f:
    for g in json.load(open(os.path.join(sys.argv[1], "xwing_decaps_test.json"), encoding="utf-8"))["testGroups"]:
        for t in g["tests"]:
            f.write("D %d %s %s %s %s\n" % (t["tcId"], t["result"], h(t["sk"]), h(t["c"]), h(t["K"])))
    for g in json.load(open(os.path.join(sys.argv[1], "xwing_encaps_test.json"), encoding="utf-8"))["testGroups"]:
        for t in g["tests"]:
            f.write("E %d %s %s %s %s %s\n" % (t["tcId"], t["result"], h(t["ek"]), h(t["eseed"]), h(t["c"]), h(t["K"])))
