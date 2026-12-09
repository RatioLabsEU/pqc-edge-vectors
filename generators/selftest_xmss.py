"""Self-test of xmss_ref.py against public vectors: the XMSS test data of Botan (src/tests/data/pubkey).

    xmss_verify.vec    63 valid signatures, three for each of the 21 XMSS parameter sets (RFC 8391 and SP 800-208)
    xmss_invalid.vec   336 invalid signatures for the 12 sets of RFC 8391

Usage: selftest_xmss.py <directory with the two files>. Prints what the invalid file covers, by kind.
"""
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xmss_ref as X


def records(path):
    """Yields (comment, fields) for each record; the comment is the last '#' line before it."""
    com, cur = "", {}
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if line.startswith("#"):
            com = line.lstrip("# ").strip()
        elif "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
        elif cur:
            yield com, cur
            cur = {"Params": cur.get("Params")} if False else {}
    if cur:
        yield com, cur


def main(d):
    bad = 0
    n = collections.Counter()
    params = None
    for com, r in records(os.path.join(d, "xmss_verify.vec")):
        params = r.get("Params", params)
        ok = X.verify("XMSS-" + params, bytes.fromhex(r["PublicKey"]), bytes.fromhex(r["Msg"]),
                      bytes.fromhex(r["Signature"]))
        n[("valid", ok)] += 1
        bad += not ok
    kinds = collections.Counter()
    params = None
    for com, r in records(os.path.join(d, "xmss_invalid.vec")):
        params = r.get("Params", params)
        ok = X.verify("XMSS-" + params, bytes.fromhex(r["PublicKey"]), bytes.fromhex(r["Msg"]),
                      bytes.fromhex(r["InvalidSignature"]))
        n[("invalid", ok)] += 1
        bad += ok
        kinds[re.sub(r"\d+", "N", com)] += 1
    print("valid signatures accepted: %d, rejected: %d" % (n[("valid", True)], n[("valid", False)]))
    print("invalid signatures rejected: %d, accepted: %d" % (n[("invalid", False)], n[("invalid", True)]))
    for k, v in sorted(kinds.items()):
        print("   %3d  %s" % (v, k))
    print("SELF-TEST %s" % ("OK" if bad == 0 else "FAILED: %d" % bad))
    return bad


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1]) else 0)
