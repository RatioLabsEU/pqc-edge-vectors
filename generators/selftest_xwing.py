"""Checks xwing_ref.py against the test vectors of Appendix C of draft-connolly-cfrg-xwing-kem-11, read from the text
of the draft, and X25519 against the two vectors of RFC 7748, Section 5.2.
Usage: selftest_xwing.py <draft text file>"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xwing_ref as X


def vectors(path):
    t = open(path, encoding="utf-8", errors="replace").read()
    t = t[t.rindex("Appendix C.  Test vectors"):t.rindex("Appendix D.  Example")]
    t = "\n".join(l for l in t.split("\n") if "Connolly, et al." not in l and "Internet-Draft" not in l)
    out, cur, key = [], {}, None
    for line in t.split("\n"):
        m = re.match(r"^(seed|sk|pk|eseed|ct|ss)\b\s*([0-9a-f]*)\s*$", line)
        if m:
            key = m.group(1)
            if key == "seed" and cur:
                out.append(cur)
                cur = {}
            cur[key] = m.group(2)
        elif key and re.match(r"^\s+[0-9a-f]+\s*$", line):
            cur[key] += line.strip()
    if cur:
        out.append(cur)
    return out


def main(path):
    bad = 0
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    bad += X.x25519(k, u).hex() != "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    k = bytes.fromhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
    u = bytes.fromhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")     # high bit set
    bad += X.x25519(k, u).hex() != "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    print("RFC 7748, Section 5.2 (the second vector has the high bit of u set):", "ok" if not bad else "DIFFERENT")
    print("   the same second vector decoded as in Appendix B.2 of the draft (no mask):",
          "same result" if X.x25519(k, u, mask=False).hex().startswith("95cbde94") else "different result")
    vs = vectors(path)
    for n, v in enumerate(vs, 1):
        sk = bytes.fromhex(v["sk"])
        _sk, pk = X.keygen(sk)
        ss, ct = X.encaps_derand(pk, bytes.fromhex(v["eseed"]))
        ok = (pk.hex() == v["pk"] and ct.hex() == v["ct"] and ss.hex() == v["ss"]
              and X.decaps(bytes.fromhex(v["ct"]), sk).hex() == v["ss"])
        bad += not ok
        print("draft vector %d: key, ciphertext, shared secret and decapsulation %s" % (n, "ok" if ok else "DIFFERENT"))
    print("vectors:", len(vs), "| differences:", bad)
    return bad


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1]) else 0)
