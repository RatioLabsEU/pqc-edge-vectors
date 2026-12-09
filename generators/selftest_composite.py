"""Checks composite_ref.py before any generator uses it.

  1. Curves: the order of every base point (n*G is the point at infinity; L*B is the neutral element).
  2. RFC 8032 test vectors for Ed25519 (7.1, TEST 1 to 3) and Ed448 (7.4, the first two), parsed from the RFC text:
     public key and signature byte for byte.
  3. RFC 10073 Appendix E, parsed from the RFC text (not typed by hand): for every composite algorithm, the
     signature s (empty context) and sWithContext verify with pk; they fail with one bit flipped in each half, with
     the other context, and with the message changed.
  4. Round trip with keys of our own for every algorithm (deterministic RSA key generation included).

Usage: selftest_composite.py <rfc10073.txt> <rfc8032.txt> [quick]     ("quick" skips the RSA round trips)
Exit status 0 only if every check passes. Standard library only.
"""
import base64
import hashlib
import json
import re
import sys
import time

import composite_ref as C

FAIL = []


def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        FAIL.append(what)


def rfc_json(path):
    t = open(path, encoding="utf-8").read()
    print("rfc10073.txt sha256", hashlib.sha256(t.encode()).hexdigest())
    t = t[t.index("Appendix E.  Test Vectors\n", t.index("Appendix D.  Message Representative Examples\n\n")):]
    t = t[t.index("\n   {\n"):]
    lines = []
    for l in t.splitlines():
        if re.match(r"^Ounsworth, et al\.|^RFC 10073 |^\x0c", l):
            continue
        if l and not l.startswith("   "):
            break                                   # next appendix
        lines.append(l.strip())
    return json.loads("".join(lines))


def rfc8032_vectors(path, section, count):
    t = open(path, encoding="utf-8").read()
    t = re.sub(r"\n+Josefsson & Liusvaara[^\n]*\n\x0c?\n?RFC 8032[^\n]*\n+", "\n\n", t)
    t = t[t.index("\n" + section):]
    out = []
    for m in re.finditer(r"SECRET KEY:\n((?:   [0-9a-f]+\n)+)\n\s*PUBLIC KEY:\n((?:   [0-9a-f]+\n)+)\n\s*MESSAGE \(length "
                         r"(\d+) bytes?\):\n((?:   [0-9a-f]+\n)*)\n\s*SIGNATURE:\n((?:   [0-9a-f]+\n)+)", t):
        g = [bytes.fromhex(re.sub(r"\s", "", x)) for x in (m.group(1), m.group(2), m.group(4), m.group(5))]
        assert len(g[2]) == int(m.group(3))
        out.append(g)
        if len(out) == count:
            break
    return out


def main(f10073, f8032, quick):
    for name in C.CURVES:
        c = C.Curve(name)
        check(c.mul(c.n, c.g) is None and c.mul(c.n - 1, c.g) == (c.g[0], c.p - c.g[1]), "order of the base point of " + name)
    for name in ("Ed25519", "Ed448"):
        e = C.Edwards(name)
        check(e.mul(e.L, e.B) == (0, 1) and e.mul(e.L - 1, e.B) == ((-e.B[0]) % e.p, e.B[1]), "order of the base point of " + name)
    for name, sec, n in (("Ed25519", "7.1.  Test Vectors for Ed25519\n", 3), ("Ed448", "7.4.  Test Vectors for Ed448\n", 2)):
        e = C.Edwards(name)
        vs = rfc8032_vectors(f8032, sec, n)
        check(len(vs) == n, "RFC 8032 %s: %d test vectors parsed" % (name, len(vs)))
        for i, (sk, pk, msg, sig) in enumerate(vs):
            check(e.public(sk) == pk and e.sign(sk, msg) == sig and e.verify(pk, msg, sig),
                  "RFC 8032 %s vector %d: public key and signature byte for byte" % (name, i + 1))
    doc = rfc_json(f10073)
    m, ctx = base64.b64decode(doc["m"]), base64.b64decode(doc["ctx"])
    seen = 0
    for t in doc["tests"]:
        name = t["tcId"][3:] if t["tcId"].startswith("id-") else t["tcId"]
        if name not in C.ALGS:
            print("      (not composite: %s)" % t["tcId"])
            continue
        seen += 1
        c = C.Composite(name)
        pk, s, sc = (base64.b64decode(t[k]) for k in ("pk", "s", "sWithContext"))
        t0 = time.time()
        good = c.verify(pk, m, s) and c.verify(pk, m, sc, ctx)
        flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
        bad = [c.verify(pk, m, flip(s, 10)), c.verify(pk, m, flip(s, len(s) - 10)), c.verify(pk, m, s, ctx),
               c.verify(pk, m, sc), c.verify(pk, m + b"x", s)]
        check(good and not any(bad), "RFC 10073 Appendix E %s: s and sWithContext verify; five changes fail (%.1f s)"
              % (name, time.time() - t0))
    check(seen == len(C.ALGS), "RFC 10073 Appendix E: %d of %d composite algorithms present" % (seen, len(C.ALGS)))
    for name in C.ALGS:
        c = C.Composite(name)
        if quick and c.kind in ("pss", "pkcs15"):
            continue
        t0 = time.time()
        pk, sk = c.keygen(b"selftest " + name.encode())
        sig = c.sign(sk, b"abc", b"ctx")
        check(c.verify(pk, b"abc", sig, b"ctx") and not c.verify(pk, b"abc", sig) and not c.verify(pk, b"abd", sig, b"ctx"),
              "round trip %s (%.1f s)" % (name, time.time() - t0))
    print("\nSELFTEST %s: %d failure(s)" % ("PASSED" if not FAIL else "FAILED", len(FAIL)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], len(sys.argv) > 3))
