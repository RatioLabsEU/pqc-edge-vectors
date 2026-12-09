#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Quality of the vectors: which input values of Compress_d and Decompress_d (FIPS 203, 4.2.1) the ML-KEM vectors of
a collection go through, running them with our own reference and recording every call.

What is run: encapsulation (files *_encaps_test.json, with a key that passes the modulus check), decapsulation from
the seed (*_test.json) and decapsulation with the expanded key (*_semi_expanded_decaps*.json, with a key that passes
the checks of section 7.3). Compress_1 is the rounding of the message when decrypting; Compress_du and Compress_dv,
those of the ciphertext when encrypting and re-encrypting; Decompress_du and Decompress_dv, those of the ciphertext
when decrypting.

Usage:  coverage_compress.py <directory with the JSON files> [<512|768|1024> ...]
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "generators"))
import mlkem_ref as R

SEEN_VALUES = {}
_c, _d = R.compress, R.decompress


def compress(d, x):
    SEEN_VALUES.setdefault(("C", d), set()).add(x % R.Q)
    return _c(d, x)


def decompress(d, y):
    SEEN_VALUES.setdefault(("D", d), set()).add(y)
    return _d(d, y)


R.compress, R.decompress = compress, decompress


def load(p):
    return json.load(open(p, encoding="utf-8"))


def main(folder, sets):
    for P in sets:
        ps = "ML-KEM-" + P
        p = R.PARAMS[ps]
        SEEN_VALUES.clear()
        n = {"encaps": 0, "seed": 0, "expanded": 0}
        clen = 32 * (p["du"] * p["k"] + p["dv"])
        for f in sorted(glob.glob(os.path.join(folder, "mlkem_%s_*.json" % P))):
            b = os.path.basename(f)
            for g in load(f)["testGroups"]:
                for t in g["tests"]:
                    try:
                        if "encaps" in b:
                            ek, m = bytes.fromhex(t["ek"]), bytes.fromhex(t["m"])
                            if len(m) == 32 and R.check_ek(ps, ek):
                                R.encaps_internal(ps, ek, m); n["encaps"] += 1
                        elif "semi_expanded" in b:
                            dk, c = bytes.fromhex(t["dk"]), bytes.fromhex(t["c"])
                            if len(c) == clen and R.check_dk(ps, dk):
                                R.decaps_internal(ps, dk, c); n["expanded"] += 1
                        elif "keygen" not in b and "seed" in t:
                            seed, c = bytes.fromhex(t["seed"]), bytes.fromhex(t["c"])
                            if len(seed) == 64 and len(c) == clen:
                                _ek, dk = R.keygen_internal(ps, seed[:32], seed[32:])
                                R.decaps_internal(ps, dk, c); n["seed"] += 1
                    except Exception as e:                      # a malformed vector that the reference does not accept
                        pass
        print("%s · executed: encapsulation %d, from seed %d, expanded key %d" % (ps, n["encaps"], n["seed"], n["expanded"]))
        for d in (1, p["du"], p["dv"]):
            v = SEEN_VALUES.get(("C", d), set())
            missing = sorted(set(range(R.Q)) - v)
            print("   Compress_%-2d   input values seen: %4d of %d%s" % (d, len(v), R.Q, ("  · missing, e.g.: " + " ".join(map(str, missing[:10]))) if missing else ""))
        for d in (p["du"], p["dv"]):
            v = SEEN_VALUES.get(("D", d), set())
            print("   Decompress_%-2d input values seen: %4d of %d" % (d, len(v), 1 << d))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or ["512", "768", "1024"])


def compress1_accepted(folder, sets):
    """Compress_1 only in the decapsulations whose ciphertext is accepted: in the rejected ones, a wrong message bit
    does not change the result (the same rejection secret comes out), so they do not expose a wrong rounding."""
    for P in sets:
        ps = "ML-KEM-" + P
        p = R.PARAMS[ps]
        k = p["k"]
        clen = 32 * (p["du"] * k + p["dv"])
        ok, n = set(), 0
        for f in sorted(glob.glob(os.path.join(folder, "mlkem_%s_*.json" % P))):
            b = os.path.basename(f)
            if "encaps" in b or "keygen" in b:
                continue
            for g in load(f)["testGroups"]:
                for t in g["tests"]:
                    c = bytes.fromhex(t.get("c", ""))
                    if len(c) != clen:
                        continue
                    if "dk" in t:
                        dk = bytes.fromhex(t["dk"])
                        if not R.check_dk(ps, dk):
                            continue
                    else:
                        s = bytes.fromhex(t.get("seed", ""))
                        if len(s) != 64:
                            continue
                        dk = R.keygen_internal(ps, s[:32], s[32:])[1]
                    SEEN_VALUES.clear()
                    m = R.kpke_decrypt(ps, dk[:384 * k], c)
                    seen = set(SEEN_VALUES.get(("C", 1), set()))
                    _K, r = R.G(m + dk[768 * k + 32:768 * k + 64])
                    if R.kpke_encrypt(ps, dk[384 * k:768 * k + 32], m, r) == c:
                        ok |= seen
                        n += 1
        farthest = max(min(x, R.Q - x, abs(x - 1665), abs(x - 1664)) for x in ok) if ok else 0
        print("%s · accepted decapsulations: %d · values of w seen in them: %d of %d · boundaries 832/833/2496/2497 seen: %s"
              " · farthest from 0 or from q/2: %d (the boundary is at 832)"
              % (ps, n, len(ok), R.Q, [v for v in (832, 833, 2496, 2497) if v in ok] or "none", farthest))


if __name__ == "__main__":
    print()
    compress1_accepted(sys.argv[1], sys.argv[2:] or ["512", "768", "1024"])
