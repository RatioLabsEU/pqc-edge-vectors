"""E5 · classify what each library did with each vector, at import and at use.
Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
Usage: compare.py <file from to_text.py> <name>=<adapter output> ...

Adapter output lines: parameterSet|tcId|IMPORT|ownPublicKeyHex|USE (see common.h).

Per vector:
  valid       must load, and the use test must pass with the expected public key; the negative control (another
              key's public key) must fail. A valid vector refused at import means the form is not offered. A valid
              vector that loads and then fails the use test, or a control that passes, is an ADAPTER CHECK FAILURE:
              nothing else in that parameter set should be believed.
  acceptable  refused, or loaded: which half the public key shows, and what the use test gave with each half.
  invalid     rejected at import; or loaded and then refused at use; or loaded with a wrong result at use (shared
              secret differs, or the signature does not verify under any candidate key); or loaded and usable.
A parameter set where all three valid vectors are refused is reported as not offered and not counted."""
import collections
import sys


def parse_use(use):
    out = {}
    for tok in [t for t in use.split(",") if t]:
        label, _, res = tok.rpartition(":")
        out[label] = res
    return out


def labels_ok(use, want="ok"):
    return sorted(l for l, r in use.items() if r == want and l != "sign")


def has(use, label):
    return [r for l, r in use.items() if label in l.split("+")]


def main(vectors, outputs):
    vect = [l.rstrip("\n").split("|") for l in open(vectors, encoding="utf-8")]
    for arg in outputs:
        name, path = arg.split("=", 1)
        try:
            with open(path, encoding="utf-8") as f:
                out = {(c[0], c[1]): c[2:] for c in (l.rstrip("\n").split("|") for l in f) if len(c) >= 5}
        except OSError:
            print("== %s: no output" % name)
            continue
        print("== %s" % name)
        for ps in sorted({v[0] for v in vect}):
            rows = [v for v in vect if v[0] == ps]
            missing = [v[1] for v in rows if (ps, v[1]) not in out]
            if missing:
                print("  %-12s ADAPTER CHECK FAILURE: no output for tcId %s" % (ps, ",".join(missing)))
                continue
            valid = [out[(ps, v[1])] for v in rows if v[2] == "valid"]
            if all(r[0] in "RN" for r in valid):
                why = "parameter set not offered" if all(r[0] == "N" for r in valid) else "refuses the three valid"
                print("  %-12s not offered (%s: %s)" % (ps, why, ",".join(r[0] for r in valid)))
                continue
            count = collections.Counter()
            notes = []
            forms = ""
            for tc, res, p8, pks, pke, base, ctl, flags, com in ((v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8],
                                                                    v[9]) for v in rows):
                imp, own, use_s = out[(ps, tc)][0], out[(ps, tc)][1], out[(ps, tc)][2]
                use = parse_use(use_s)
                tag = "tcId %s [%s] %s" % (tc, flags, com[:80])
                kem = ps.startswith("ML-KEM")
                signed = use.get("sign") == "ok"
                if res == "valid":
                    exp_pk = pks or pke
                    if imp in "RN":
                        forms += "-"
                        count["valid: form not offered"] += 1
                        notes.append("form not offered: %s" % tag)
                        continue
                    want = "seed" if pks else "exp"
                    good = (imp == "L" or own == exp_pk) and "ok" in has(use, want) and (kem or signed)
                    ctl_res = has(use, "control")
                    ctl_ok = (not ctl) or (bool(ctl_res) and all(r in ("mismatch", "bad") for r in ctl_res))
                    if good and ctl_ok:
                        forms += "s"
                        count["valid: loads and works"] += 1
                    else:
                        forms += "!"
                        count["ADAPTER CHECK FAILURE (valid)"] += 1
                        notes.append("ADAPTER CHECK FAILURE: %s -> %s %s" % (tag, imp, use_s))
                    continue
                if imp in "RN":
                    count["%s: rejected at import" % res] += 1
                    if res == "acceptable":
                        notes.append("acceptable %s -> refused at import" % tag)
                    continue
                # loaded
                if imp == "P":
                    if pks and own == pks and pke and own == pke:
                        half = "public key of both halves (equal)"
                    elif pks and own == pks:
                        half = "public key of the seed half"
                    elif pke and own == pke:
                        half = "public key of the expanded half"
                    elif not pks and not pke and own == base:
                        half = "public key of the base key"
                    else:
                        half = "DISCREPANCY: public key of neither half"
                else:
                    half = "no public key given"
                if kem:
                    results = set(r for l, r in use.items())
                    if "ok" in results:
                        outcome = "usable (round trip ok with %s)" % "/".join(labels_ok(use))
                    elif results and results <= {"refused"}:
                        outcome = "refused at use (decapsulation fails)"
                    elif "mismatch" in results:
                        outcome = "wrong result at use (decapsulation returns another secret)"
                    else:
                        outcome = "use not tested (%s)" % use_s
                else:
                    if use.get("sign") == "refused":
                        outcome = "refused at use (signing fails)"
                    elif labels_ok(use):
                        outcome = "usable (signature verifies with %s)" % "/".join(labels_ok(use))
                    elif signed:
                        outcome = "wrong result at use (signature verifies under no candidate key)"
                    else:
                        outcome = "use not tested (%s)" % use_s
                if res == "invalid":
                    key = "INVALID LOADED, " + outcome.split(" (")[0]
                    count[key] += 1
                    notes.append("%s: %s -> %s; %s; use: %s" % (key, tag, half, outcome, use_s))
                else:
                    key = "acceptable: loaded, %s" % outcome.split(" (")[0]
                    count[key] += 1
                    notes.append("acceptable %s -> loaded, %s; %s; use: %s" % (tag, half, outcome, use_s))
            print("  %-12s valid forms (seed, expanded, both): %s | %s"
                  % (ps, forms, "; ".join("%s=%d" % kv for kv in sorted(count.items()))))
            for n in notes:
                print("      " + n)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
