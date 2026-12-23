"""E5 · turn the PKCS #8 private-key JSON files into one text line per vector:

    parameterSet|tcId|result|pkcs8|pkFromSeed|pkFromExpanded|basePk|controlPk|flags|comment

basePk is the public key of the group's base key (publicKeyFromSeed of the group's first 'valid' vector, the seed
form). The generator builds every 'invalid' vector from that base key, and 'invalid' vectors carry no public key,
so the adapters use basePk to exercise a malformed key that was nevertheless loaded.
controlPk is set only on 'valid' vectors: the public key of the group's other key (publicKeyFromExpanded of the
'both form, expanded key generated from another seed' vector). It is a negative control for the use test: a
signature must not verify under it, and a ciphertext made for it must not decapsulate to the same secret.
Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
Usage: to_text.py <directory with *_private_key_pkcs8_test.json> <output file>"""
import glob
import json
import os
import sys


def main(src, dst):
    n = 0
    with open(dst, "w", encoding="utf-8", newline="\n") as out:
        for path in sorted(glob.glob(os.path.join(src, "*_private_key_pkcs8_test.json"))):
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
            for group in doc["testGroups"]:
                tests = group["tests"]
                base = next(t["publicKeyFromSeed"] for t in tests
                            if t["result"] == "valid" and t.get("publicKeyFromSeed"))
                control = next(t["publicKeyFromExpanded"] for t in tests
                               if t["result"] == "acceptable" and "another seed" in t["comment"])
                assert control != base
                for t in tests:
                    out.write("|".join([
                        group["parameterSet"], str(t["tcId"]), t["result"], t["privateKeyPkcs8"],
                        t.get("publicKeyFromSeed", ""), t.get("publicKeyFromExpanded", ""), base,
                        control if t["result"] == "valid" else "",
                        ",".join(t["flags"]), t["comment"].replace("|", "/")]) + "\n")
                    n += 1
    print("%d vectors written to %s" % (n, dst))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
