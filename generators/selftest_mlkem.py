"""Checks mlkem_ref.py against the public Wycheproof vectors. Usage: selftest_mlkem.py <wycheproof/testvectors_v1>

Every valid vector must be reproduced byte for byte; every invalid encapsulation key must fail check_ek.
Exit code 0 only if everything matches.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_ref as R


def load(d, name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return json.load(f)


def main(d):
    bad = 0
    for n in ("512", "768", "1024"):
        ps = "ML-KEM-" + n
        c = {"keygen": 0, "encaps_valid": 0, "encaps_invalid": 0, "decaps": 0, "decaps_checks": 0}
        for g in load(d, "mlkem_%s_keygen_seed_test.json" % n)["testGroups"]:
            for t in g["tests"]:
                seed = bytes.fromhex(t["seed"])
                ek, dk = R.keygen_internal(ps, seed[:32], seed[32:])
                ok = ek.hex() == t["ek"].lower() and dk.hex() == t["dk"].lower()
                c["keygen"] += 1
                bad += not ok
        for g in load(d, "mlkem_%s_encaps_test.json" % n)["testGroups"]:
            for t in g["tests"]:
                ek, m = bytes.fromhex(t["ek"]), bytes.fromhex(t["m"])
                if t["result"] == "valid":
                    K, ct = R.encaps_internal(ps, ek, m)
                    ok = R.check_ek(ps, ek) and K.hex() == t["K"].lower() and ct.hex() == t["c"].lower()
                    c["encaps_valid"] += 1
                else:
                    ok = not R.check_ek(ps, ek)
                    c["encaps_invalid"] += 1
                bad += not ok
        for g in load(d, "mlkem_%s_test.json" % n)["testGroups"]:
            for t in g["tests"]:
                if t["result"] != "valid" or "seed" not in t:
                    continue
                seed = bytes.fromhex(t["seed"])
                ek, dk = R.keygen_internal(ps, seed[:32], seed[32:])
                ok = ek.hex() == t["ek"].lower() and R.decaps_internal(ps, dk, bytes.fromhex(t["c"])).hex() == t["K"].lower()
                c["decaps"] += 1
                bad += not ok
        for g in load(d, "mlkem_%s_semi_expanded_decaps_test.json" % n)["testGroups"]:
            for t in g["tests"]:
                dk, ct = bytes.fromhex(t["dk"]), bytes.fromhex(t["c"])
                k = R.PARAMS[ps]["k"]
                du, dv = R.PARAMS[ps]["du"], R.PARAMS[ps]["dv"]
                accepted = R.check_dk(ps, dk) and len(ct) == 32 * (du * k + dv)
                if t["result"] == "valid":
                    ok = accepted and R.decaps_internal(ps, dk, ct).hex() == t["K"].lower()
                else:
                    ok = not accepted
                c["decaps_checks"] += 1
                bad += not ok
        print(ps, c)
    print("MISMATCHES:", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
