"""Checks mldsa_ref.py against the public Wycheproof vectors of ML-DSA.

  sign_seed files: key generation from the seed (public key), mu, and the deterministic or randomized signature,
                   byte for byte.
  verify files:    every vector must be accepted or rejected as the file says.
Usage: selftest_mldsa.py <wycheproof/testvectors_v1>     Prints the number of mismatches; exit code 1 if any.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as R


def load(d, name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return json.load(f)


def main(d):
    bad = 0
    for ps in ("44", "65", "87"):
        s = R.MLDSA("ML-DSA-" + ps)
        n = wrong = 0
        for g in load(d, "mldsa_%s_sign_seed_test.json" % ps)["testGroups"]:
            seed = bytes.fromhex(g["privateSeed"])
            if len(seed) != 32:
                continue
            pk, sk = s.keygen_internal(seed)
            n += 1
            if g["publicKey"] is not None and pk.hex() != g["publicKey"]:
                wrong += 1
                print("  keygen differs", ps, g["tests"][0]["tcId"])
                continue
            for t in g["tests"]:
                rnd = bytes.fromhex(t["rnd"]) if "rnd" in t else bytes(32)
                n += 1
                if "msg" in t:
                    ctx = bytes.fromhex(t.get("ctx", ""))
                    sig = s.sign(sk, bytes.fromhex(t["msg"]), ctx, rnd)
                    ok = (sig is None) if t["result"] == "invalid" else (sig is not None and sig.hex() == t["sig"])
                    if ok and sig is not None and "mu" in t:
                        ok = s.mu(pk, bytes([0, len(ctx)]) + ctx + bytes.fromhex(t["msg"])).hex() == t["mu"]
                else:
                    ok = s.sign_mu(sk, bytes.fromhex(t["mu"]), rnd).hex() == t["sig"]
                if not ok:
                    wrong += 1
                    print("  sign differs", ps, t["tcId"], t["comment"][:60])
        print("ML-DSA-%s sign_seed: %d checks, %d mismatches" % (ps, n, wrong), flush=True)
        bad += wrong
        n = wrong = 0
        for g in load(d, "mldsa_%s_verify_test.json" % ps)["testGroups"]:
            pk = bytes.fromhex(g["publicKey"])
            for t in g["tests"]:
                n += 1
                if "msg" in t:
                    got = s.verify(pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]), bytes.fromhex(t.get("ctx", "")))
                else:
                    got = s.verify_mu(pk, bytes.fromhex(t["mu"]), bytes.fromhex(t["sig"]))
                if got != (t["result"] == "valid"):
                    wrong += 1
                    print("  verify differs", ps, t["tcId"], t["result"], t["comment"][:60])
        print("ML-DSA-%s verify: %d vectors, %d mismatches" % (ps, n, wrong), flush=True)
        bad += wrong
    print("total mismatches:", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
