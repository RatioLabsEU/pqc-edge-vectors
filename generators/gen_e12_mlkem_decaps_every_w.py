"""Family E12: ML-KEM decapsulation where the coefficients of w take every value from 0 to q - 1.

Family E11 puts single coefficients of w on the known rounding boundaries of Compress_1 (832/833, 2496/2497 and
882/883). This family does not assume where a wrong rounding would be: across the vectors of one parameter set, every
value of w from 0 to 3328 appears in some coefficient, so any implementation of Compress_1 that differs from the
standard at any value returns a different result in at least one vector.

Construction, as in E11: the ciphertext is an honest encapsulation for an honest key; the secret vector stored in the
decapsulation key is then changed by a polynomial delta with delta * u'[0] chosen so that w has the wanted value in
every coefficient, without changing any message bit (a coefficient whose message bit is 1 only takes values from 833
to 2496, one whose bit is 0 only takes values from 0 to 832 or from 2497 to 3328). Every coefficient of the changed
secret vector is below q, the encapsulation key and its hash are untouched, the key passes the checks of Section 7.3,
and the shared secret is the K of the encapsulation.

As in E11, a library may refuse a decapsulation key whose secret vector does not belong to the stored encapsulation
key, so every vector but the control is "acceptable": return K or refuse the key. Returning another value is the
failure.

Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
Usage: gen_e12_mlkem_decaps_every_w.py <output directory>
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_ref as R
from gen_e11_mlkem_decaps_rounding import decode, ntt_inverse_elementwise

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E12 / "
Q, N = R.Q, R.N
ONES = list(range(833, 2497))                             # Compress_1 gives 1: 1664 values
ZEROS = list(range(0, 833)) + list(range(2497, Q))        # Compress_1 gives 0: 1665 values
assert all(R.compress(1, x) == 1 for x in ONES) and all(R.compress(1, x) == 0 for x in ZEROS)
assert sorted(ONES + ZEROS) == list(range(Q))


def xof(text, n):
    return hashlib.shake_256((LABEL + text).encode()).digest(n)


def build(ps):
    seed = xof(ps + " / base key seed", 64)
    m = xof(ps + " / m", 32)
    ek, dk = R.keygen_internal(ps, seed[:32], seed[32:])
    K, c = R.encaps_internal(ps, ek, m)
    assert R.decaps_internal(ps, dk, c) == K
    u, _fv, w = decode(ps, dk, c)
    bits = [(m[i // 8] >> (i % 8)) & 1 for i in range(N)]
    assert bits == [R.compress(1, x) for x in w]
    u0_inv = ntt_inverse_elementwise(R.ntt(u[0]))
    assert u0_inv is not None, ps
    s0 = R.byte_decode(12, dk[:384])
    where1 = [i for i in range(N) if bits[i] == 1]
    where0 = [i for i in range(N) if bits[i] == 0]
    rounds = max(-(-len(ONES) // len(where1)), -(-len(ZEROS) // len(where0)))
    tests = [{"comment": "Base key of this group and a ciphertext made for it (control: honest key)", "dk": dk.hex(),
              "c": c.hex(), "ek": ek.hex(), "K": K.hex(), "result": "valid", "flags": []}]
    seen = set()
    for r in range(rounds):
        targets = {}
        for n, i in enumerate(where1):
            targets[i] = ONES[(r * len(where1) + n) % len(ONES)]
        for n, i in enumerate(where0):
            targets[i] = ZEROS[(r * len(where0) + n) % len(ZEROS)]
        d = [(w[i] - targets[i]) % Q for i in range(N)]
        s0_new = R._add(s0, R.multiply_ntts(R.ntt(d), u0_inv))
        key = R.byte_encode(12, s0_new) + dk[384:]
        assert R.check_dk(ps, key)                                   # passes Section 7.3
        w2 = decode(ps, key, c)[2]
        assert all(w2[i] == targets[i] for i in range(N))
        assert R.decaps_internal(ps, key, c) == K
        seen.update(w2)
        lo1, hi1 = targets[where1[0]], targets[where1[-1]]
        lo0, hi0 = targets[where0[0]], targets[where0[-1]]
        tests.append({"comment": "every coefficient of w set: where the message bit is 1, the values from %d on (the"
                                 " last is %d); where it is 0, from %d on (the last is %d). Vector %d of %d; together"
                                 " they give w every value from 0 to 3328" % (lo1, hi1, lo0, hi0, r + 1, rounds),
                      "dk": key.hex(), "c": c.hex(), "ek": ek.hex(), "K": K.hex(), "result": "acceptable",
                      "flags": ["EveryValueOfW"]})
    assert seen == set(range(Q)), ps
    for i, t in enumerate(tests, 1):
        t["tcId"] = i
    order = ["tcId", "comment", "dk", "c", "ek", "K", "result", "flags"]
    tests = [{key: t[key] for key in order} for t in tests]
    return {
        "algorithm": "ML-KEM",
        "schema": "mlkem_semi_expanded_decaps_test_schema.json",
        "numberOfTests": len(tests),
        "header": [
            "ML-KEM decapsulation where, across the vectors of the file, the coefficients of w (FIPS 203, Algorithm"
            " 15, line 6) take every value from 0 to 3328. An honest key pair keeps w near 0 or near 1665.",
            "The ciphertext is an honest encapsulation; the secret vector in the decapsulation key was chosen to"
            " move w. The key passes the checks of Section 7.3 and the shared secret is the K of the encapsulation.",
            "Every vector but the control is 'acceptable': return K, or refuse the key (a library may check that the"
            " secret vector belongs to the stored encapsulation key). Returning another value is the failure.",
        ],
        "notes": {
            "EveryValueOfW": {
                "bugType": "EDGE_CASE",
                "description": "The secret vector of the decapsulation key does not belong to the encapsulation key"
                               " stored next to it; it was chosen so that every coefficient of w has a set value."
                               " Compress_1 must give 1 for 833 to 2496 and 0 otherwise. A wrong rounding at any"
                               " value changes the message, the re-encryption check fails and the result is the"
                               " implicit-rejection value.",
            },
        },
        "testGroups": [{"type": "MLKEMDecapsValidationTest", "source": SOURCE, "parameterSet": ps, "tests": tests}],
    }


def main(out):
    os.makedirs(out, exist_ok=True)
    for ps in R.PARAMS:
        doc = build(ps)
        name = "mlkem_%s_semi_expanded_decaps_every_w_test.json" % ps.split("-")[-1]
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(name, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1])
