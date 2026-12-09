"""Family E11: ML-KEM decapsulation with a coefficient of w exactly on a rounding boundary of Compress_1.

Algorithm 15 of FIPS 203 computes w = v' - NTT^-1(s_hat^T o NTT(u')) and takes the message bits as Compress_1(w).
Compress_1 gives 1 for 833 <= w <= 2496 and 0 otherwise. With an honest key pair, w is within a small noise of 0 or
of 1665, so the boundaries 832/833 and 2496/2497 are never reached, and a wrong constant there goes unseen.

Here the ciphertext is an honest encapsulation for an honest key, and the secret vector inside the decapsulation key
is then changed by a polynomial delta chosen so that delta * u'[0] is zero everywhere except at the chosen
coefficients, where it moves w to the chosen value on the right side of the boundary. Every coefficient of the
changed secret vector is below q, the encapsulation key and its hash are untouched, so the key passes the checks of
Section 7.3, and Algorithm 18 has a defined result: the message bits are the same, re-encryption gives the same
ciphertext, and the shared secret is the K of the encapsulation. An implementation that rounds wrongly at the
boundary gets another message and returns the implicit-rejection value instead.

Some libraries check, when they import a decapsulation key, that its secret vector belongs to the encapsulation key
stored in it, and refuse these keys. The standard does not ask for that check on decapsulation and does not forbid
it. So every vector but the control is "acceptable": return K or refuse the key. Returning another value is the
failure.

Values used: 833 and 2496 (first and last that give 1), 832 and 2497 (last and first that give 0), 882 and 883
(inside the range that gives 1; a known wrong lower limit was 883).

Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
Usage: gen_e11_mlkem_decaps_rounding.py <output directory>
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_ref as R

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E11 / "
Q, N = R.Q, R.N
ONE = (833, 882, 883, 2496)       # Compress_1 gives 1
ZERO = (832, 2497)                # Compress_1 gives 0


def xof(text, n):
    return hashlib.shake_256((LABEL + text).encode()).digest(n)


def ntt_inverse_elementwise(f_hat):
    """Inverse of f in T_q: each pair (a0, a1) is a0 + a1 X modulo X^2 - gamma. None if some pair is not invertible."""
    out = [0] * N
    for i in range(128):
        a0, a1 = f_hat[2 * i], f_hat[2 * i + 1]
        det = (a0 * a0 - a1 * a1 * R.GAMMAS[i]) % Q
        if det == 0:
            return None
        inv = pow(det, Q - 2, Q)
        out[2 * i], out[2 * i + 1] = a0 * inv % Q, -a1 * inv % Q
    return out


def decode(ps, dk, c):
    """u', v' and w of Algorithm 15."""
    p = R.PARAMS[ps]
    k, du, dv = p["k"], p["du"], p["dv"]
    c1, c2 = c[:32 * du * k], c[32 * du * k:]
    u = [[R.decompress(du, x) for x in R.byte_decode(du, c1[32 * du * i:32 * du * (i + 1)])] for i in range(k)]
    fv = R.byte_decode(dv, c2)
    v = [R.decompress(dv, x) for x in fv]
    s_hat = [R.byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(k)]
    acc = [0] * N
    for j in range(k):
        acc = R._add(acc, R.multiply_ntts(s_hat[j], R.ntt(u[j])))
    return u, fv, R._sub(v, R.ntt_inv(acc))


def build(ps):
    p = R.PARAMS[ps]
    k, dv = p["k"], p["dv"]
    seed = xof(ps + " / base key seed", 64)
    m = xof(ps + " / m", 32)
    ek, dk = R.keygen_internal(ps, seed[:32], seed[32:])
    K, c = R.encaps_internal(ps, ek, m)
    assert R.decaps_internal(ps, dk, c) == K
    u, fv, w = decode(ps, dk, c)
    bits = [(m[i // 8] >> (i % 8)) & 1 for i in range(N)]
    assert bits == [R.compress(1, x) for x in w]
    u0_inv = ntt_inverse_elementwise(R.ntt(u[0]))
    assert u0_inv is not None, ps
    s0 = R.byte_decode(12, dk[:384])
    tests = []

    def add(comment, targets, flags):
        """targets: {coefficient index: value of w wanted}."""
        d = [0] * N
        for i, val in targets.items():
            assert R.compress(1, val) == bits[i], (comment, i)
            d[i] = (w[i] - val) % Q
        delta_hat = R.multiply_ntts(R.ntt(d), u0_inv)
        s0_new = R._add(s0, delta_hat)
        key = R.byte_encode(12, s0_new) + dk[384:]
        assert R.check_dk(ps, key), comment                     # passes Section 7.3
        w2 = decode(ps, key, c)[2]
        assert all(w2[i] == (targets[i] if i in targets else w[i]) for i in range(N)), comment
        assert R.decaps_internal(ps, key, c) == K, comment
        tests.append({"comment": comment, "dk": key.hex(), "c": c.hex(), "ek": ek.hex(), "K": K.hex(),
                      "result": "acceptable" if targets else "valid", "flags": flags})

    add("Base key of this group and a ciphertext made for it (control: honest key)", {}, [])

    def pick(bit, pred):
        return next(i for i in range(N) if bits[i] == bit and pred(i))

    def last(bit):
        return next(i for i in reversed(range(N)) if bits[i] == bit)

    # In ML-KEM-1024 (dv = 5) the lane-7 choice also wants the two bits of coefficient i - 1 that share a byte with
    # coefficient i to be set: a decompression that lets them leak moves w by a few units there.
    leak = (lambda i: (fv[i - 1] >> 2) & 3 == 3) if dv == 5 else (lambda i: True)
    for val in (833, 882, 883, 2496, 832, 2497):
        bit = 1 if val in ONE else 0
        where = [("the first coefficient with that message bit", pick(bit, lambda i: True)),
                 ("a coefficient in lane 7 of 8", pick(bit, lambda i: i % 16 == 7 and leak(i))),
                 ("a coefficient in lane 15 of 16", pick(bit, lambda i: i % 16 == 15)),
                 ("the last coefficient with that message bit", last(bit))]
        for what, i in where:
            add("w = %d at %s (coefficient %d); Compress_1 gives %d" % (val, what, i, bit), {i: val},
                ["RoundingBoundary"])
    add("every coefficient of w on the boundary nearest to q/4: 833 where the message bit is 1, 832 where it is 0",
        {i: 833 if bits[i] else 832 for i in range(N)}, ["RoundingBoundary"])
    add("every coefficient of w on the boundary nearest to 3q/4: 2496 where the message bit is 1, 2497 where it is 0",
        {i: 2496 if bits[i] else 2497 for i in range(N)}, ["RoundingBoundary"])

    for i, t in enumerate(tests, 1):
        t["tcId"] = i
    order = ["tcId", "comment", "dk", "c", "ek", "K", "result", "flags"]
    tests = [{key: t[key] for key in order} for t in tests]
    return {
        "algorithm": "ML-KEM",
        "schema": "mlkem_semi_expanded_decaps_test_schema.json",
        "numberOfTests": len(tests),
        "header": [
            "ML-KEM decapsulation where a coefficient of w (FIPS 203, Algorithm 15, line 6) is exactly on a rounding"
            " boundary of Compress_1: 832/833 or 2496/2497. An honest key pair never reaches them.",
            "The ciphertext is an honest encapsulation; the secret vector in the decapsulation key was chosen to"
            " move w. The key passes the checks of Section 7.3 and the shared secret is the K of the encapsulation.",
            "Every vector but the control is 'acceptable': return K, or refuse the key (a library may check that the"
            " secret vector belongs to the stored encapsulation key). Returning another value is the failure.",
        ],
        "notes": {
            "RoundingBoundary": {
                "bugType": "EDGE_CASE",
                "description": "The secret vector of the decapsulation key does not belong to the encapsulation key"
                               " stored next to it; it was chosen so that w has the given value. Compress_1 must"
                               " give 1 for 833 to 2496 and 0 otherwise. A wrong rounding changes the message, the"
                               " re-encryption check fails and the result is the implicit-rejection value.",
            },
        },
        "testGroups": [{"type": "MLKEMDecapsValidationTest", "source": SOURCE, "parameterSet": ps, "tests": tests}],
    }


def main(out):
    os.makedirs(out, exist_ok=True)
    for ps in R.PARAMS:
        doc = build(ps)
        name = "mlkem_%s_semi_expanded_decaps_rounding_test.json" % ps.split("-")[-1]
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(name, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1])
