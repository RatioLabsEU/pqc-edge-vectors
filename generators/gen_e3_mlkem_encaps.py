"""Family E3: ML-KEM encapsulation keys with ONE (or a few) out-of-range coefficients at chosen positions.

FIPS 203, Section 7.2 (modulus check): an encapsulation key whose ByteEncode12(ByteDecode12(ek)) differs from ek
must be rejected. Wycheproof already has
  * 'CCTV/modulus': a single coefficient, only at the first and last position of each polynomial, values q and 4095;
  * 'FIPS 203' / "Public key not reduced": 100 keys per set, each with roughly a hundred or more bad coefficients.
What is missing is the sparse case away from the ends: one bad coefficient in the middle of a polynomial, at the
edges of the blocks a vectorised or unrolled check works on, and values that a byte-wise or masked comparison
gets wrong. A check that looks at a prefix, skips a tail, or compares lanes incorrectly passes the existing
vectors and fails these.

Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
Usage: gen_e3_mlkem_encaps.py <output directory>
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_ref as R

Q = R.Q
SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E3 / "

# Positions inside one polynomial (256 coefficients): the ends, and both sides of every power-of-two block edge.
POSITIONS = [0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 192, 223, 224, 239,
             240, 247, 248, 251, 252, 253, 254, 255]
# Values >= q other than q itself: q+1; 0xE00 and 0xF00 (low byte below the low byte of q = 0xD01, so a
# byte-by-byte comparison done in the wrong order accepts them); 4094; 4095 (all ones).
VALUES = [3330, 0xE00, 0xF00, 4094, 4095]


def xof(text, n):
    return hashlib.shake_256((LABEL + text).encode()).digest(n)


def build(ps):
    k = R.PARAMS[ps]["k"]
    seed = xof(ps + " / base key seed", 64)
    m = xof(ps + " / m", 32)
    ek, _dk = R.keygen_internal(ps, seed[:32], seed[32:])
    assert R.check_ek(ps, ek)
    K, c = R.encaps_internal(ps, ek, m)
    tests = []

    def add(comment, key, result="invalid", flags=("ModulusOverflow",), ct=b"", ss=b""):
        key = bytes(key)
        if result == "invalid":
            assert len(key) == len(ek) and not R.check_ek(ps, key), comment
        tests.append({"comment": comment, "flags": list(flags), "ek": key.hex(), "m": m.hex(), "c": ct.hex(),
                      "K": ss.hex(), "result": result})

    add("Base key of this group, well formed (control)", ek, "valid", (), c, K)

    # A. One coefficient equal to q, everything else untouched.
    for poly in range(k):
        for pos in POSITIONS:
            b = bytearray(ek)
            R.set_coeff(b, 256 * poly + pos, Q)
            add("Coefficient %d of polynomial %d is q (3329)" % (pos, poly), b)

    # B. One coefficient with another out-of-range value, at an odd and an even interior position.
    spots = [(0, 1), (k // 2, 128), (k - 1, 254)]
    for v in VALUES:
        for poly, pos in spots:
            b = bytearray(ek)
            R.set_coeff(b, 256 * poly + pos, v)
            add("Coefficient %d of polynomial %d is %d (0x%03x)" % (pos, poly, v, v), b)

    # C. Alias of the base key: one coefficient c < 4096 - q replaced by c + q. After reduction modulo q this is
    #    exactly the base key, so an implementation that reduces instead of rejecting returns the c and K of the
    #    control vector.
    eligible = [i for i in range(256 * k) if R.get_coeff(ek, i) + Q < 4096]
    for poly in range(k):
        mine = [i for i in eligible if i // 256 == poly]
        for i in (mine[0], mine[len(mine) // 2], mine[-1]):
            b = bytearray(ek)
            R.set_coeff(b, i, R.get_coeff(ek, i) + Q)
            add("Coefficient %d of polynomial %d is its value in the base key plus q; the key reduces to the base key"
                % (i % 256, poly), b)
    b = bytearray(ek)
    for i in eligible:
        R.set_coeff(b, i, R.get_coeff(ek, i) + Q)
    add("Every coefficient below 4096 - q is its value in the base key plus q (%d coefficients); the key reduces to"
        " the base key" % len(eligible), b)

    # D. Several at once.
    b = bytearray(ek)
    R.set_coeff(b, 2, Q)
    R.set_coeff(b, 3, Q)
    add("Coefficients 2 and 3 of polynomial 0 are q (they share one byte of the encoding)", b)
    b = bytearray(ek)
    for poly in range(k):
        R.set_coeff(b, 256 * poly + 100, Q)
    add("Coefficient 100 of every polynomial is q", b)
    b = bytearray(ek)
    for i in range(256 * k):
        R.set_coeff(b, i, Q)
    add("Every coefficient is q (the vector t reduces to zero)", b)
    add("Every coefficient is 4095 (all the bytes of t are 0xff)", b"\xff" * (384 * k) + ek[384 * k:])

    # E. Two neighbours that share the middle byte of their three-byte encoding: one is out of range by one (q) and
    #    the other is the largest valid value (q - 1 = 0xd00) or zero, in both orders.
    for lo, hi in ((Q - 1, Q), (Q, Q - 1), (Q, 0), (0, Q)):
        b = bytearray(ek)
        R.set_coeff(b, 100, lo)
        R.set_coeff(b, 101, hi)
        add("Coefficients 100 and 101 of polynomial 0 are %d and %d (they share one byte of the encoding)" % (lo, hi), b)

    # F. Diagonal (added after the mutation study): in every polynomial and every block of 16 coefficients, one
    #    coefficient equal to q, in a lane that changes with the block. Blocks A to E reach lanes 5, 6 and 10 of 16
    #    only by chance; with this, a check that skips any one lane of 4, 8 or 16, or any one block, is caught in
    #    every polynomial.
    for poly in range(k):
        for block in range(16):
            pos = 16 * block + (block + 5 * poly) % 16
            b = bytearray(ek)
            R.set_coeff(b, 256 * poly + pos, Q)
            add("Diagonal: coefficient %d of polynomial %d is q (block %d of 16, lane %d of 16)"
                % (pos, poly, block, pos % 16), b)

    for n, t in enumerate(tests, 1):
        t["tcId"] = n
    order = ["tcId", "comment", "flags", "ek", "m", "c", "K", "result"]
    tests = [{key: t[key] for key in order} for t in tests]
    doc = {
        "algorithm": "ML-KEM",
        "schema": "mlkem_encaps_test_schema.json",
        "numberOfTests": len(tests),
        "header": [
            "ML-KEM encapsulation keys with a small number of out-of-range coefficients at chosen positions.",
            "Expected result from FIPS 203, Section 7.2 (modulus check).",
        ],
        "notes": {
            "ModulusOverflow": {
                "bugType": "CAN_OF_WORMS",
                "description": "These encapsulation keys have polynomial coefficients that overflow the field prime"
                               " and should fail the Modulus check of Section 7.2 of FIPS 203.",
            }
        },
        "testGroups": [{"type": "MLKEMEncapsTest", "source": SOURCE, "parameterSet": ps, "tests": tests}],
    }
    return doc


def main(out):
    os.makedirs(out, exist_ok=True)
    for ps in R.PARAMS:
        doc = build(ps)
        name = "mlkem_%s_encaps_sparse_modulus_test.json" % ps.split("-")[-1]
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(name, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1])
