"""Family E2 (c): ML-KEM decapsulation keys that fail the hash check at every position.

FIPS 203, Section 7.3 (hash check): decapsulation must reject a key whose stored hash differs from
H(dk[384k : 768k+32]). Wycheproof has two such vectors per set: the FIRST byte of the hash changed, and the
FIRST byte of the embedded encapsulation key changed. A check that compares only part of the 32 bytes, or hashes
only part of the embedded key, passes both.

Here: one bit flipped in each of the 32 bytes of the stored hash (the bit position varies), and one bit flipped
at chosen places of the embedded encapsulation key (start, middle and end of the vector t, and the seed rho),
without touching the hash. Every modified embedded key still has all its coefficients below q, so the only
reason to reject is the hash check. Two controls: the base key, and the base key with z modified (z is not
covered by the hash and is not used for a well-formed ciphertext, so the result is the same K).

Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
Usage: gen_e2c_mlkem_decaps_hash.py <output directory>
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_ref as R

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E2c / "


def xof(text, n):
    return hashlib.shake_256((LABEL + text).encode()).digest(n)


def build(ps):
    k = R.PARAMS[ps]["k"]
    # The base key is the first of a fixed sequence whose H(ek) has a zero byte among its first 16 bytes: a hash
    # check done with a string comparison (it stops at the first zero byte) is then caught by the vectors below
    # that flip a bit in a later byte of the stored hash.
    m = xof(ps + " / m", 32)
    for attempt in range(1 << 16):
        seed = xof(ps + " / base key seed" + ("" if attempt == 0 else " / %d" % attempt), 64)
        ek, dk = R.keygen_internal(ps, seed[:32], seed[32:])
        if 0 in R.H(ek)[:16]:
            break
    else:
        raise RuntimeError("no base key with a zero byte in H(ek)")
    K, c = R.encaps_internal(ps, ek, m)
    assert R.check_dk(ps, dk) and R.decaps_internal(ps, dk, c) == K
    ek_off, h_off, z_off = 384 * k, 768 * k + 32, 768 * k + 64
    tests = []

    def add(comment, key, result, flags, ct=None):
        key = bytes(key)
        emb = key[ek_off:h_off]
        ok = R.check_dk(ps, key)
        assert ok == (result == "valid"), comment
        assert R.check_ek(ps, emb), comment  # coefficients stay in range: only the hash check can fail
        t = {"comment": comment, "dk": key.hex(), "c": (c if ct is None else ct).hex(), "ek": emb.hex()}
        if result == "valid" and ct is None:
            assert R.decaps_internal(ps, key, c) == K
            t["K"] = K.hex()
        elif result == "valid":
            # implicit rejection (FIPS 203, Algorithm 18): the shared secret is J(z || c), with the z of THIS key
            kbar = R.decaps_internal(ps, key, ct)
            assert len(ct) == len(c) and kbar != K and kbar == hashlib.shake_256(key[z_off:z_off + 32] + ct).digest(32)
            t["K"] = kbar.hex()
        t["result"] = result
        t["flags"] = flags
        tests.append(t)

    add("Base key of this group and a ciphertext made for it (control)", dk, "valid", [])
    b = bytearray(dk)
    b[z_off] ^= 1
    b[-1] ^= 0x80
    add("Base key with two bits of z flipped: z is not covered by the hash and is not used for this ciphertext",
        b, "valid", [])

    for i in range(32):
        b = bytearray(dk)
        b[h_off + i] ^= 1 << (i % 8)
        add("Bit %d of byte %d of the stored hash flipped" % (i % 8, i), b, "invalid", ["InvalidDecapsulationKey"])

    t_len = 384 * k
    places = [("last byte of the first polynomial of t", 383), ("middle of t", t_len // 2),
              ("last byte of t", t_len - 1), ("first byte of rho", t_len), ("byte 16 of rho", t_len + 16),
              ("last byte of rho", t_len + 31)]
    for what, off in places:
        done = False
        for bit in range(8):
            b = bytearray(dk)
            b[ek_off + off] ^= 1 << bit
            if R.check_ek(ps, bytes(b[ek_off:h_off])):
                add("Embedded encapsulation key: bit %d flipped in the %s; stored hash unchanged" % (bit, what), b,
                    "invalid", ["InvalidDecapsulationKey"])
                done = True
                break
        assert done, what

    # Implicit rejection with an expanded key. The ciphertexts above are well formed, so z is never used. Here the
    # ciphertext is altered and the expected K is J(z || c). The key is the one with z modified (second control):
    # an import that drops z, zeroes it or reads it at the wrong offset returns another K.
    zkey = bytearray(dk)
    zkey[z_off] ^= 1
    zkey[-1] ^= 0x80
    du_len = len(c) - 32 * R.PARAMS[ps]["dv"]
    alt = []
    # One bit in the first and in the last byte of u and of v, chosen so that the altered ciphertext still decrypts
    # to the same message: re-encryption then gives the original c, which differs from the one presented in that
    # single byte. A comparison that skips that byte is the only way to miss it.
    for what, off in (("the first byte of u", 0), ("the last byte of u", du_len - 1),
                      ("the first byte of v", du_len), ("the last byte of v", len(c) - 1)):
        for bit in range(8):
            x = bytearray(c)
            x[off] ^= 1 << bit
            if R.kpke_decrypt(ps, bytes(zkey[:384 * k]), bytes(x)) == m:
                alt.append(("bit %d flipped in %s; re-encryption differs from it in that byte only" % (bit, what),
                            bytes(x)))
                break
        else:
            raise RuntimeError(ps + ": no single-byte difference found in " + what)
    alt.append(("all bytes zero", bytes(len(c))))
    alt.append(("all bytes 0xff", bytes([255]) * len(c)))
    for what, ct in alt:
        add("Key with z modified and a ciphertext that fails re-encryption (%s): K is J(z || c)" % what, zkey, "valid",
            ["ImplicitRejection"], ct)

    for n, t in enumerate(tests, 1):
        t["tcId"] = n
    order = ["tcId", "comment", "dk", "c", "ek", "K", "result", "flags"]
    tests = [{key: t[key] for key in order if key in t} for t in tests]
    return {
        "algorithm": "ML-KEM",
        "schema": "mlkem_semi_expanded_decaps_test_schema.json",
        "numberOfTests": len(tests),
        "header": [
            "ML-KEM decapsulation keys that fail the hash check of FIPS 203, Section 7.3, at every byte of the"
            " stored hash and at chosen places of the embedded encapsulation key.",
            "Also implicit rejection with an expanded key whose z was modified.",
        ],
        "notes": {
            "InvalidDecapsulationKey": {"bugType": "BASIC", "description": "The decapsulation key is invalid."},
            "ImplicitRejection": {
                "bugType": "EDGE_CASE",
                "description": "The ciphertext fails the re-encryption check of Algorithm 18 of FIPS 203, so the"
                               " shared secret is J(z || c), computed with the z stored in the decapsulation key.",
            },
        },
        "testGroups": [{"type": "MLKEMDecapsValidationTest", "source": SOURCE, "parameterSet": ps, "tests": tests}],
    }


def main(out):
    os.makedirs(out, exist_ok=True)
    for ps in R.PARAMS:
        doc = build(ps)
        name = "mlkem_%s_semi_expanded_decaps_hash_check_test.json" % ps.split("-")[-1]
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(name, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1])
