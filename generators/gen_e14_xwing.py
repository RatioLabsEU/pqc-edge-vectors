"""Family E14: X-Wing (draft-connolly-cfrg-xwing-kem-11), edge cases of the X25519 half and of the combiner.

X-Wing is ML-KEM-768 and X25519 with a combiner: ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || label). The draft gives
three test vectors, all honest. The cases here are the ones where an implementation built from an ML-KEM library and
an X25519 library can differ from the text:

  - the combiner takes ct_X and pk_X as the bytes received, while X25519 (RFC 7748, Section 5) masks the top bit of a
    u-coordinate and reduces one that is p or more: two encodings of the same point give the same ss_X and a
    different shared secret;
  - ML-KEM never fails on a ciphertext of the right length: with ct_M altered it returns the implicit-rejection value,
    and X-Wing still returns a shared secret;
  - the scalar is clamped, so any 32 bytes are a valid X25519 private value, all zero included;
  - encapsulation MUST perform the encapsulation key check of FIPS 203, Section 7.2, on pk_M and fail;
  - a u-coordinate of low order gives ss_X = 0. The draft does not say to check for it, and its pseudocode returns a
    shared secret; RFC 7748, Section 6.1, lets an implementation abort on the all-zero output. These are "acceptable":
    return the shared secret given here, or refuse. Returning another value is the failure.

Two files: xwing_decaps_test.json (sk, c -> K) and xwing_encaps_test.json (ek, eseed -> c, K).
Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
Usage: gen_e14_xwing.py <output directory>
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_ref as R
import xwing_ref as X

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E14 / "
P = X.P
DRAFT = "draft-connolly-cfrg-xwing-kem-11"


def xof(text, n):
    return hashlib.shake_256((LABEL + text).encode()).digest(n)


def le(v):
    return v.to_bytes(32, "little")


def top(b):
    """The same 32 bytes with the most significant bit of the last byte set."""
    return b[:31] + bytes([b[31] | 0x80])


LOW = [("0", le(0)), ("1", le(1)),
       ("a point of order 8 (e0eb7a7c...)",
        bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")),
       ("the other point of order 8 (5f9c95bc...)",
        bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")),
       ("p - 1", le(P - 1)), ("p (the same point as 0)", le(P)), ("p + 1 (the same point as 1)", le(P + 1)),
       ("0 with the top bit set", top(le(0))), ("p - 1 with the top bit set", top(le(P - 1)))]

NOTES = {
    "Honest": {"bugType": "BASIC", "description": "Keys and ciphertext made as the draft says."},
    "ImplicitRejection": {
        "bugType": "EDGE_CASE",
        "description": "The ML-KEM part of the ciphertext was altered. ML-KEM-768.Decaps returns the implicit-rejection"
                       " value and X-Wing combines it as usual: decapsulation returns a shared secret, not an error."},
    "OtherPoint": {"bugType": "EDGE_CASE",
                   "description": "The X25519 part of the ciphertext is another point. The shared secret changes."},
    "TopBitOfU": {
        "bugType": "EDGE_CASE",
        "description": "A u-coordinate with its most significant bit set. X25519 masks the bit (RFC 7748, Section 5),"
                       " so ss_X is that of the point without the bit; the combiner hashes the bytes as received, so"
                       " the shared secret differs from the one for the encoding without the bit. The Python of"
                       " Appendix B.2 of the draft decodes without masking and gives another ss_X; the text of the"
                       " draft points to RFC 7748, which is followed here."},
    "NonCanonicalU": {
        "bugType": "EDGE_CASE",
        "description": "A u-coordinate of p or more. X25519 accepts it and reduces it modulo p (RFC 7748, Section 5);"
                       " the combiner hashes the bytes as received."},
    "ZeroSharedSecret": {
        "bugType": "EDGE_CASE",
        "description": "A u-coordinate of low order: ss_X is 32 zero bytes. The draft does not ask for a check and its"
                       " pseudocode returns the shared secret given here; RFC 7748, Section 6.1, lets an"
                       " implementation abort on an all-zero output. Either return this shared secret or refuse."},
    "ScalarClamping": {
        "bugType": "EDGE_CASE",
        "description": "An X25519 private value whose bits change when it is clamped (RFC 7748, Section 5). Any 32"
                       " bytes are valid."},
    "ModulusOverflow": {
        "bugType": "MODIFIED_PARAMETER",
        "description": "The ML-KEM part of the encapsulation key has a coefficient of q or more. Encapsulation MUST"
                       " perform the encapsulation key check of FIPS 203, Section 7.2, and fail (Section 4 of the"
                       " draft)."},
    "IncorrectLength": {"bugType": "MODIFIED_PARAMETER",
                        "description": "An input of the wrong length. Keys and ciphertexts have a fixed length"
                                       " (Section 5.1 of the draft)."},
}


def build():
    sk = xof("decapsulation key", 32)
    _sk, pk = X.keygen(sk)
    sk_m, sk_x, pk_m, pk_x = X.expand(sk)
    eseed = xof("eseed", 64)
    ss, ct = X.encaps_derand(pk, eseed)
    assert X.decaps(ct, sk) == ss
    ct_m, ct_x = ct[:X.CT_M_LEN], ct[X.CT_M_LEN:]
    zero = bytes(32)
    for name, u in LOW:
        assert X.x25519(sk_x, u) == zero and X.x25519(eseed[32:], u) == zero, name

    dec, enc = [], []

    def d(comment, c, result, flags, key=sk):
        k = X.decaps(c, key)
        assert (k is None) == (result == "invalid"), comment
        dec.append({"comment": comment, "sk": key.hex(), "c": c.hex(), "K": "" if k is None else k.hex(),
                    "result": result, "flags": flags})
        return k

    def e(comment, ek, es, result, flags):
        r = X.encaps_derand(ek, es)
        assert (r is None) == (result == "invalid"), comment
        enc.append({"comment": comment, "ek": ek.hex(), "eseed": es.hex(), "c": "" if r is None else r[1].hex(),
                    "K": "" if r is None else r[0].hex(), "result": result, "flags": flags})
        return r

    # ---------------- decapsulation ----------------
    k0 = d("honest ciphertext for this key (control)", ct, "valid", ["Honest"])
    assert k0 == ss
    for where, i in (("first byte", 0), ("a byte in the middle of the first component", 480),
                     ("last byte of the first component (c1)", 959), ("first byte of the second component (c2)", 960),
                     ("last byte of ct_M", X.CT_M_LEN - 1)):
        alt = bytearray(ct)
        alt[i] ^= 1
        k = d("ct_M with the lowest bit of its %s flipped: ML-KEM returns the implicit-rejection value and X-Wing"
              " combines it" % where, bytes(alt), "valid", ["ImplicitRejection"])
        assert k != k0
    other = X.x25519(xof("another private value", 32), X.BASE)
    assert d("ct_X replaced by another point", ct_m + other, "valid", ["OtherPoint"]) != k0
    assert ct_x[31] < 0x80
    k = d("ct_X with its top bit set: the same point for X25519, other bytes for the combiner", ct_m + top(ct_x),
          "valid", ["TopBitOfU"])
    assert k != k0 and X.x25519(sk_x, top(ct_x)) == X.x25519(sk_x, ct_x)
    for name, v in (("p + 3 (the point 3)", P + 3), ("p + 9 (the base point, as a non-canonical encoding)", P + 9),
                    ("2^255 - 1 (the point 18)", 2 ** 255 - 1)):
        d("ct_X = %s" % name, ct_m + le(v), "valid", ["NonCanonicalU"])
    assert dec[-2]["K"] != d("ct_X = 9, the base point (canonical; compare with p + 9)", ct_m + le(9), "valid",
                              ["OtherPoint"]).hex()
    for name, u in LOW:
        fl = ["ZeroSharedSecret"] + (["TopBitOfU"] if u[31] & 0x80 else []) + \
             (["NonCanonicalU"] if int.from_bytes(u, "little") & (2 ** 255 - 1) >= P else [])
        d("ct_X = %s: a point of low order, ss_X is all zero" % name, ct_m + u, "acceptable", fl)
    d("ciphertext one byte short", ct[:-1], "invalid", ["IncorrectLength"])
    d("ciphertext one byte long (a zero byte added)", ct + b"\x00", "invalid", ["IncorrectLength"])
    d("ciphertext of ML-KEM-768 alone (1088 bytes)", ct_m, "invalid", ["IncorrectLength"])
    d("decapsulation key of 31 bytes", ct, "invalid", ["IncorrectLength"], key=sk[:-1])
    d("decapsulation key of 33 bytes", ct, "invalid", ["IncorrectLength"], key=sk + b"\x00")

    # ---------------- encapsulation ----------------
    r0 = e("honest key and eseed (control)", pk, eseed, "valid", ["Honest"])
    assert r0 == (ss, ct)
    assert pk_x[31] < 0x80
    r = e("pk_X with its top bit set: the same point for X25519, other bytes for the combiner",
          pk_m + top(pk_x), eseed, "valid", ["TopBitOfU"])
    assert r[1] == ct and r[0] != ss
    for name, v in (("p + 3 (the point 3)", P + 3), ("2^255 - 1 (the point 18)", 2 ** 255 - 1)):
        e("pk_X = %s" % name, pk_m + le(v), eseed, "valid", ["NonCanonicalU"])
    for name, x in (("all zero", bytes(32)), ("all 0xff", b"\xff" * 32),
                    ("0x07 in the first byte and 0x80 in the last, zero elsewhere (only bits that clamping clears)",
                     b"\x07" + bytes(30) + b"\x80")):
        e("X25519 private value in eseed %s" % name, pk, eseed[:32] + x, "valid", ["ScalarClamping"])
    assert enc[-1]["c"][-64:] == enc[-3]["c"][-64:]             # 07..80 clamps to the same scalar as all zero
    for name, u in LOW:
        fl = ["ZeroSharedSecret"] + (["TopBitOfU"] if u[31] & 0x80 else []) + \
             (["NonCanonicalU"] if int.from_bytes(u, "little") & (2 ** 255 - 1) >= P else [])
        e("pk_X = %s: a point of low order, ss_X is all zero" % name, pk_m + u, eseed, "acceptable", fl)

    def overflow(indices):
        b = bytearray(pk_m)
        for i in indices:
            v = R.get_coeff(b, i)
            assert v + R.Q < 4096, i
            R.set_coeff(b, i, v + R.Q)
        assert not R.check_ek(X.PS, bytes(b))
        return bytes(b)

    fits = [i for i in range(3 * 256) if R.get_coeff(pk_m, i) + R.Q < 4096]
    for name, idx in (("the first coefficient that allows it (coefficient %d)" % fits[0], [fits[0]]),
                      ("the last coefficient that allows it (coefficient %d)" % fits[-1], [fits[-1]]),
                      ("every coefficient that allows it (%d of 768)" % len(fits), fits)):
        e("pk_M with %s written as its value plus q" % name, overflow(idx) + pk_x, eseed, "invalid",
          ["ModulusOverflow"])
    e("encapsulation key one byte short", pk[:-1], eseed, "invalid", ["IncorrectLength"])
    e("encapsulation key one byte long (a zero byte added)", pk + b"\x00", eseed, "invalid", ["IncorrectLength"])
    e("encapsulation key of ML-KEM-768 alone (1184 bytes)", pk_m, eseed, "invalid", ["IncorrectLength"])

    out = []
    for fname, typ, tests, order, what in (
            ("xwing_decaps_test.json", "XWingDecapsTest", dec, ("tcId", "comment", "sk", "c", "K", "result", "flags"),
             "X-Wing decapsulation: Decapsulate(c, sk) with the 32-byte decapsulation key."),
            ("xwing_encaps_test.json", "XWingEncapsTest", enc,
             ("tcId", "comment", "ek", "eseed", "c", "K", "result", "flags"),
             "X-Wing encapsulation: EncapsulateDerand(ek, eseed) with the 64-byte eseed.")):
        for i, t in enumerate(tests, 1):
            t["tcId"] = i
        used = sorted({f for t in tests for f in t["flags"]})
        out.append((fname, {
            "algorithm": "X-Wing",
            "header": [what + " Text followed: " + DRAFT + " (23 September 2026); X25519 as in RFC 7748, Section 5.",
                       "'acceptable': return the shared secret given, or refuse. Returning another value is the"
                       " failure. 'invalid': the operation must fail; K is empty."],
            "notes": {k: NOTES[k] for k in used},
            "numberOfTests": len(tests),
            "schema": fname.replace("_test.json", "_test_schema.json"),
            "testGroups": [{"type": typ, "source": SOURCE, "tests": [{k: t[k] for k in order} for t in tests]}],
        }))
    return out


def main(out):
    os.makedirs(out, exist_ok=True)
    for fname, doc in build():
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        c = {r: sum(t["result"] == r for t in doc["testGroups"][0]["tests"]) for r in ("valid", "invalid", "acceptable")}
        print(fname, doc["numberOfTests"], "tests", c, hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1])
