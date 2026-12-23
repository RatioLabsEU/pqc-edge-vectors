"""Family E5: ML-KEM and ML-DSA private keys in PKCS #8 with the three forms of RFC 9935 and RFC 9881
(seed, expandedKey, both), consistent, inconsistent and malformed.

What the texts say (read on 04-12-2026 in rfc9881.txt and rfc9935.txt from rfc-editor.org):

  - RFC 9881, Section 6, and RFC 9935, Section 6: the private key is a CHOICE of seed [0] IMPLICIT OCTET STRING,
    expandedKey OCTET STRING, or both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }, each with a fixed
    SIZE. A key of another size, or with another tag, is not an encoding of the type: "invalid".
  - RFC 9881, Section 8.2, and RFC 9935, Section 8: with "both", the recipient SHOULD check that the expanded key
    is the one the seed generates; "If the check is done and the seed and the expandedKey are not consistent, the
    recipient MUST reject the private key as malformed". A recipient that does not check is still conformant, and
    the texts do not say which of the two halves it then uses. So an inconsistent "both" is "acceptable": reject
    it, or load it. The vector gives the public key of each half so that a harness can tell which one was used.
  - RFC 9935, Section 8, recalls that FIPS 203, Section 7.3, makes the hash check mandatory before an expanded
    decapsulation key is used. An expandedKey alone whose stored H(ek) is wrong is "invalid".
  - An expandedKey alone that is not what any seed generates (a changed secret vector, a wrong tr or t0 in ML-DSA)
    is not covered by any MUST: "acceptable". RFC 9881 Appendix C.4 and RFC 9935 Appendix C.4 give examples and
    say that only an implementation that regenerates the public key would notice.

Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
Usage: gen_e5_private_key_formats.py <output directory>
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as D
import mlkem_ref as K

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E5 / "
OID = {"ML-KEM-512": (4, 1), "ML-KEM-768": (4, 2), "ML-KEM-1024": (4, 3),
       "ML-DSA-44": (3, 17), "ML-DSA-65": (3, 18), "ML-DSA-87": (3, 19)}

NOTES = {
    "ValidKey": {"bugType": "BASIC", "description": "A well-formed private key; seed and expanded key match."},
    "SeedExpandedMismatch": {
        "bugType": "EDGE_CASE",
        "description": "The 'both' form with an expanded key that is not the one the seed generates. RFC 9881, 8.2,"
                       " and RFC 9935, 8: the recipient SHOULD check, and MUST reject if it checks. A recipient that"
                       " does not check loads the key; which half it uses is not specified."},
    "InconsistentExpandedKey": {
        "bugType": "EDGE_CASE",
        "description": "An expanded key alone that no seed generates. No text requires the recipient to notice."},
    "HashCheck": {
        "bugType": "MISSING_STEP",
        "description": "The H(ek) stored in the ML-KEM decapsulation key is not the hash of the stored"
                       " encapsulation key. FIPS 203, 7.3, requires the hash check before the key is used."},
    "WrongSize": {"bugType": "MODIFIED_PARAMETER",
                  "description": "A component with a length other than the SIZE of the ASN.1 type."},
    "WrongEncoding": {"bugType": "MODIFIED_PARAMETER",
                      "description": "The private key is not an encoding of the CHOICE: wrong tag, wrong order,"
                                     " or bytes after it."},
    "WrongParameterSet": {"bugType": "MODIFIED_PARAMETER",
                          "description": "The algorithm identifier is that of another parameter set."},
}


def xof(text, n):
    return hashlib.shake_256((LABEL + text).encode()).digest(n)


def tlv(tag, body):
    n = len(body)
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | len(nb)]) + nb) + body


def pkcs8(name, choice):
    arc, last = OID[name]
    alg = tlv(0x30, bytes.fromhex("0609608648016503040%d" % arc) + bytes([last]))
    return tlv(0x30, bytes.fromhex("020100") + alg + tlv(0x04, choice))


def f_seed(seed):
    return tlv(0x80, seed)


def f_exp(exp):
    return tlv(0x04, exp)


def f_both(seed, exp):
    return tlv(0x30, tlv(0x04, seed) + tlv(0x04, exp))


def mldsa_public(s, sk):
    """Public key that an expanded ML-DSA private key implies: rho and the high bits of A s1 + s2."""
    rho, _key, _tr, s1, s2, _t0 = s.sk_decode(sk)
    a_hat = D.expand_a(rho, s.k, s.l)
    t = [D.padd(D.intt(p), q) for p, q in zip(D.mat_vec(a_hat, [D.ntt(p) for p in s1]), s2)]
    return rho + b"".join(D.simple_bit_pack([D.power2round(c)[0] for c in p], 1023) for p in t)


class Maker:
    def __init__(self, name):
        self.name = name
        self.kem = name.startswith("ML-KEM")
        self.tests = []
        n = 64 if self.kem else 32
        self.seed, self.other = xof(name + " / seed", n), xof(name + " / another seed", n)
        self.pk, self.exp = self.generate(self.seed)
        self.pk2, self.exp2 = self.generate(self.other)

    def generate(self, seed):
        if self.kem:
            return K.keygen_internal(self.name, seed[:32], seed[32:])
        return D.MLDSA(self.name).keygen_internal(seed)

    def public_of(self, exp):
        if self.kem:
            k = K.PARAMS[self.name]["k"]
            return exp[384 * k:768 * k + 32]
        return mldsa_public(D.MLDSA(self.name), exp)

    def add(self, comment, choice, result, flags, seed=None, exp=None, name=None):
        t = {"tcId": len(self.tests) + 1, "comment": comment,
             "privateKeyPkcs8": pkcs8(name or self.name, choice).hex()}
        if result != "invalid":
            if seed is not None:
                t["publicKeyFromSeed"] = self.generate(seed)[0].hex()
            if exp is not None:
                t["publicKeyFromExpanded"] = self.public_of(exp).hex()
        t["result"], t["flags"] = result, flags
        self.tests.append(t)

    def common(self):
        s, e = self.seed, self.exp
        self.add("seed form", f_seed(s), "valid", ["ValidKey"], seed=s)
        self.add("expandedKey form", f_exp(e), "valid", ["ValidKey"], exp=e)
        self.add("both form, expanded key generated from the seed", f_both(s, e), "valid", ["ValidKey"], seed=s, exp=e)
        self.add("both form, expanded key generated from another seed", f_both(s, self.exp2), "acceptable",
                 ["SeedExpandedMismatch"], seed=s, exp=self.exp2)

    def malformed(self):
        s, e = self.seed, self.exp
        bad = lambda com, choice, fl, **kw: self.add(com, choice, "invalid", fl, **kw)
        bad("seed form, seed one byte short", f_seed(s[:-1]), ["WrongSize"])
        bad("seed form, seed one byte long", f_seed(s + bytes(1)), ["WrongSize"])
        bad("expandedKey form, one byte short", f_exp(e[:-1]), ["WrongSize"])
        bad("expandedKey form, one byte long", f_exp(e + bytes(1)), ["WrongSize"])
        bad("both form, seed one byte short", f_both(s[:-1], e), ["WrongSize"])
        bad("both form, expanded key one byte short", f_both(s, e[:-1]), ["WrongSize"])
        bad("both form, empty seed", f_both(b"", e), ["WrongSize"])
        bad("both form, empty expanded key", f_both(s, b""), ["WrongSize"])
        bad("seed in a plain OCTET STRING (tag 04) instead of [0]: as an expandedKey it has the wrong size",
            tlv(0x04, s), ["WrongEncoding", "WrongSize"])
        bad("expanded key under the tag [0] of the seed form", tlv(0x80, e), ["WrongEncoding", "WrongSize"])
        bad("both form with the two components in the other order", tlv(0x30, tlv(0x04, e) + tlv(0x04, s)),
            ["WrongEncoding"])
        bad("both form with the seed under the tag [0] inside the SEQUENCE", tlv(0x30, tlv(0x80, s) + tlv(0x04, e)),
            ["WrongEncoding"])
        bad("both form with only the seed inside the SEQUENCE", tlv(0x30, tlv(0x04, s)), ["WrongEncoding"])
        bad("seed form followed by one more byte inside the privateKey OCTET STRING", f_seed(s) + bytes(1),
            ["WrongEncoding"])
        bad("both form followed by a third OCTET STRING inside the SEQUENCE",
            tlv(0x30, tlv(0x04, s) + tlv(0x04, e) + tlv(0x04, b"")), ["WrongEncoding"])
        names = [n for n in OID if n[:6] == self.name[:6] and n != self.name]
        for other in names:
            bad("expandedKey form of %s under the algorithm identifier of %s" % (self.name, other), f_exp(e),
                ["WrongParameterSet", "WrongSize"], name=other)
            bad("both form of %s under the algorithm identifier of %s" % (self.name, other), f_both(s, e),
                ["WrongParameterSet", "WrongSize"], name=other)

    def mlkem(self):
        s, e = self.seed, self.exp
        k = K.PARAMS[self.name]["k"]
        h_off, z_off = 768 * k + 32, 768 * k + 64
        mis = lambda com, exp, fl=(): self.add(com, f_both(s, exp), "acceptable",
                                               ["SeedExpandedMismatch"] + list(fl), seed=s, exp=exp)
        z = bytearray(e)
        z[-1] ^= 1
        mis("both form, expanded key differs from the seed only in z (one bit); the key pair is the same and only"
            " the implicit-rejection values differ", bytes(z))
        sv = bytearray(e)
        K.set_coeff(sv, 0, (K.get_coeff(sv, 0) + 1) % K.Q)
        sv = bytes(sv)
        mis("both form, expanded key differs from the seed only in the first coefficient of the secret vector", sv)
        hh = bytearray(e)
        hh[h_off] ^= 1
        hh = bytes(hh)
        mis("both form, expanded key differs from the seed only in the stored H(ek) (one bit); a recipient that uses"
            " the expanded half must refuse it by the hash check", hh, ["HashCheck"])
        assert K.check_dk(self.name, sv) and not K.check_dk(self.name, hh)
        self.add("expandedKey form with the first coefficient of the secret vector changed; the stored H(ek) is"
                 " right, so the key passes FIPS 203, 7.3", f_exp(sv), "acceptable", ["InconsistentExpandedKey"],
                 exp=sv)
        self.add("expandedKey form with one bit of the stored H(ek) changed", f_exp(hh), "invalid", ["HashCheck"])
        assert z_off + 32 == len(e)

    def mldsa(self):
        s, e = self.seed, self.exp
        d = D.MLDSA(self.name)
        s1_off = 128
        t0_off = len(e) - 416 * d.k
        mis = lambda com, exp: self.add(com, f_both(s, exp), "acceptable", ["SeedExpandedMismatch"], seed=s, exp=exp)

        def flip(off):
            b = bytearray(e)
            b[off] ^= 1
            return bytes(b)

        def s1_changed():
            b = bytearray(e)
            mask = (1 << d.ebits) - 1
            v = b[s1_off] & mask
            b[s1_off] = (b[s1_off] & ~mask & 0xFF) | ((v + 1) % (2 * d.eta + 1))    # another value in [0, 2*eta]
            return bytes(b)

        key, tr, s1, t0 = flip(32), flip(64), s1_changed(), flip(t0_off)
        assert self.public_of(s1) != self.pk and self.public_of(t0) == self.pk
        mis("both form, expanded key differs from the seed only in K (one bit); the public key is the same and"
            " deterministic signatures differ", key)
        mis("both form, expanded key differs from the seed only in tr (one bit); signatures made with the expanded"
            " half do not verify", tr)
        mis("both form, expanded key differs from the seed only in the first coefficient of s1", s1)
        mis("both form, expanded key differs from the seed only in the first coefficient of t0", t0)
        self.add("expandedKey form with one bit of tr changed: tr is not the hash of the public key that the key"
                 " implies", f_exp(tr), "acceptable", ["InconsistentExpandedKey"], exp=tr)
        self.add("expandedKey form with the first coefficient of t0 changed: t0 is not the low part of A s1 + s2",
                 f_exp(t0), "acceptable", ["InconsistentExpandedKey"], exp=t0)

    def document(self):
        self.common()
        self.mlkem() if self.kem else self.mldsa()
        self.malformed()
        used = {f for t in self.tests for f in t["flags"]}
        return {
            "algorithm": self.name,
            "header": [
                "Private keys in PKCS #8 (OneAsymmetricKey) in the three forms of RFC 9881 and RFC 9935: seed,"
                " expandedKey and both; consistent, inconsistent and malformed.",
                "valid: the key must load, and its public key is publicKeyFromSeed or publicKeyFromExpanded (they"
                " are equal). invalid: the key must be refused. acceptable: the key may be refused or loaded; if it"
                " loads, its public key is one of the two given, which tells which half was used.",
            ],
            "notes": {k: v for k, v in NOTES.items() if k in used},
            "numberOfTests": len(self.tests),
            "schema": "private_key_pkcs8_schema.json",
            "testGroups": [{"type": "PrivateKeyPkcs8Import", "source": SOURCE, "parameterSet": self.name,
                            "tests": self.tests}],
        }


def main(out):
    os.makedirs(out, exist_ok=True)
    for name in OID:
        m = Maker(name)
        assert m.public_of(m.exp) == m.pk, name
        doc = m.document()
        fname = name.lower().replace("-", "") .replace("mlkem", "mlkem_").replace("mldsa", "mldsa_") + \
            "_private_key_pkcs8_test.json"
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        res = {}
        for t in doc["testGroups"][0]["tests"]:
            res[t["result"]] = res.get(t["result"], 0) + 1
        print(fname, doc["numberOfTests"], "tests", res, hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1])
