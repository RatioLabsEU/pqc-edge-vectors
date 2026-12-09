"""Family E8: Composite ML-DSA (RFC 10073), verification. One file per composite algorithm.

The public test vectors of RFC 10073 (Appendix E) are all valid signatures. These add the other side: for each of
the 18 algorithms, signatures that are well formed but were made for another message representative, another
context of the ML-DSA component, another encoding of the traditional component, or that are put together from the
wrong pieces. What the text says:

  - Section 3.3: valid "if and only if all component signatures were successfully validated"; a context longer
    than 255 bytes is an error; a component that cannot be deserialized or is "not of the correct type or length"
    makes the signature invalid.
  - Section 2.2: M' = Prefix || Label || len(ctx) || ctx || PH(M), and the ML-DSA component is verified with the
    Label as its context (Section 3.3, step 4).
  - Section 9.2.2: the ML-DSA half of one signature with the traditional half of another signature of the same
    message "will also be valid". Those vectors are VALID here.
  - Section 4: ECDSA signatures are Ecdsa-Sig-Value in DER; ECDSA public keys are uncompressed points; Section 6.1
    fixes the RSASSA-PSS parameters (SHALL); Section 6 lets an implementation reject RSA exponents other than
    65537 (MAY); Section 10.6 encourages lenient parsing of the traditional key material.
  - Where a text leaves the result open the vector is "acceptable": an ECDSA signature that is BER but not DER, or
    has a byte after it; a compressed ECDSA public key; an RSA exponent of 3; a DigestInfo without the NULL; an
    RSA key of another size than the one in the name of the algorithm.

Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
Usage: gen_e8_composite_verify.py <output directory> [algorithm ...]
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import composite_ref as C
import mldsa_ref as D

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E8 / "

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "MixedSignatures": {
        "bugType": "EDGE_CASE",
        "description": "The ML-DSA half of one signature and the traditional half of another signature of the same"
                       " message and context. RFC 10073, Section 9.2.2, says it is valid."},
    "EcdsaMalleability": {
        "bugType": "EDGE_CASE",
        "description": "The ECDSA half is (r, n - s) of a valid signature, which is also a valid ECDSA signature;"
                       " RFC 10073, Section 9.2.2: this property passes through to the composite."},
    "MessageRepresentative": {
        "bugType": "CAN_OF_WORMS",
        "description": "Both halves are well-formed signatures by the right keys over a message representative"
                       " other than Prefix || Label || len(ctx) || ctx || PH(M)."},
    "ContextMismatch": {"bugType": "CAN_OF_WORMS",
                        "description": "The signature was made for another application context."},
    "InvalidContext": {"bugType": "MODIFIED_PARAMETER",
                       "description": "The context has 256 bytes; Section 3.3, step 1, makes it an error."},
    "ComponentContext": {
        "bugType": "CAN_OF_WORMS",
        "description": "The ML-DSA half was made with a context other than the Label, or as a stand-alone or"
                       " pre-hash ML-DSA signature. Section 3.3, step 4, verifies it with mldsa_ctx = Label."},
    "StandaloneComponent": {
        "bugType": "CAN_OF_WORMS",
        "description": "The traditional half is a signature over the message itself, or over its hash, and not"
                       " over M'."},
    "ComponentsDisagree": {"bugType": "CAN_OF_WORMS",
                           "description": "Each half is a valid signature, but of a different representative."},
    "Structure": {"bugType": "MODIFIED_PARAMETER",
                  "description": "The pieces are missing, in the wrong order or of the wrong length."},
    "ModifiedSignature": {"bugType": "BASIC", "description": "One bit of a valid signature was changed."},
    "TraditionalEncoding": {
        "bugType": "MODIFIED_PARAMETER",
        "description": "The traditional half uses an encoding or parameters other than those RFC 10073 fixes"
                       " for this algorithm (padding, hash, salt length, range of the values)."},
    "LenientEncoding": {
        "bugType": "EDGE_CASE",
        "description": "The traditional half or key is encoded in a way that some implementations accept and the"
                       " text does not clearly forbid for a verifier (BER instead of DER, a byte after the"
                       " signature, a compressed point, exponent 3, DigestInfo without NULL)."},
    "WrongKeySize": {
        "bugType": "EDGE_CASE",
        "description": "The RSA key has another size than the one in the name of the algorithm. Section 3.3, step 2,"
                       " says that a component key not of the correct length makes the signature invalid; Section"
                       " 10.6 encourages lenient parsing of the traditional key, and the reference implementation"
                       " of the working group accepts it. Both behaviours exist."},
}

OTHER_LABEL = {"pss": "pkcs15", "pkcs15": "pss"}


def xof(text, n):
    return hashlib.shake_256((LABEL + text).encode()).digest(n)


def sibling(name):
    """Another composite algorithm, as close as possible: the label that an implementation could confuse."""
    a = C.ALGS[name]
    same = [n for n, b in C.ALGS.items() if n != name and b["kind"] == a["kind"] and b["par"][:1] == a["par"][:1]]
    if same:
        return same[0]
    swap = name.replace("-PSS-", "-PKCS15-") if "-PSS-" in name else name.replace("-PKCS15-", "-PSS-")
    if swap in C.ALGS and swap != name:
        return swap
    return [n for n in C.ALGS if n != name and C.ALGS[n]["mldsa"] == a["mldsa"]][0]


class Maker:
    def __init__(self, name):
        self.name, self.c, self.a = name, C.Composite(name), C.ALGS[name]
        self.pk, (self.msk, self.tsk) = self.c.keygen((LABEL + name + " / key").encode())
        self.label = self.a["label"]
        self.tests = []

    # pieces ------------------------------------------------------------------------------------------------------
    def rep(self, msg, ctx, prefix=C.PREFIX, label=None, lenbyte=True, ph=None):
        label = self.label if label is None else label
        tail = C.digest(self.a["ph"], msg) if ph is None else ph
        return prefix + label + (bytes([len(ctx) & 0xFF]) if lenbyte else b"") + ctx + tail

    def ms(self, rep, mctx=None, tag="a"):
        return self.c.m.sign(self.msk, rep, self.label if mctx is None else mctx, xof(self.name + " / rnd / " + tag, 32))

    def ts(self, rep, tag="a", **kw):
        return self.c.trad_sign(self.tsk, rep, tag.encode(), **kw)

    def add(self, comment, msg, ctx, sig, result, flags, pk=None, tests=None):
        got = self.c.verify(pk or self.pk, msg, sig, ctx)
        if result != "acceptable":
            assert got == (result == "valid"), (self.name, comment, got)
        (self.tests if tests is None else tests).append(
            {"tcId": 0, "comment": comment, "msg": msg.hex(), "ctx": ctx.hex(), "sig": sig.hex(), "result": result,
             "flags": flags})

    # the family --------------------------------------------------------------------------------------------------
    def build(self):
        c, a, kind = self.c, self.a, self.a["kind"]
        msg = b"Hello world"
        r0 = self.rep(msg, b"")
        m0, t0 = self.ms(r0), self.ts(r0)
        valid = lambda com, m, ctx, sig, fl=(): self.add(com, m, ctx, sig, "valid", ["ValidSignature"] + list(fl))
        bad = lambda com, sig, fl, m=msg, ctx=b"": self.add(com, m, ctx, sig, "invalid", fl)
        both = lambda rep, **kw: self.ms(rep, **kw) + self.ts(rep)

        valid("baseline: non-empty message, empty context", msg, b"", m0 + t0)
        valid("empty message, empty context", b"", b"", both(self.rep(b"", b"")))
        ctx255 = xof(self.name + " / ctx255", 255)
        valid("context of 255 bytes", msg, ctx255, both(self.rep(msg, ctx255)))
        valid("context of one zero byte", msg, bytes(1), both(self.rep(msg, bytes(1))))
        long = xof(self.name + " / long message", 300)
        valid("message of 300 bytes (more than one block of the pre-hash)", long, b"", both(self.rep(long, b"")))
        valid("ML-DSA half of one signature and traditional half of another signature of the same message",
              msg, b"", self.ms(r0, tag="b") + self.ts(r0, tag="c"), ["MixedSignatures"])

        # --- another message representative, both halves coherent with it
        MR = ["MessageRepresentative"]
        bad("Prefix with its last character changed (...2024)", both(self.rep(msg, b"", prefix=C.PREFIX[:-1] + b"4")), MR)
        bad("no Prefix: M' = Label || len(ctx) || ctx || PH(M)", both(self.rep(msg, b"", prefix=b"")), MR)
        sib = sibling(self.name)
        bad("Label of %s" % sib, self.ms(self.rep(msg, b"", label=C.ALGS[sib]["label"]))
            + self.ts(self.rep(msg, b"", label=C.ALGS[sib]["label"])), MR)
        short = self.label[len(b"COMPSIG-"):]
        bad("Label without 'COMPSIG-' in M' (the ML-DSA context is the right Label)",
            both(self.rep(msg, b"", label=short)), MR)
        bad("no Label in M': Prefix || len(ctx) || ctx || PH(M)", both(self.rep(msg, b"", label=b"")), MR)
        bad("no len(ctx) byte in M'", both(self.rep(msg, b"", lenbyte=False)), MR)
        bad("message not hashed: M' ends with M and not with PH(M)", both(self.rep(msg, b"", ph=msg)), MR)
        for other in ("SHA256", "SHA512", "SHA384"):
            if other != a["ph"]:
                bad("pre-hash with %s instead of %s" % (other, a["ph"]),
                    both(self.rep(msg, b"", ph=C.digest(other, msg))), MR)
        if a["ph"] == "SHAKE256/64":
            bad("pre-hash with 32 bytes of SHAKE256 instead of 64",
                both(self.rep(msg, b"", ph=hashlib.shake_256(msg).digest(32))), MR)
            bad("pre-hash with 114 bytes of SHAKE256 instead of 64",
                both(self.rep(msg, b"", ph=hashlib.shake_256(msg).digest(114))), MR)

        # --- context
        CM = ["ContextMismatch"]
        bad("signature made with context 'a', verified with the empty context", both(self.rep(msg, b"a")), CM)
        bad("signature made with the empty context, verified with context 'a'", m0 + t0, CM, ctx=b"a")
        bad("signature for the empty context over 'abc' || M, verified with context 'abc' and message M",
            both(self.rep(b"abc" + msg, b"")), CM, ctx=b"abc")
        bad("signature for a context of one zero byte, verified with the empty context",
            both(self.rep(msg, bytes(1))), CM)
        ctx256 = xof(self.name + " / ctx256", 256)
        self.add("context of 256 bytes; the signature was made with its length byte wrapped to 0", msg, ctx256,
                 both(self.rep(msg, ctx256)), "invalid", ["InvalidContext"])
        self.add("context of 256 bytes; the signature was made for its first 255 bytes", msg, ctx256,
                 both(self.rep(msg, ctx256[:255])), "invalid", ["InvalidContext"])

        # --- the ML-DSA half
        CC = ["ComponentContext"]
        bad("ML-DSA half made with the empty ML-DSA context over M' (not with the Label)", self.ms(r0, mctx=b"") + t0, CC)
        bad("ML-DSA half made with the application context as the ML-DSA context",
            self.ms(self.rep(msg, b"app"), mctx=b"app") + self.ts(self.rep(msg, b"app")), CC, ctx=b"app")
        bad("ML-DSA half is a stand-alone ML-DSA signature of M with the empty context",
            self.ms(msg, mctx=b"") + t0, CC)
        bad("ML-DSA half is a stand-alone ML-DSA signature of M with the Label as context", self.ms(msg) + t0, CC)
        bad("ML-DSA half made with the internal interface directly over M' (no domain separator, no context)",
            c.m.sign_internal(self.msk, r0) + t0, CC)
        bad("ML-DSA half is a HashML-DSA signature (SHA-512) of M' with the Label as context",
            c.m.hash_sign(self.msk, r0, self.label, "SHA2-512") + t0, CC)

        # --- the traditional half
        SC = ["StandaloneComponent"]
        bad("traditional half is a signature of M itself", m0 + self.ts(msg), SC)
        bad("traditional half is a signature of PH(M)", m0 + self.ts(C.digest(a["ph"], msg)), SC)
        CD = ["ComponentsDisagree"]
        bad("ML-DSA half for the empty context, traditional half for context 'a'; verified with the empty context",
            m0 + self.ts(self.rep(msg, b"a")), CD)
        bad("ML-DSA half for context 'a', traditional half for the empty context; verified with the empty context",
            self.ms(self.rep(msg, b"a")) + t0, CD)
        bad("ML-DSA half for message M, traditional half for another message", m0 + self.ts(self.rep(b"Hello worle", b"")), CD)

        # --- structure
        ST = ["Structure"]
        bad("only the ML-DSA half", m0, ST)
        bad("only the traditional half", t0, ST)
        bad("the two halves in the other order", t0 + m0, ST)
        bad("the ML-DSA half twice", m0 + m0, ST)
        bad("ML-DSA half without its last byte (everything after it moves)", m0[:-1] + t0, ST)
        bad("one zero byte between the two halves", m0 + bytes(1) + t0, ST)
        bad("empty signature", b"", ST)
        flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
        bad("one bit changed in the ML-DSA half", flip(m0, 0) + t0, ["ModifiedSignature"])
        bad("one bit changed in the traditional half", m0 + flip(t0, len(t0) - 1), ["ModifiedSignature"])

        if kind == "ecdsa":
            self.ecdsa(msg, r0, m0, t0)
        elif kind in ("Ed25519", "Ed448"):
            self.eddsa(msg, r0, m0, t0)
        else:
            self.rsa(msg, r0, m0, t0)
        groups = [{"type": "CompositeMlDsaVerify", "publicKey": self.pk.hex(), "source": SOURCE, "tests": self.tests}]
        groups += self.other_keys(msg, r0, m0)
        return self.document(groups)

    def ecdsa(self, msg, r0, m0, t0):
        cv = C.Curve(self.a["par"][0])
        r, s = C.der_two_ints(t0)
        TE, LE = ["TraditionalEncoding"], ["LenientEncoding"]
        bad = lambda com, sig, fl: self.add(com, msg, b"", m0 + sig, "invalid", fl)
        self.add("ECDSA half (r, n - s) of the baseline signature", msg, b"", m0 + C.ecdsa_sig(r, cv.n - s), "valid",
                 ["ValidSignature", "EcdsaMalleability"])
        bad("ECDSA half with s = 0", C.ecdsa_sig(r, 0), TE)
        bad("ECDSA half with r = 0", C.ecdsa_sig(0, s), TE)
        bad("ECDSA half with s + n in place of s", C.ecdsa_sig(r, s + cv.n), TE)
        bad("ECDSA half with r + n in place of r", C.ecdsa_sig(r + cv.n, s), TE)
        bad("ECDSA half as raw r || s of fixed length (not an Ecdsa-Sig-Value)",
            r.to_bytes(cv.size, "big") + s.to_bytes(cv.size, "big"), TE)
        bad("ECDSA half made with the pre-hash function of the composite as the ECDSA hash"
            if self.a["ph"] != self.a["par"][1] else "ECDSA half made with SHA-512 as the ECDSA hash",
            self.ts(r0, hname="SHA512" if self.a["par"][1] != "SHA512" else "SHA256"), TE)
        acc = lambda com, sig: self.add(com, msg, b"", m0 + sig, "acceptable", LE)
        body = C.der_int(r) + C.der_int(s)
        acc("ECDSA half with the SEQUENCE length in long form (BER, not DER)",
            bytes([0x30, 0x81, len(body)]) + body if len(body) < 128 else bytes([0x30, 0x82, 0, len(body)]) + body)
        acc("ECDSA half with a leading zero byte added to r (BER, not DER)",
            C.tlv(0x30, C.tlv(0x02, b"\x00" + C.der_int(r)[2:]) + C.der_int(s)))
        acc("ECDSA half followed by one zero byte", t0 + bytes(1))

    def eddsa(self, msg, r0, m0, t0):
        ed = C.Edwards(self.a["kind"])
        TE = ["TraditionalEncoding"]
        bad = lambda com, sig, fl=TE: self.add(com, msg, b"", m0 + sig, "invalid", fl)
        S = int.from_bytes(t0[ed.len:], "little")
        bad("EdDSA half with S + L in place of S (not canonical; RFC 8032 requires S < L)",
            t0[:ed.len] + (S + ed.L).to_bytes(ed.len, "little"))
        bad("EdDSA half followed by one zero byte", t0 + bytes(1), ["Structure"])
        bad("EdDSA half without its last byte", t0[:-1], ["Structure"])
        if self.a["kind"] == "Ed25519":
            ph = hashlib.sha512(r0).digest()
            bad("Ed25519 half is a pure Ed25519 signature of SHA-512(M') (pre-hash done twice)", self.ts(ph))
        else:
            bad("Ed448 half is a pure Ed448 signature of SHAKE256(M', 64) (pre-hash done twice)",
                self.ts(hashlib.shake_256(r0).digest(64)))

    def rsa(self, msg, r0, m0, t0):
        n, e, d = self.tsk
        kind, (bits, hname) = self.a["kind"], self.a["par"][:2]
        TE = ["TraditionalEncoding"]
        bad = lambda com, sig, fl=TE: self.add(com, msg, b"", m0 + sig, "invalid", fl)
        other_hash = "SHA512" if hname != "SHA512" else "SHA256"
        if kind == "pss":
            salt = self.a["par"][2]
            for sl in (0, 20, 48 if salt == 32 else 32, 64):
                bad("RSASSA-PSS half with a salt of %d bytes instead of %d" % (sl, salt), self.ts(r0, salt_len=sl))
            bad("RSASSA-PSS half with %s as hash and MGF1 hash instead of %s" % (other_hash, hname),
                self.ts(r0, hname=other_hash, salt_len=salt))
            bad("RSASSA-PKCS1-v1_5 half (%s) where RSASSA-PSS is required" % hname, self.ts(r0, kind="pkcs15"))
        else:
            bad("RSASSA-PSS half (%s, salt %d) where RSASSA-PKCS1-v1_5 is required" % (hname, C.HLEN[hname]),
                self.ts(r0, kind="pss", salt_len=C.HLEN[hname]))
            for h in ("SHA256", "SHA384", "SHA512"):
                if h != hname:
                    bad("RSASSA-PKCS1-v1_5 half with %s in the DigestInfo instead of %s%s"
                        % (h, hname, " (the pre-hash function of the composite)" if h == self.a["ph"] else ""),
                        self.ts(r0, hname=h))
            k = (n.bit_length() + 7) // 8
            di = C.DIGEST_INFO[hname]
            # DigestInfo with the AlgorithmIdentifier parameters absent: two bytes shorter, lengths adjusted
            t = bytes([0x30, di[1] - 2, 0x30, di[3] - 2]) + di[4:4 + 2 + di[5]] + di[-2:] + C.digest(hname, r0)
            em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
            self.add("RSASSA-PKCS1-v1_5 half whose DigestInfo has no NULL parameters", msg, b"",
                     m0 + C.rsa_sign_em(n, d, em), "acceptable", ["LenientEncoding"])
            em = b"\x00\x01" + b"\xff" * 8 + b"\x00" + C.DIGEST_INFO[hname] + C.digest(hname, r0)
            em = em + bytes(k - len(em))
            bad("RSASSA-PKCS1-v1_5 half with only 8 bytes of padding and zeros after the digest",
                C.rsa_sign_em(n, d, em))
        # s + n in place of s: it only fits in the same length when s is small, so look for such a signature
        # (another salt in PSS; another message in PKCS1-v1_5, which is deterministic).
        k = len(t0)
        for i in range(2000):
            mi = msg if kind == "pss" else msg + b" %d" % i
            ri = self.rep(mi, b"")
            ti = self.ts(ri, tag="range %d" % i)
            si = int.from_bytes(ti, "big")
            if si + n < 1 << (8 * k):
                self.add("RSA half with s + n in place of s (same length, out of range)", mi, b"",
                         (m0 if mi == msg else self.ms(ri)) + (si + n).to_bytes(k, "big"), "invalid", TE)
                break
        else:
            raise AssertionError("no signature with s + n of the same length: " + self.name)
        bad("RSA half with a zero byte in front (one byte too long)", bytes(1) + t0, ["Structure"])
        bad("RSA half followed by one zero byte", t0 + bytes(1), ["Structure"])
        bad("RSA half without its last byte", t0[:-1], ["Structure"])

    def other_keys(self, msg, r0, m0):
        """Groups with another traditional public key."""
        kind, groups = self.a["kind"], []
        mpk = self.pk[:self.c.m.pk_bytes]
        if kind == "ecdsa":
            cv = C.Curve(self.a["par"][0])
            Q = cv.decode(self.pk[self.c.m.pk_bytes:])
            comp = bytes([2 + (Q[1] & 1)]) + Q[0].to_bytes(cv.size, "big")
            tests = []
            self.add("valid signature; the ECDSA public key is given as a compressed point (Section 4 requires"
                     " the uncompressed form; Section 10.6 encourages lenient parsing)", msg, b"", m0 + self.ts(r0),
                     "acceptable", ["LenientEncoding"], pk=mpk + comp, tests=tests)
            groups.append({"type": "CompositeMlDsaVerify", "publicKey": (mpk + comp).hex(), "source": SOURCE, "tests": tests})
        if kind in ("pss", "pkcs15"):
            bits = self.a["par"][0]
            for what, kb, e, res, fl in (("public exponent 3", bits, 3, "acceptable", ["LenientEncoding"]),
                                         ("%d bits" % (3072 if bits == 2048 else 2048), 3072 if bits == 2048 else 2048,
                                          65537, "acceptable", ["WrongKeySize"])):
                n, e, d = C.rsa_keygen(kb, (LABEL + self.name + " / " + what).encode(), e)
                keep = self.tsk
                self.tsk = (n, e, d)
                sig = m0 + self.ts(r0)
                self.tsk = keep
                pk = mpk + C.rsa_public_key(n, e)
                tests = []
                self.add("valid signature by an RSA key of %s" % what, msg, b"", sig, res, fl, pk=pk, tests=tests)
                groups.append({"type": "CompositeMlDsaVerify", "publicKey": pk.hex(), "source": SOURCE, "tests": tests})
        return groups

    def document(self, groups):
        i = 0
        used = set()
        for g in groups:
            for t in g["tests"]:
                i += 1
                t["tcId"] = i
                used.update(t["flags"])
        return {"algorithm": "Composite-" + self.name,
                "header": ["Composite ML-DSA (RFC 10073), verification. Algorithm id-%s, OID %s, Label %s."
                           % (self.name, self.a["oid"], self.label.decode()),
                           "The public key is the serialization of Section 4.1 (ML-DSA public key, then the"
                           " traditional public key); the signature that of Section 4.3."],
                "notes": {k: v for k, v in NOTES.items() if k in used},
                "numberOfTests": i, "schema": "composite_mldsa_verify_schema.json", "testGroups": groups}


def main(out, names):
    os.makedirs(out, exist_ok=True)
    for name in names:
        doc = Maker(name).build()
        fname = "composite_" + name.lower().replace("-", "_") + "_verify_test.json"
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        res = {}
        for g in doc["testGroups"]:
            for t in g["tests"]:
                res[t["result"]] = res.get(t["result"], 0) + 1
        print(fname, doc["numberOfTests"], "tests", res, hashlib.sha256(data.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or list(C.ALGS))
