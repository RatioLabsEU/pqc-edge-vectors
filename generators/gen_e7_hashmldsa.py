"""Family E7 (ML-DSA part): HashML-DSA, the pre-hash version of ML-DSA. Verification and signing files.

Expected results from FIPS 204, Section 5.4 and Algorithms 4 and 5:
  M' = 0x01 || len(ctx) || ctx || OID || PH(M), with the DER encoding of the OID (tag and length included);
  SHAKE128 gives 256 bits of output; a context longer than 255 bytes is an error;
  Algorithm 4 "may be used with other hash functions or XOFs" (approved ones).

Strength of the pre-hash. Section 5.4 says the digest "needs to be generated using an approved hash function or XOF
that provides at least lambda bits of classical security strength against both collision and second preimage
attacks". The algorithms are defined for any of them and the standard does not tell a verifier to reject, so a
signature made with a pre-hash weaker than the parameter set is labelled "acceptable" (flag WeakPrehash).

SHAKE256 is not one of the cases spelled out in Algorithm 4 of FIPS 204, so the standard does not fix its output
length there. These vectors use 512 bits, as Algorithm 23 of FIPS 205 and the NIST ACVP vectors do, and label the
result "acceptable" (flag XofOutputLengthByConvention).

One group per pre-hash function, all with the same key. Deterministic variant (rnd = 32 zero bytes); standard
library only. Every vector is checked with the reference verifier before it is written.
Usage: gen_e7_hashmldsa.py <output directory> [parameter set ...]
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as R
import find_usehint_r0 as B

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E7 / "
SPKI_OID = {"ML-DSA-44": 17, "ML-DSA-65": 18, "ML-DSA-87": 19}

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "WeakPrehash": {
        "bugType": "LEGACY",
        "description": "The pre-hash function provides fewer than lambda bits of collision strength for this"
                       " parameter set (FIPS 204, Section 5.4). The signature is well formed; a library may verify"
                       " it or refuse the combination.",
    },
    "OtherApprovedHash": {
        "bugType": "FUNCTIONALITY",
        "description": "The pre-hash function is approved but is not one of the three spelled out in Algorithm 4"
                       " of FIPS 204. A library may not support it.",
    },
    "XofOutputLengthByConvention": {
        "bugType": "FUNCTIONALITY",
        "description": "SHAKE256 as pre-hash with 512 bits of output. FIPS 204 does not fix this length; 512 bits"
                       " is what Algorithm 23 of FIPS 205 and the NIST ACVP vectors use.",
    },
    "EmptyMessage": {"bugType": "EDGE_CASE", "description": "The message is empty."},
    "BoundaryCondition": {"bugType": "EDGE_CASE",
                          "description": "The context string has the maximum length, 255 bytes, or is a single zero byte."},
    "InvalidContext": {"bugType": "BASIC", "description": "The context is invalid (too long)."},
    "ContextMismatch": {
        "bugType": "BASIC",
        "description": "The signature is valid for a different context string than the one given to the verifier.",
    },
    "DomainSeparation": {
        "bugType": "CAN_OF_WORMS",
        "description": "The signature was made with another message encoding (pure ML-DSA or the internal"
                       " interface). It must not verify as HashML-DSA.",
    },
    "PrehashEncoding": {
        "bugType": "CAN_OF_WORMS",
        "description": "The signature was made over a wrong encoding of the pre-hash: OID missing, OID without its"
                       " DER tag and length, OID of another function, message not hashed, or a digest of another"
                       " length. It must not verify.",
    },
    "XofOutputLength": {
        "bugType": "CAN_OF_WORMS",
        "description": "The signature was made with the wrong output length of the XOF. Algorithm 4 of FIPS 204"
                       " fixes 256 bits for SHAKE128.",
    },
}

OTHERS = ["SHA2-224", "SHA2-384", "SHA2-512/224", "SHA2-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"]


def spki(name, pk):
    def tlv(tag, body):
        n = len(body)
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | len(nb)]) + nb) + body
    alg = tlv(0x30, bytes.fromhex("06096086480165030403") + bytes([SPKI_OID[name]]))
    return tlv(0x30, alg + tlv(0x03, bytes(1) + pk))


def build(name):
    s = R.MLDSA(name)
    seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(32)
    pk, sk = s.keygen_internal(seed)
    msg = b"Hello world"
    c255 = bytes(range(255))
    c256 = bytes(range(256))
    vgroups, sgroups = [], []
    cur = {}

    def group(ph):
        cur["ph"], cur["v"], cur["s"] = ph, [], []
        vgroups.append({"type": "HashMlDsaVerify", "publicKey": pk.hex(), "publicKeyDer": spki(name, pk).hex(),
                        "hashAlg": ph, "source": SOURCE, "tests": cur["v"]})
        sgroups.append({"type": "HashMlDsaSign", "privateSeed": seed.hex(), "publicKey": pk.hex(), "hashAlg": ph,
                        "source": SOURCE, "tests": cur["s"]})

    def label(ph, flags):
        if R.PREHASH[ph][2] < s.lam:
            return "acceptable", ["WeakPrehash"] + flags
        if ph == "SHAKE-256":
            return "acceptable", ["XofOutputLengthByConvention"] + flags
        return "valid", ["ValidSignature"] + flags

    def good(comment, m, ctx, flags):
        ph = cur["ph"]
        sig = s.hash_sign(sk, m, ctx, ph)
        assert s.hash_verify(pk, m, sig, ctx, ph), (name, comment)
        result, fl = label(ph, flags)
        for where in ("v", "s"):
            cur[where].append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": sig.hex(),
                               "result": result, "flags": fl})
        return sig

    def bad(comment, m, ctx, sig, flags):
        assert not s.hash_verify(pk, m, sig, ctx, cur["ph"]), (name, comment)
        cur["v"].append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": sig.hex(), "result": "invalid",
                         "flags": flags})

    def raw(mp):
        """Signature of an arbitrary M' through the internal interface."""
        return s.sign_internal(sk, mp)

    def nosign(comment, m, ctx):
        assert s.hash_sign(sk, m, ctx, cur["ph"]) is None
        cur["s"].append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": "", "result": "invalid",
                         "flags": ["InvalidContext"]})

    def common(ph):
        oid, dig = R.prehash_oid(ph), R.prehash_digest(ph, msg)
        base_sig = good("baseline: non-empty message, empty context", msg, b"", [])
        good("empty message, empty context", b"", b"", ["EmptyMessage"])
        bad("pure ML-DSA signature of the same message presented as HashML-DSA", msg, b"", s.sign(sk, msg),
            ["DomainSeparation"])
        bad("domain separator 0 instead of 1: M' = 00 || 00 || OID || PH(M)", msg, b"",
            raw(bytes([0, 0]) + oid + dig), ["DomainSeparation"])
        bad("OID missing: M' = 01 || 00 || PH(M)", msg, b"", raw(bytes([1, 0]) + dig), ["PrehashEncoding"])
        bad("OID without its DER tag and length (9 bytes instead of 11)", msg, b"",
            raw(bytes([1, 0]) + oid[2:] + dig), ["PrehashEncoding"])

        # second version: what a permissive verifier would also accept
        bad("AlgorithmIdentifier with NULL parameters instead of the bare OID: M' = 01 || 00 || 30 0d OID 05 00 ||"
            " PH(M)", msg, b"", raw(bytes([1, 0]) + bytes([0x30, len(oid) + 2]) + oid + bytes([5, 0]) + dig),
            ["PrehashEncoding"])
        bad("signature made with the empty context, verified with context 'a'", msg, b"a", base_sig,
            ["ContextMismatch"])

    # ---- SHA2-256: the full set of cases
    group("SHA2-256")
    common("SHA2-256")
    oid, dig = R.prehash_oid("SHA2-256"), R.prehash_digest("SHA2-256", msg)
    good("context of 255 bytes (the maximum)", msg, c255, ["BoundaryCondition"])
    bad("signature made with context 'a', verified with the empty context", msg, b"",
        s.hash_sign(sk, msg, b"a", "SHA2-256"), ["ContextMismatch"])
    s00 = good("context of one zero byte", msg, bytes(1), ["BoundaryCondition"])
    bad("signature for a context of one zero byte, verified with the empty context", msg, b"", s00,
        ["ContextMismatch"])
    bad("context of 256 bytes; signature made with the length byte wrapped to 0", msg, c256,
        raw(bytes([1, 0]) + c256 + oid + dig), ["InvalidContext"])
    bad("context of 256 bytes; signature made over the first 255 bytes", msg, c256,
        s.hash_sign(sk, msg, c256[:255], "SHA2-256"), ["InvalidContext"])
    bad("message not hashed: M' = 01 || 00 || OID || M", msg, b"", raw(bytes([1, 0]) + oid + msg),
        ["PrehashEncoding"])
    bad("pure ML-DSA signature of the digest: M' = 00 || 00 || PH(M)", msg, b"", s.sign(sk, dig),
        ["DomainSeparation"])
    bad("signature of the digest through the internal interface: M' = PH(M)", msg, b"", raw(dig),
        ["DomainSeparation"])
    bad("OID of SHA-512 with the SHA-256 digest", msg, b"", raw(bytes([1, 0]) + R.prehash_oid("SHA2-512") + dig),
        ["PrehashEncoding"])
    bad("signature made with SHA3-256 (same digest length) presented as SHA2-256", msg, b"",
        s.hash_sign(sk, msg, b"", "SHA3-256"), ["PrehashEncoding"])
    bad("OID of SHA-256 with the SHA3-256 digest", msg, b"",
        raw(bytes([1, 0]) + oid + R.prehash_digest("SHA3-256", msg)), ["PrehashEncoding"])
    nosign("context of 256 bytes: signing must fail", msg, c256)

    # ---- SHA2-512
    group("SHA2-512")
    common("SHA2-512")
    oid, dig = R.prehash_oid("SHA2-512"), R.prehash_digest("SHA2-512", msg)
    good("context of 255 bytes (the maximum)", msg, c255, ["BoundaryCondition"])
    bad("signature made with SHA2-256 presented as SHA2-512", msg, b"", s.hash_sign(sk, msg, b"", "SHA2-256"),
        ["PrehashEncoding"])
    bad("SHA-512 digest truncated to 32 bytes", msg, b"", raw(bytes([1, 0]) + oid + dig[:32]), ["PrehashEncoding"])
    bad("OID of SHA-512 with the SHA2-512/256 digest", msg, b"",
        raw(bytes([1, 0]) + oid + R.prehash_digest("SHA2-512/256", msg)), ["PrehashEncoding"])
    nosign("context of 256 bytes: signing must fail", msg, c256)

    # ---- SHAKE-128 (256 bits of output)
    group("SHAKE-128")
    common("SHAKE-128")
    oid = R.prehash_oid("SHAKE-128")
    for bits in (128, 512):
        bad("SHAKE128 with %d bits of output instead of 256" % bits, msg, b"",
            raw(bytes([1, 0]) + oid + hashlib.shake_128(msg).digest(bits // 8)), ["XofOutputLength"])
    bad("OID of SHAKE128 with 256 bits of SHAKE256", msg, b"",
        raw(bytes([1, 0]) + oid + hashlib.shake_256(msg).digest(32)), ["PrehashEncoding"])

    # ---- SHAKE-256 with 512 bits (length by convention) and the other approved functions
    group("SHAKE-256")
    good("baseline: non-empty message, empty context", msg, b"", [])
    good("empty message, empty context", b"", b"", ["EmptyMessage"])
    for ph in OTHERS:
        group(ph)
        good("baseline: non-empty message, empty context", msg, b"", ["OtherApprovedHash"])

    def number(groups):
        tc = 0
        for g in groups:
            for i, x in enumerate(g["tests"]):
                tc += 1
                g["tests"][i] = {"tcId": tc, **x}
        return tc

    nv, ns = number(vgroups), number(sgroups)
    used_v = {f for g in vgroups for t in g["tests"] for f in t["flags"]}
    used_s = {f for g in sgroups for t in g["tests"] for f in t["flags"]}
    head = ["The pre-hash function of each group is in hashAlg. SHAKE-128 means 256 bits of output, as in Algorithm"
            " 4 of FIPS 204; SHAKE-256 means 512 bits, by convention.",
            "Signatures made with a pre-hash weaker than the parameter set are 'acceptable', not 'invalid'."]
    vdoc = {"algorithm": name,
            "header": ["Test vectors of type HashMlDsaVerify are meant for the verification of HashML-DSA"
                       " signatures (FIPS 204, Algorithm 5)."] + head,
            "notes": {k: v for k, v in NOTES.items() if k in used_v}, "numberOfTests": nv,
            "schema": "hashmldsa_verify_schema.json", "testGroups": vgroups}
    sdoc = {"algorithm": name,
            "header": ["Test vectors of type HashMlDsaSign are meant for the generation of HashML-DSA signatures"
                       " (FIPS 204, Algorithm 4), deterministic variant (rnd is 32 zero bytes)."] + head,
            "notes": {k: v for k, v in NOTES.items() if k in used_s}, "numberOfTests": ns,
            "schema": "hashmldsa_sign_schema.json", "testGroups": sgroups}
    return vdoc, sdoc


# (counter, polynomial, coefficient) found by find_usehint_r0.py: the first complete signature of each kind.
HINT_R0 = {
    "ML-DSA-44": {"down": (685, 1, 134), "up": (938, 2, 76), "stay": (237, 0, 89)},
    "ML-DSA-65": {"down": (1046, 1, 250), "up": (546, 5, 168), "stay": (69, 4, 81)},
    "ML-DSA-87": {"down": (16, 5, 179), "up": (456, 6, 204), "stay": (45, 0, 144)},
}


def build_domain(name):
    """Pure ML-DSA: what a permissive verifier would also accept. A small file of its own, in the schema that
    Wycheproof already has for ML-DSA verification."""
    s = R.MLDSA(name)
    seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(32)
    pk, sk = s.keygen_internal(seed)
    msg = b"Hello world"
    base = s.sign(sk, msg)
    oid512 = R.prehash_oid("SHA2-512")
    cases = [
        ("baseline: non-empty message, empty context", msg, b"", base, "valid", ["ValidSignature"]),
        ("signature made with domain separator 1 over the bare message: M' = 01 || 00 || M", msg, b"",
         s.sign_internal(sk, bytes([1, 0]) + msg), "invalid", ["DomainSeparation"]),
        ("signature made with the internal interface directly over M (no domain separator, no context length)",
         msg, b"", s.sign_internal(sk, msg), "invalid", ["DomainSeparation"]),
        ("HashML-DSA signature (SHA-512 pre-hash, empty context) presented as a pure ML-DSA signature", msg, b"",
         s.hash_sign(sk, msg, b"", "SHA2-512"), "invalid", ["DomainSeparation"]),
        ("signature made with the empty context, verified with context 'a'", msg, b"a", base, "invalid",
         ["ContextMismatch"]),
        ("signature for the empty context over the message 'abc' || M, verified with context 'abc' and message M",
         msg, b"abc", s.sign(sk, b"abc" + msg), "invalid", ["ContextMismatch"]),
        ("signature for a context of one zero byte, verified with the empty context", msg, b"",
         s.sign(sk, msg, bytes(1)), "invalid", ["ContextMismatch"]),
    ]
    ctx255 = hashlib.shake_256((LABEL + name + " / context of 255 bytes").encode()).digest(255)
    cases += [
        ("empty message, empty context", b"", b"", s.sign(sk, b""), "valid", ["ValidSignature"]),
        ("context of 255 bytes", msg, ctx255, s.sign(sk, msg, ctx255), "valid", ["ValidSignature"]),
    ]
    # UseHint(1, r) with r0 = 0: no honest signature reaches it. Built by committing to a chosen w1; see
    # find_usehint_r0.py, which found the counters and coefficients written in HINT_R0.
    what = {"down": ("valid signature whose verification calls UseHint(1, r) with r0 = 0; the signer committed to"
                     " r1 - 1 there, which is what UseHint gives", "valid", ["ValidSignature", "UseHintZeroR0"]),
            "up": ("signature whose verification calls UseHint(1, r) with r0 = 0; the signer committed to r1 + 1"
                   " there", "invalid", ["UseHintZeroR0"]),
            "stay": ("signature whose verification calls UseHint(1, r) with r0 = 0; the signer committed to r1"
                     " there, as if the hint were ignored", "invalid", ["UseHintZeroR0"])}
    for kind in ("down", "up", "stay"):
        f = B.Forger(name, kind)
        assert (f.pk, f.sk) == (pk, sk)
        counter, pol, coef = HINT_R0[name][kind]
        sig = f.forge(counter, pol, coef)
        assert sig is not None, (name, kind)
        com, res, fl = what[kind]
        cases.append((com + " (polynomial %d, coefficient %d)" % (pol, coef), f.msg, b"", sig, res, fl))
    # Contexts longer than 256 bytes (the idea of C2SP/wycheproof pull request 291: a check that only rejects the
    # length 256, or only looks at bit 8 of the length, lets these through). Each invalid vector has a companion: the
    # same signature under the reading that makes it valid.
    for n in (257, 512):
        long_ctx = hashlib.shake_256((LABEL + name + " / context of %d bytes" % n).encode()).digest(n)
        sig = s.sign_internal(sk, bytes([0, n % 256]) + long_ctx + msg)
        cases.append(("context of %d bytes; the signature was made with its length byte wrapped to %d" % (n, n % 256),
                      msg, long_ctx, sig, "invalid", ["InvalidContext"]))
        cases.append(("the same signature read as a context of %d byte(s) and the rest moved into the message"
                      % (n % 256), long_ctx[n % 256:] + msg, long_ctx[:n % 256], sig, "valid", ["ValidSignature"]))
    # Padding of the hint section (added on 08-12-2026): the bytes between the last hint index and position omega
    # must be zero (FIPS 204, Algorithm 21, lines 16 to 18). A loop that stops one byte early does not look at the
    # last one; no public vector had a non-zero byte only there (found with mutants written without seeing vectors).
    hlen = s.omega + s.k
    count = base[-1]                                  # hints used: the last of the k cumulative counts
    assert 0 < count < s.omega - 1, (name, count)
    for pos, what in ((s.omega - 1, "the last padding byte of the hint section (position omega - 1)"),
                      (count, "the first padding byte of the hint section (position %d, right after the last hint index)" % count)):
        bad = bytearray(base)
        assert bad[len(base) - hlen + pos] == 0
        bad[len(base) - hlen + pos] = 1
        cases.append(("valid signature with %s set to 1" % what, msg, b"", bytes(bad), "invalid", ["HintPadding"]))
    tests = []
    for i, (com, m, ctx, sig, res, fl) in enumerate(cases):
        assert s.verify(pk, m, sig, ctx) == (res == "valid"), (name, com)
        tests.append({"tcId": i + 1, "comment": com, "msg": m.hex(), "ctx": ctx.hex(), "sig": sig.hex(),
                      "result": res, "flags": fl})
    notes = {k: NOTES[k] for k in ("ValidSignature", "ContextMismatch", "InvalidContext")}
    notes["UseHintZeroR0"] = {
        "bugType": "EDGE_CASE",
        "description": "In verification, a coefficient of w' = A z - c t1 2^d with hint 1 is an exact multiple of"
                       " 2*gamma2, so r0 = 0 and UseHint must give r1 - 1 (FIPS 204, Algorithm 40, line 4). An honest"
                       " signer never produces this; the signature was built from the private key by committing to"
                       " a chosen w1. The valid one verifies by Algorithm 8; the invalid ones are accepted by a"
                       " verifier that gives r1 + 1 or r1 there.",
    }
    notes["HintPadding"] = {
        "bugType": "BASIC",
        "description": "The signature is valid except for one non-zero byte in the unused part of the hint section,"
                       " which must be all zeros (FIPS 204, Algorithm 21, HintBitUnpack, lines 16 to 18: 'if y[i] != 0"
                       " then return bottom'). One vector changes the last of those bytes, which a loop that ends at"
                       " omega - 1 does not look at; the other changes the first.",
    }
    notes["DomainSeparation"] = {
        "bugType": "CAN_OF_WORMS",
        "description": "The signature was made with another message encoding (the internal interface, the"
                       " pre-hash separator, or HashML-DSA). It must not verify as pure ML-DSA.",
    }
    return {"algorithm": name,
            "header": ["Test vectors of type MlDsaVerify are meant for the verification of ML-DSA signatures.",
                       "Domain separation and context: well-formed signatures made with another encoding of the"
                       " message, which a verifier that tries more than one encoding would accept.",
                       "Also an empty message, a context of 255 bytes, UseHint with hint 1 and r0 = 0, and a"
                       " non-zero byte in the padding of the hint section."],
            "notes": notes, "numberOfTests": len(tests), "schema": "mldsa_verify_schema.json",
            "testGroups": [{"type": "MlDsaVerify", "publicKey": pk.hex(), "publicKeyDer": spki(name, pk).hex(),
                            "source": SOURCE, "tests": tests}]}


def main(out, names):
    os.makedirs(out, exist_ok=True)
    for name in names:
        for doc, kind in zip(build(name), ("verify", "sign")):
            fname = "hash_" + name.lower().replace("-", "_") + "_" + kind + "_test.json"
            data = json.dumps(doc, indent=2) + "\n"
            with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
                f.write(data)
            print(fname, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest(), flush=True)
        # Pure ML-DSA, not pre-hash: family E10, in the folder e10/ next to the output directory.
        doc = build_domain(name)
        out10 = os.path.join(os.path.dirname(os.path.abspath(out)), "e10")
        os.makedirs(out10, exist_ok=True)
        fname = name.lower().replace("-", "_").replace("ml_dsa", "mldsa") + "_verify_domain_test.json"
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out10, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print("e10/" + fname, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or list(R.PARAMS))
