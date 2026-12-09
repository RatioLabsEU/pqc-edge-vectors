"""Family E7 (SLH-DSA part): HashSLH-DSA, the pre-hash version of SLH-DSA. Verification and signing files.

Expected results from FIPS 205, Section 10.2.2 and Algorithms 23 and 25:
  M' = 0x01 || len(ctx) || ctx || OID || PH(M), with the DER encoding of the OID (tag and length included);
  SHAKE128 gives 256 bits of output and SHAKE256 gives 512; a context longer than 255 bytes is an error;
  "hash_slh_sign may be used with other hash functions or XOFs" (approved ones).

Strength of the pre-hash. Section 10.2 says the digest "needs to be generated using an approved hash function or
XOF that provides at least 8n bits of classical security strength against both collision and second preimage
attacks", and Section 10.2.2 that "SHA-256 and SHAKE128 are only appropriate for use with SLH-DSA parameter sets
that are claimed to be in security category 1". The algorithms themselves are defined for any of them, and the
standard does not tell a verifier to reject. So a signature made with a pre-hash weaker than the parameter set is
labelled "acceptable" (flag WeakPrehash): a library may verify it or refuse it as a matter of policy.

One group per pre-hash function, all with the same key. Deterministic (opt_rand = PK.seed); standard library only.
Every vector is checked with the reference verifier before it is written.
Usage: gen_e7_hashslhdsa.py <output directory> [parameter set ...]
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import slhdsa_ref as R
from gen_e1_slhdsa_verify import spki

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E7 / "

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "WeakPrehash": {
        "bugType": "LEGACY",
        "description": "The pre-hash function provides fewer than 8n bits of collision strength for this parameter"
                       " set (FIPS 205, Sections 10.2 and 10.2.2). The signature is well formed; a library may"
                       " verify it or refuse the combination.",
    },
    "OtherApprovedHash": {
        "bugType": "FUNCTIONALITY",
        "description": "The pre-hash function is approved but is not one of the four spelled out in Algorithm 23"
                       " of FIPS 205. A library may not support it.",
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
        "description": "The signature was made with another message encoding (pure SLH-DSA or the internal"
                       " interface). It must not verify as HashSLH-DSA.",
    },
    "PrehashEncoding": {
        "bugType": "CAN_OF_WORMS",
        "description": "The signature was made over a wrong encoding of the pre-hash: OID missing, OID without its"
                       " DER tag and length, OID of another function, message not hashed, or a digest of another"
                       " length. It must not verify.",
    },
    "XofOutputLength": {
        "bugType": "CAN_OF_WORMS",
        "description": "The signature was made with the wrong output length of the XOF. Algorithm 23 of FIPS 205"
                       " fixes 256 bits for SHAKE128 and 512 bits for SHAKE256.",
    },
}

OTHERS = ["SHA2-224", "SHA2-384", "SHA2-512/224", "SHA2-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"]


def build(name):
    s = R.SLH(name)
    n = s.n
    seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(3 * n)
    sk, pk = s.keygen_internal(seed[:n], seed[n:2 * n], seed[2 * n:])
    msg = b"Hello world"
    c255 = bytes(range(255))
    c256 = bytes(range(256))
    vgroups, sgroups = [], []
    cur = {}

    def group(ph):
        cur["ph"], cur["v"], cur["s"] = ph, [], []
        vgroups.append({"type": "HashSlhDsaVerify", "publicKey": pk.hex(), "publicKeyDer": spki(name, pk).hex(),
                        "hashAlg": ph, "source": SOURCE, "tests": cur["v"]})
        sgroups.append({"type": "HashSlhDsaSign", "privateKey": sk.hex(), "publicKey": pk.hex(), "hashAlg": ph,
                        "source": SOURCE, "tests": cur["s"]})

    def strong(ph):
        return R.PREHASH[ph][2] >= 8 * n

    def good(comment, m, ctx, flags):
        """A well-formed signature: valid, or acceptable when the pre-hash is weaker than the parameter set."""
        ph = cur["ph"]
        sig = s.hash_sign(m, ctx, ph, sk)
        assert s.hash_verify(m, sig, ctx, ph, pk), (name, comment)
        result = "valid" if strong(ph) else "acceptable"
        fl = (["ValidSignature"] if strong(ph) else ["WeakPrehash"]) + flags
        cur["v"].append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": sig.hex(), "result": result,
                         "flags": fl})
        cur["s"].append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": sig.hex(), "result": result,
                         "flags": fl})
        return sig

    def bad(comment, m, ctx, sig, flags):
        assert not s.hash_verify(m, sig, ctx, cur["ph"], pk), (name, comment)
        cur["v"].append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": sig.hex(), "result": "invalid",
                         "flags": flags})

    def raw(mp):
        """Signature of an arbitrary M' through the internal interface."""
        return s.sign_internal(mp, sk)

    def nosign(comment, m, ctx):
        assert s.hash_sign(m, ctx, cur["ph"], sk) is None
        cur["s"].append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": "", "result": "invalid",
                         "flags": ["InvalidContext"]})

    def common(ph):
        """Cases generated for each of the four pre-hash functions of Algorithm 23."""
        oid, dig = R.prehash_oid(ph), R.prehash_digest(ph, msg)
        base_sig = good("baseline: non-empty message, empty context", msg, b"", [])
        good("empty message, empty context", b"", b"", ["EmptyMessage"])
        bad("pure SLH-DSA signature of the same message presented as HashSLH-DSA", msg, b"", s.sign(msg, b"", sk),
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
    sa = s.hash_sign(msg, b"a", "SHA2-256", sk)
    bad("signature made with context 'a', verified with the empty context", msg, b"", sa, ["ContextMismatch"])
    s00 = good("context of one zero byte", msg, bytes(1), ["BoundaryCondition"])
    bad("signature for a context of one zero byte, verified with the empty context", msg, b"", s00,
        ["ContextMismatch"])
    bad("context of 256 bytes; signature made with the length byte wrapped to 0", msg, c256,
        raw(bytes([1, 0]) + c256 + oid + dig), ["InvalidContext"])
    bad("context of 256 bytes; signature made over the first 255 bytes", msg, c256,
        s.hash_sign(msg, c256[:255], "SHA2-256", sk), ["InvalidContext"])
    bad("message not hashed: M' = 01 || 00 || OID || M", msg, b"", raw(bytes([1, 0]) + oid + msg),
        ["PrehashEncoding"])
    bad("pure SLH-DSA signature of the digest: M' = 00 || 00 || PH(M)", msg, b"", s.sign(dig, b"", sk),
        ["DomainSeparation"])
    bad("signature of the digest through the internal interface: M' = PH(M)", msg, b"", raw(dig),
        ["DomainSeparation"])
    bad("OID of SHA-512 with the SHA-256 digest", msg, b"", raw(bytes([1, 0]) + R.prehash_oid("SHA2-512") + dig),
        ["PrehashEncoding"])
    bad("signature made with SHA3-256 (same digest length) presented as SHA2-256", msg, b"",
        s.hash_sign(msg, b"", "SHA3-256", sk), ["PrehashEncoding"])
    bad("OID of SHA-256 with the SHA3-256 digest", msg, b"",
        raw(bytes([1, 0]) + oid + R.prehash_digest("SHA3-256", msg)), ["PrehashEncoding"])
    nosign("context of 256 bytes: signing must fail", msg, c256)

    # ---- SHA2-512
    group("SHA2-512")
    common("SHA2-512")
    oid, dig = R.prehash_oid("SHA2-512"), R.prehash_digest("SHA2-512", msg)
    good("context of 255 bytes (the maximum)", msg, c255, ["BoundaryCondition"])
    bad("signature made with SHA2-256 presented as SHA2-512", msg, b"", s.hash_sign(msg, b"", "SHA2-256", sk),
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

    # ---- SHAKE-256 (512 bits of output)
    group("SHAKE-256")
    common("SHAKE-256")
    oid = R.prehash_oid("SHAKE-256")
    for bits in (256, 1024):
        bad("SHAKE256 with %d bits of output instead of 512" % bits, msg, b"",
            raw(bytes([1, 0]) + oid + hashlib.shake_256(msg).digest(bits // 8)), ["XofOutputLength"])
    bad("OID of SHAKE256 with 512 bits of SHAKE128", msg, b"",
        raw(bytes([1, 0]) + oid + hashlib.shake_128(msg).digest(64)), ["PrehashEncoding"])
    bad("OID of SHAKE256 with the SHA-512 digest", msg, b"",
        raw(bytes([1, 0]) + oid + hashlib.sha512(msg).digest()), ["PrehashEncoding"])

    # ---- other approved functions: one well-formed signature each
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
    head = ["The pre-hash function of each group is in hashAlg. SHAKE-128 means 256 bits of output and SHAKE-256"
            " means 512, as in Algorithm 23 of FIPS 205.",
            "Signatures made with a pre-hash weaker than the parameter set are 'acceptable', not 'invalid'."]
    vdoc = {"algorithm": name,
            "header": ["Test vectors of type HashSlhDsaVerify are meant for the verification of HashSLH-DSA"
                       " signatures (FIPS 205, Algorithm 25)."] + head,
            "notes": {k: v for k, v in NOTES.items() if k in used_v}, "numberOfTests": nv,
            "schema": "hashslhdsa_verify_schema.json", "testGroups": vgroups}
    sdoc = {"algorithm": name,
            "header": ["Test vectors of type HashSlhDsaSign are meant for the generation of HashSLH-DSA signatures"
                       " (FIPS 205, Algorithm 23), deterministic variant."] + head,
            "notes": {k: v for k, v in NOTES.items() if k in used_s}, "numberOfTests": ns,
            "schema": "hashslhdsa_sign_schema.json", "testGroups": sgroups}
    return vdoc, sdoc


def main(out, names):
    os.makedirs(out, exist_ok=True)
    for name in names:
        for doc, kind in zip(build(name), ("verify", "sign")):
            fname = "hash_" + name.lower().replace("-", "_") + "_" + kind + "_test.json"
            data = json.dumps(doc, indent=2) + "\n"
            with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
                f.write(data)
            print(fname, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or list(R.PARAMS))
