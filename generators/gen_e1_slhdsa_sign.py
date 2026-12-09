"""Family E1, signing side: edge cases for SLH-DSA signature generation (pure SLH-DSA, external interface).

Expected results from FIPS 205, Algorithm 22 (slh_sign): a context longer than 255 bytes is an error; there is
no minimum message length; without additional randomness the signature is a function of key, message and
context (opt_rand = PK.seed), and with it (addrnd, n bytes) it is a function of those and addrnd.

Same key as the verification file of each set, so the signatures of both files can be cross-checked.
Deterministic; standard library only. Usage: gen_e1_slhdsa_sign.py <output directory> [parameter set ...]
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import slhdsa_ref as R

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E1 / "  # same label as the verification file: same key

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "EmptyMessage": {
        "bugType": "EDGE_CASE",
        "description": "The message is empty. FIPS 205 sets no minimum message length (Algorithm 22).",
    },
    "BoundaryCondition": {
        "bugType": "EDGE_CASE",
        "description": "The context string has the maximum length, 255 bytes, or the minimum non-empty length.",
    },
    "InvalidContext": {
        "bugType": "BASIC",
        "description": "The context is invalid (too long). Signing must fail (FIPS 205, Algorithm 22, lines 1-3).",
    },
    "Randomized": {
        "bugType": "BASIC",
        "description": "The signature uses the additional randomness given in rnd (hedged variant).",
    },
    "IncorrectPrivateKeyLength": {"bugType": "BASIC", "description": "The private key has an incorrect length."},
}


def build(name):
    s = R.SLH(name)
    n = s.n
    seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(3 * n)
    sk, pk = s.keygen_internal(seed[:n], seed[n:2 * n], seed[2 * n:])
    rnd = hashlib.shake_256((LABEL + name + " / addrnd").encode()).digest(n)
    msg = b"Hello world"
    groups = []

    def group(key, pub):
        tests = []
        groups.append({"type": "SlhDsaSign", "privateKey": key.hex(), "publicKey": pub.hex() if pub else None,
                       "source": SOURCE, "tests": tests})
        return tests

    def valid(tests, comment, m, ctx, flags, addrnd=None):
        sig = s.sign(m, ctx, sk, addrnd)
        assert s.verify(m, sig, ctx, pk), comment
        t = {"comment": comment, "msg": m.hex(), "ctx": ctx.hex()}
        if addrnd is not None:
            t["rnd"] = addrnd.hex()
        t.update({"sig": sig.hex(), "result": "valid", "flags": flags})
        tests.append(t)

    def invalid(tests, comment, m, ctx, flags):
        tests.append({"comment": comment, "msg": m.hex(), "ctx": ctx.hex(), "sig": "", "result": "invalid",
                      "flags": flags})

    t = group(sk, pk)
    valid(t, "baseline: non-empty message, empty context", msg, b"", ["ValidSignature"])
    valid(t, "empty message, empty context", b"", b"", ["ValidSignature", "EmptyMessage"])
    valid(t, "empty message, context of 3 bytes", b"", b"abc", ["ValidSignature", "EmptyMessage"])
    valid(t, "context of 255 bytes (the maximum)", msg, bytes(range(255)), ["ValidSignature", "BoundaryCondition"])
    valid(t, "context of one zero byte", msg, b"\x00", ["ValidSignature", "BoundaryCondition"])
    valid(t, "additional randomness given", msg, b"", ["ValidSignature", "Randomized"], rnd)
    valid(t, "additional randomness equal to PK.seed: same signature as the baseline", msg, b"",
          ["ValidSignature", "Randomized"], pk[:n])
    assert t[-1]["sig"] == t[0]["sig"]
    assert s.sign(msg, bytes(range(256)), sk) is None
    invalid(t, "context of 256 bytes: signing must fail", msg, bytes(range(256)), ["InvalidContext"])
    invalid(t, "empty message and context of 256 bytes: signing must fail", b"", bytes(range(256)),
            ["InvalidContext"])
    invalid(group(sk[:-1], None), "private key one byte short", msg, b"", ["IncorrectPrivateKeyLength"])
    invalid(group(sk + b"\x00", None), "private key one byte long (a zero byte appended)", msg, b"",
            ["IncorrectPrivateKeyLength"])

    tc = 0
    for g in groups:
        for i, x in enumerate(g["tests"]):
            tc += 1
            g["tests"][i] = {"tcId": tc, **x}
    return {
        "algorithm": name,
        "header": [
            "Test vectors of type SlhDsaSign are meant for the generation of pure SLH-DSA signatures"
            " (FIPS 205, Algorithm 22).",
            "Without rnd the deterministic variant is expected; with rnd, the hedged variant with that value.",
        ],
        "notes": NOTES,
        "numberOfTests": tc,
        "schema": "slhdsa_sign_schema.json",
        "testGroups": groups,
    }


def main(out, names):
    os.makedirs(out, exist_ok=True)
    for name in names:
        doc = build(name)
        fname = name.lower().replace("-", "_") + "_sign_test.json"
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(fname, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or list(R.PARAMS))
