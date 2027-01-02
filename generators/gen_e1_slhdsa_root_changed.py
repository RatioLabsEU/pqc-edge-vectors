"""Family E1, added file: the comparison of the computed root with PK.root, with a root changed in the key.

A verifier that compares the computed root with PK.root only in part (some bytes of it, whichever they are) accepts
a signature whose computed root differs from PK.root in a byte that it does not compare. Such a signature can be
made without forging anything:

  - take a key pair and change one byte of PK.root, in the private key and in the public key alike;
  - sign with that private key. PK.root enters the signature only through H_msg (FIPS 205, Algorithm 19), so
    the signer and a verifier that is given the changed public key compute the same digest and the same indices;
  - the FORS and hypertree signatures are made from SK.seed and PK.seed, which are unchanged, so verification
    arrives at the root of the unchanged key pair (Algorithms 20 and 13).

The computed root therefore differs from the PK.root of the changed public key in exactly the byte that was changed,
and the signature is invalid. Two vectors per parameter set, with the first and with the last byte changed: a
comparison that leaves out the last byte (the first n-1 bytes, the first 8, the first 1) accepts the second, and one
that leaves out the first byte accepts the first.

The construction is the one described for SLH-DSA in issue 304 of C2SP/wycheproof (gabrielrondon, 30 December 2026):
"the key has one byte of PK.root changed before signing, so the message digest is consistent and only the final
comparison fails". The files of gen_e1_slhdsa_root_compare.py reach the same comparison by replacing the last
authentication node instead.

Deterministic: the key is the key of the other E1 files (same label and derivation string) and signatures use the
deterministic variant. Standard library only. Before a vector is written the generator checks that the reference
verifier rejects it, that the root it computes is the root of the unchanged key, and that this root differs from the
PK.root of the group in the changed byte only.
Usage: gen_e1_slhdsa_root_changed.py <output directory> [parameter set ...]

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import slhdsa_ref as R
from gen_e1_slhdsa_verify import LABEL, SOURCE, spki

MSG = b"Hello world"
NOTES = {
    "RootChangedInKey": {
        "bugType": "MODIFIED_PARAMETER",
        "description": "The signature was made with a private key in which one byte of PK.root had been changed, and"
                       " the public key of the group has the same change. Signer and verifier compute the same"
                       " message digest, and verification arrives at the root of the unchanged key, which differs"
                       " from PK.root in that byte only. The roots differ, so the signature is invalid (FIPS 205,"
                       " Algorithm 13). A verifier that does not compare that byte accepts it.",
    },
}


class Probe(R.SLH):
    """The reference verifier, which also keeps the root it computed."""

    def ht_verify(self, m, sig, pk_seed, idx_tree, idx_leaf, pk_root):
        size = (self.len + self.hp) * self.n
        node = self.xmss_pk_from_sig(idx_leaf, sig[:size], m, pk_seed, 0, idx_tree)
        for j in range(1, self.d):
            idx_leaf = idx_tree & ((1 << self.hp) - 1)
            idx_tree >>= self.hp
            node = self.xmss_pk_from_sig(idx_leaf, sig[j * size:(j + 1) * size], node, pk_seed, j, idx_tree)
        self.computed_root = node
        return node == pk_root


def build(name):
    s = Probe(name)
    n = s.n
    seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(3 * n)
    sk, pk = s.keygen_internal(seed[:n], seed[n:2 * n], seed[2 * n:])
    root = pk[n:]
    assert s.verify(MSG, s.sign(MSG, b"", sk), b"", pk) and s.computed_root == root, (name, "control")
    groups = []
    for tc, (where, pos) in enumerate((("first", 0), ("last", n - 1)), 1):
        changed = bytearray(root)
        changed[pos] ^= 0x01
        changed = bytes(changed)
        sig = s.sign(MSG, b"", sk[:3 * n] + changed)
        key = pk[:n] + changed
        assert s.verify(MSG, sig, b"", key) is False, (name, where, "the reference accepts it")
        assert s.computed_root == root, (name, where, "the computed root is not the root of the unchanged key")
        assert [i for i in range(n) if s.computed_root[i] != changed[i]] == [pos], (name, where)
        groups.append({
            "type": "SlhDsaVerify", "publicKey": key.hex(), "publicKeyDer": spki(name, key).hex(), "source": SOURCE,
            "tests": [{"tcId": tc,
                       "comment": "signed with the %s byte of PK.root changed in the key: the computed root differs"
                                  " from PK.root in that byte only" % where,
                       "msg": MSG.hex(), "ctx": "", "sig": sig.hex(), "result": "invalid",
                       "flags": ["RootChangedInKey"]}]})
    return {
        "algorithm": name,
        "header": [
            "Test vectors of type SlhDsaVerify are meant for the verification of pure SLH-DSA signatures"
            " (FIPS 205, Algorithm 24).",
            "They cover the comparison of the computed root with PK.root: signatures made with a key in which one"
            " byte of PK.root was changed, so that the computed root differs from PK.root in that byte only.",
        ],
        "notes": NOTES,
        "numberOfTests": len(groups),
        "schema": "slhdsa_verify_schema.json",
        "testGroups": groups,
    }


def main(out, names):
    os.makedirs(out, exist_ok=True)
    for name in names:
        doc = build(name)
        fname = name.lower().replace("-", "_") + "_verify_root_changed_test.json"
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(fname, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or list(R.PARAMS))
