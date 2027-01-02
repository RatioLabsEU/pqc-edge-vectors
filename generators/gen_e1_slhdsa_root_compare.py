"""Family E1, added file: the comparison of the computed root with PK.root in SLH-DSA verification (pure SLH-DSA).

The verification and signing files of E1 do not detect a root compared only in part. Two narrow faults can be
detected by a search, because the last authentication node of the top XMSS tree enters exactly one hash before the
comparison (FIPS 205, Algorithm 11 line 12 or 15, then Algorithm 13 line 13):

  * a comparison of very few bytes (1 to 3 at either end), and
  * a comparison that stops at the first zero byte (strcmp, strncmp, C-string handling in a binding).

Replacing that node changes the computed root and nothing else, and each try costs one call to H. A search over
2^8 to 2^26 values therefore gives a signature whose computed root agrees with PK.root in a chosen 1 to 3 bytes and
differs elsewhere. Every such signature is invalid under Algorithm 13, because the roots differ.

A comparison of more bytes is out of reach of this search; it is detected by the files of
gen_e1_slhdsa_root_changed.py, which change a byte of PK.root in the key instead.

The searches are not repeated on every run: their results are kept in e1_root_compare_hits.json, next to this
script, and this generator only rebuilds each node from its counter and checks that the computed root still has the
property claimed in the comment. That is one call to H per vector instead of up to 2^26, and one key generation for
the zero-root key instead of a few hundred.

  gen_e1_slhdsa_root_compare.py <output directory> [parameter set ...]   rebuild from the stored counters and check
  gen_e1_slhdsa_root_compare.py --search [parameter set ...]             search again and write the hits file

Deterministic: the first group uses the key of the other E1 files (same label and derivation string), so these
tests could be merged into their first group; the zero-root key derives from the same label with a different
string. Signatures use the deterministic variant. Standard library only. Every vector is checked with the
reference verifier before it is written.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import slhdsa_ref as R  # noqa: E402

HITS = os.path.join(HERE, "e1_root_compare_hits.json")
MAX_BYTES = 3
SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E1 / "
MSG = b"Hello world"
MPRIME = b"\x00\x00" + MSG
OID = {name: 20 + i for i, name in enumerate(
    ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s",
     "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
     "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"])}

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "PartialRootComparison": {
        "bugType": "MODIFIED_PARAMETER",
        "description": "The last authentication node of the top XMSS tree was replaced so that the root computed by"
                       " the verifier agrees with PK.root only in the first or the last few bytes. The roots differ,"
                       " so the signature is invalid (FIPS 205, Algorithm 13, line 13). A verifier that compares"
                       " only part of the root accepts it.",
    },
    "ZeroByteInRoot": {
        "bugType": "MODIFIED_PARAMETER",
        "description": "The first byte of PK.root is zero, and the root computed from the signature also starts"
                       " with a zero byte but differs afterwards. A comparison that treats the roots as"
                       " zero-terminated strings (strcmp, strncmp) sees two empty strings and accepts.",
    },
}


def spki(name, pk):
    def tlv(tag, body):
        n = len(body)
        if n < 128:
            ln = bytes([n])
        else:
            nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
            ln = bytes([0x80 | len(nb)]) + nb
        return bytes([tag]) + ln + body
    alg = tlv(0x30, bytes.fromhex("06096086480165030403") + bytes([OID[name]]))
    return tlv(0x30, alg + tlv(0x03, b"\x00" + pk))


def top_state(s, sig, pk):
    """Runs Algorithm 20 up to the last hash. Returns (node, bit): the node of height h'-1 in the top tree computed
    from the signature, and whether it is the right child (bit = 1) of the root."""
    n = s.n
    pk_seed, pk_root = pk[:n], pk[n:]
    fors_len = s.k * (1 + s.a) * n
    md, idx_tree, idx_leaf = s._split_digest(s.H_msg(sig[:n], pk_seed, pk_root, MPRIME))
    node = s.fors_pk_from_sig(sig[n:n + fors_len], md, pk_seed, idx_tree, idx_leaf)
    ht = sig[n + fors_len:]
    size = (s.len + s.hp) * n
    for j in range(s.d - 1):
        node = s.xmss_pk_from_sig(idx_leaf, ht[j * size:(j + 1) * size], node, pk_seed, j, idx_tree)
        idx_leaf = idx_tree & ((1 << s.hp) - 1)
        idx_tree >>= s.hp
    assert idx_tree == 0
    # the top layer, stopping one level below the root (Algorithm 11 without its last hash)
    last = ht[(s.d - 1) * size:]
    layer = s.d - 1
    node = s.wots_pk_from_sig(last[:s.len * n], node, pk_seed, layer, 0, idx_leaf)
    auth = last[s.len * n:]
    ti = idx_leaf
    for k in range(s.hp - 1):
        a = auth[k * n:(k + 1) * n]
        ti >>= 1
        if (idx_leaf >> k) & 1 == 0:
            node = s.H(pk_seed, R._adrs(layer, 0, R.TREE, 0, k + 1, ti), node + a)
        else:
            node = s.H(pk_seed, R._adrs(layer, 0, R.TREE, 0, k + 1, ti), a + node)
    return node, (idx_leaf >> (s.hp - 1)) & 1


def root_with(s, pk_seed, node, bit, a):
    """The root that Algorithm 13 computes when the last authentication node is a."""
    adrs = R._adrs(s.d - 1, 0, R.TREE, 0, s.hp, 0)
    return s.H(pk_seed, adrs, a + node if bit else node + a)


def zero_root_key(s, name, index):
    """The key pair whose PK.root starts with a zero byte, at the given search index."""
    n = s.n
    ks = hashlib.shake_256((LABEL + name + " / zero root key %d" % index).encode()).digest(3 * n)
    return s.keygen_internal(ks[:n], ks[n:2 * n], ks[2 * n:])


def predicates(root, n):
    """The property each stored counter has to reproduce, in the order the vectors are written."""
    def first(t):
        return lambda r: r[:t] == root[:t] and r[t] != root[t]

    def last(t):
        return lambda r: r[-t:] == root[-t:] and r[-t - 1] != root[-t - 1]
    return [first(t) for t in range(1, MAX_BYTES + 1)] + [last(t) for t in range(1, MAX_BYTES + 1)]


def load_hits():
    with open(HITS, encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------------------ searching (only with --search)

def search(s, pk_root, pk_seed, node, bit, pred, limit=1 << 30):
    """First n-byte counter value whose root satisfies pred and differs from PK.root."""
    for c in range(limit):
        r = root_with(s, pk_seed, node, bit, c.to_bytes(s.n, "big"))
        if r != pk_root and pred(r):
            return c
    raise RuntimeError("no node found")


def do_search(names):
    hits = load_hits() if os.path.exists(HITS) else {}
    for name in names:
        s = R.SLH(name)
        n = s.n
        seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(3 * n)
        sk, pk = s.keygen_internal(seed[:n], seed[n:2 * n], seed[2 * n:])
        node, bit = top_state(s, s.sign(MSG, b"", sk), pk)
        partial = [search(s, pk[n:], pk[:n], node, bit, p) for p in predicates(pk[n:], n)]
        index = next(c for c in range(1 << 20)
                     if (lambda k: k[n] == 0 and k[n + 1] != 0)(zero_root_key(s, name, c)[1]))
        zsk, zpk = zero_root_key(s, name, index)
        znode, zbit = top_state(s, s.sign(MSG, b"", zsk), zpk)
        zerobyte = search(s, zpk[n:], zpk[:n], znode, zbit,
                          lambda r: r[0] == 0 and r[1] not in (0, zpk[n + 1]))
        hits[name] = {"partial": partial, "key_index": index, "zerobyte": zerobyte}
        print(name, hits[name], flush=True)
    with open(HITS, "w", encoding="utf-8", newline="\n") as f:
        json.dump({k: hits[k] for k in R.PARAMS if k in hits}, f, indent=1)
        f.write("\n")


# ------------------------------------------------------------------ building

def build(name, hit):
    s = R.SLH(name)
    n = s.n
    groups = []
    cur = {}

    def group(key):
        cur["key"], cur["tests"] = key, []
        groups.append({"type": "SlhDsaVerify", "publicKey": key.hex(), "publicKeyDer": spki(name, key).hex(),
                       "source": SOURCE, "tests": cur["tests"]})

    def add(comment, sig, result, flags):
        got = s.verify(MSG, sig, b"", cur["key"])
        assert got == (result == "valid"), (name, comment, got)
        cur["tests"].append({"comment": comment, "msg": MSG.hex(), "ctx": "", "sig": sig.hex(), "result": result,
                             "flags": flags})

    # --- the key of the other E1 files: the computed root agrees with PK.root in a few bytes only ----------
    seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(3 * n)
    sk, pk = s.keygen_internal(seed[:n], seed[n:2 * n], seed[2 * n:])
    root = pk[n:]
    base = s.sign(MSG, b"", sk)
    node, bit = top_state(s, base, pk)
    assert root_with(s, pk[:n], node, bit, base[-n:]) == root, (name, "top_state")
    group(pk)
    preds = predicates(root, n)
    counters = hit["partial"]
    assert len(counters) == len(preds) == 2 * MAX_BYTES, (name, len(counters))
    for i, (c, pred) in enumerate(zip(counters, preds)):
        a = c.to_bytes(n, "big")
        r = root_with(s, pk[:n], node, bit, a)
        assert r != root and pred(r), (name, "stored counter %d no longer matches" % c)
        t = i % MAX_BYTES + 1
        where = "first" if i < MAX_BYTES else "last"
        add("computed root equal to PK.root in its %s %d byte%s only" % (where, t, "" if t == 1 else "s"),
            base[:-n] + a, "invalid", ["PartialRootComparison"])

    # --- a key whose PK.root starts with a zero byte -------------------------------------------------------
    zsk, zpk = zero_root_key(s, name, hit["key_index"])
    assert zpk[n] == 0 and zpk[n + 1] != 0, (name, "stored key index no longer gives a zero first byte")
    group(zpk)
    zsig = s.sign(MSG, b"", zsk)
    add("PK.root starts with a zero byte", zsig, "valid", ["ValidSignature", "ZeroByteInRoot"])
    znode, zbit = top_state(s, zsig, zpk)
    assert root_with(s, zpk[:n], znode, zbit, zsig[-n:]) == zpk[n:], (name, "top_state")
    a = hit["zerobyte"].to_bytes(n, "big")
    r = root_with(s, zpk[:n], znode, zbit, a)
    assert r != zpk[n:] and r[0] == 0 and r[1] not in (0, zpk[n + 1]), (name, "stored zerobyte counter")
    add("PK.root and the computed root both start with a zero byte and differ in every comparison of whole bytes"
        " after it", zsig[:-n] + a, "invalid", ["ZeroByteInRoot"])

    tc = 0
    for g in groups:
        for i, t in enumerate(g["tests"]):
            tc += 1
            g["tests"][i] = {"tcId": tc, **t}
    return {
        "algorithm": name,
        "header": [
            "Test vectors of type SlhDsaVerify are meant for the verification of pure SLH-DSA signatures"
            " (FIPS 205, Algorithm 24).",
            "They cover the comparison of the computed root with PK.root: a comparison of a few bytes at either"
            " end, and one that stops at a zero byte.",
        ],
        "notes": NOTES,
        "numberOfTests": tc,
        "schema": "slhdsa_verify_schema.json",
        "testGroups": groups,
    }


def main(out, names):
    hits = load_hits()
    os.makedirs(out, exist_ok=True)
    for name in names:
        doc = build(name, hits[name])
        fname = name.lower().replace("-", "_") + "_verify_root_compare_test.json"
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(fname, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--search":
        do_search(sys.argv[2:] or list(R.PARAMS))
    else:
        main(sys.argv[1], sys.argv[2:] or list(R.PARAMS))
