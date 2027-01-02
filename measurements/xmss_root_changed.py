#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""XMSS and XMSS^MT (RFC 8391): a root compared only in part can be detected by a vector.

The root enters the message hash, H_msg(r || root || toByte(idx_sig, n), M). A signature made with one byte of the
root changed in the key, and verified under the public key with the same change, is hashed alike on both sides, and
the WOTS+ signatures and authentication paths lead to the root of the unchanged key. The computed root then differs
from the root of the public key in that byte only: the signature is invalid, and a verifier that does not compare
that byte accepts it. It is the construction described for SLH-DSA in issue 304 of C2SP/wycheproof (gabrielrondon,
30 December 2026), which family E1 uses in its *_verify_root_changed_test.json files.

For each parameter set of family E15, with the first and with the last byte of the root changed, this script prints
whether the reference verifier rejects the signature, whether the root it computes is the root of the unchanged key,
and in which bytes that root differs from the root of the public key. E15 has no such vectors; this only shows that
they can be made.

Usage:  xmss_root_changed.py
Standard library only; uses generators/xmss_ref.py. About a minute.
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "generators"))
import xmss_ref as X

SETS = ["XMSS-SHA2_10_256", "XMSS-SHA2_10_192", "XMSS-SHAKE256_10_256", "XMSS-SHAKE256_10_192",
        "XMSSMT-SHA2_20/2_256", "XMSSMT-SHA2_20/2_192", "XMSSMT-SHAKE256_20/2_256", "XMSSMT-SHAKE256_20/2_192"]
MSG = b"Hello world"
IDX = 5


def computed_root(p, root_in_key, seed, sig):
    """The root that Algorithms 14 and 17 compute, as xmss_ref.verify does before its comparison."""
    n = p.n
    idx = int.from_bytes(sig[:p.idx_bytes], "big")
    r = sig[p.idx_bytes:p.idx_bytes + n]
    node = p.H_msg(r + root_in_key + idx.to_bytes(n, "big"), MSG)
    body = sig[p.idx_bytes + n:]
    idx_tree, idx_leaf = (idx >> p.th, idx & ((1 << p.th) - 1)) if p.mt else (0, idx)
    for layer in range(p.d):
        parts = X._split(body[layer * p.red_len:(layer + 1) * p.red_len], n)
        node = X.root_from_sig(p, idx_leaf, parts[:p.len], parts[p.len:], node, seed, layer, idx_tree)
        idx_leaf = idx_tree & ((1 << p.th) - 1)
        idx_tree >>= p.th
    return node


def main():
    for name in SETS:
        p = X.Params(name)
        n = p.n
        d = hashlib.shake_256(("RatioLabs PQC Field Notes / xmss_root_changed / " + name).encode()).digest(3 * n)
        sk_seed, sk_prf, seed = d[:n], d[n:2 * n], d[2 * n:]
        trees = {(layer, 0): X.Tree(p, sk_seed, seed, layer, 0) for layer in range(p.d)}
        root = trees[(p.d - 1, 0)].root
        control = X.verify(name, X.public_key(p, root, seed), MSG, X.sign(p, trees, root, seed, sk_prf, IDX, MSG))
        for where, pos in (("first", 0), ("last", n - 1)):
            changed = bytearray(root)
            changed[pos] ^= 0x01
            changed = bytes(changed)
            sig = X.sign(p, trees, changed, seed, sk_prf, IDX, MSG)
            accepted = X.verify(name, X.public_key(p, changed, seed), MSG, sig)
            node = computed_root(p, changed, seed, sig)
            diff = [i for i in range(n) if node[i] != changed[i]]
            print("%-26s %-5s byte changed | control accepted: %s | accepted: %s | computed root is the root of the"
                  " unchanged key: %s | differs from the root of the public key in bytes %s"
                  % (name, where, control, accepted, node == root, diff), flush=True)


if __name__ == "__main__":
    main()
