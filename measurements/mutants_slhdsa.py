#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Vector quality: faults injected into SLH-DSA and HashSLH-DSA verification.

Same method as mutants_mldsa.py: we start from our own reference (generators/slhdsa_ref.py, which agrees byte for
byte with OpenSSL) and inject ONE fault at a time. Each mutant verifies every vector of each collection.

Collections: A = ACVP sigVer (NIST), the only public set there is; E1 = ours, SLH-DSA; E7 = ours, pre-hash.
"acceptable" vectors do not count. For each mutant and collection, counted separately:
  FP  accepts an invalid vector (a security failure)
  FN  rejects a valid vector (an interoperability failure)
  ERR the mutant breaks on that input (not counted as a detection: noted apart)

Usage:  mutants_slhdsa.py <vectors/> <internalProjection.json of SLH-DSA-sigVer-FIPS205> [processes] [parameter set ...]
        ROUND=lenient | real (documented real defects, each with its public source, plus the analysis by class)
The ACVP file is gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json in NIST's ACVP-Server repository
(https://github.com/usnistgov/ACVP-Server).
Standard library only. No third-party library is touched.
"""
import glob
import hashlib
import json
import multiprocessing
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "generators"))
import slhdsa_ref as R

W = R.W


class M(R.SLH):
    """The reference with injection points. With o = {} it is exactly FIPS 205."""

    def __init__(self, name, o):
        super().__init__(name)
        self.o = o

    def adrs(self, layer, tree, typ, w1=0, w2=0, w3=0):
        o = self.o
        if o.get("adrs_tree32"):
            tree &= 0xFFFFFFFF
        if o.get("adrs_tree_signext") and (tree >> 63) & 1:
            tree |= 0xFFFFFFFF << 64
        if o.get("adrs_layer0"):
            layer = 0
        return R._adrs(layer, tree, typ, w1 & 0xFFFFFFFF, w2 & 0xFFFFFFFF, w3 & 0xFFFFFFFF)

    def _t(self, pk_seed, adrs, msg, wide):
        if self.o.get("sha256_always"):
            wide = False
        return super()._t(pk_seed, adrs, msg, wide)

    H = lambda self, pk_seed, adrs, m2: self._t(pk_seed, adrs, m2, True)
    T = H

    def H_msg(self, r, pk_seed, pk_root, msg):
        o = self.o
        if o.get("hmsg_no_root"):
            pk_root = b""
        if o.get("msg_trunc") and len(msg) > o["msg_trunc"]:
            msg = msg[:o["msg_trunc"]]
        if self.shake:
            return hashlib.shake_256(r + pk_seed + pk_root + msg).digest(self.m)
        hname = "sha256" if (self.n == 16 or o.get("hmsg_sha256")) else "sha512"
        seed = r + pk_seed + hashlib.new(hname, r + pk_seed + pk_root + msg).digest()
        out, c = b"", 1 if o.get("mgf_ctr1") else 0
        while len(out) < self.m:
            out += hashlib.new(hname, seed + c.to_bytes(4, "big")).digest()
            c += 1
        return out[:self.m]

    def _split_digest(self, digest):
        o = self.o
        ka = (self.k * self.a + 7) // 8
        t = (self.h - self.hp + 7) // 8
        leaf = (self.hp + 7) // 8
        md = digest[:ka]
        idx_tree = int.from_bytes(digest[ka:ka + t], "big")
        if not o.get("split_no_tree_mask"):
            idx_tree &= (1 << (self.h - self.hp)) - 1
        if o.get("split_tree32"):
            idx_tree &= 0xFFFFFFFF
        idx_leaf = int.from_bytes(digest[ka + t:ka + t + leaf], "big")
        if not o.get("split_no_leaf_mask"):
            idx_leaf &= (1 << self.hp) - 1
        return md, idx_tree, idx_leaf

    def _wots_msg(self, m):
        o = self.o
        msg = R.base_2b(m, 4, self.len1)
        if o.get("wots_nibble_swap"):
            msg = [x for i in range(0, len(msg), 2) for x in (msg[i + 1], msg[i])]
        csum = sum((W if o.get("wots_csum_w") else W - 1) - x for x in msg)
        if not o.get("wots_csum_noshift"):
            csum <<= 4
        return msg + R.base_2b((csum & 0xFFFF).to_bytes(2, "big"), 4, self.len2)

    def chain(self, x, i, s, pk_seed, layer, tree, kp, ci):
        o = self.o
        if o.get("wots_ci0"):
            ci = 0
        for j in (range(0, s) if o.get("wots_hash_from0") else range(i, i + s)):
            x = self.F(pk_seed, self.adrs(layer, tree, R.WOTS_HASH, kp, ci, j), x)
        return x

    def wots_pk_from_sig(self, sig, m, pk_seed, layer, tree, kp):
        o = self.o
        n = self.n
        tmp = b""
        for i, v in enumerate(self._wots_msg(m)):
            steps = W - 1 - v
            if o.get("wots_steps_plus1"):
                steps += 1
            if o.get("wots_min1") and steps == 0:
                steps = 1
            if o.get("wots_skip_full") and v == 0:
                steps = W - 2
            tmp += self.chain(sig[i * n:(i + 1) * n], v, steps, pk_seed, layer, tree, kp, i)
        return self.T(pk_seed, self.adrs(layer, tree, R.WOTS_PK, 0 if o.get("wots_pk_kp0") else kp, 0, 0), tmp)

    def xmss_pk_from_sig(self, idx, sig, m, pk_seed, layer, tree):
        o = self.o
        n = self.n
        node = self.wots_pk_from_sig(sig[:self.len * n], m, pk_seed, layer, tree, idx)
        auth = sig[self.len * n:]
        ti = idx
        for k in range(self.hp):
            a = auth[k * n:(k + 1) * n]
            bit = (idx >> (k + 1 if o.get("xmss_bit_next") else k)) & 1
            if o.get("xmss_always_left"):
                bit = 0
            height = k if o.get("xmss_height_k") else k + 1
            if bit == 0:
                if not o.get("xmss_ti_nohalve"):
                    ti //= 2
                node = self.H(pk_seed, self.adrs(layer, tree, R.TREE, 0, height, ti), node + a)
            else:
                if not o.get("xmss_ti_nohalve"):
                    ti = (ti - 1) // 2
                node = self.H(pk_seed, self.adrs(layer, tree, R.TREE, 0, height, ti), a + node)
        return node

    def ht_verify(self, m, sig, pk_seed, idx_tree, idx_leaf, pk_root):
        o = self.o
        size = (self.len + self.hp) * self.n
        node = self.xmss_pk_from_sig(idx_leaf, sig[:size], m, pk_seed, 0, idx_tree)
        for j in range(1, self.d):
            idx_leaf = idx_tree if o.get("ht_leaf_nomask") else idx_tree & ((1 << self.hp) - 1)
            idx_tree >>= self.hp
            node = self.xmss_pk_from_sig(idx_leaf, sig[j * size:(j + 1) * size], node, pk_seed, j, idx_tree)
        if o.get("ht_root_always"):
            return True
        k = o.get("ht_root_prefix")
        return node[:k] == pk_root[:k] if k else node == pk_root

    def fors_pk_from_sig(self, sig, md, pk_seed, tree, kp):
        o = self.o
        n, a = self.n, self.a
        roots = b""
        inds = R.base_2b(md, a, self.k)
        if o.get("fors_bits_reversed"):
            inds = [int("{:0{w}b}".format(x, w=a)[::-1], 2) for x in inds]
        if o.get("fors_sphincs31"):
            # SPHINCS+ 3.1, sphincsplus/ref/fors.c:59 (message_to_indices): it reads the bits of each byte starting
            # from the low one, and the first bit it reads is the low bit of the index. FIPS 205 (base_2b) does the
            # opposite in both.
            inds, off = [], 0
            for _ in range(self.k):
                v = 0
                for j in range(a):
                    v ^= ((md[off >> 3] >> (off & 0x7)) & 1) << j
                    off += 1
                inds.append(v)
        for i, ind in enumerate(inds):
            part = sig[i * (a + 1) * n:(i + 1) * (a + 1) * n]
            base = 0 if o.get("fors_no_offset") else (i << a)
            ti = base + ind
            node = self.F(pk_seed, self.adrs(0, tree, R.FORS_TREE, kp, 0, ti), part[:n])
            for j in range(a):
                au = part[(j + 1) * n:(j + 2) * n]
                if (ind >> j) & 1 == 0:
                    ti //= 2
                    node = self.H(pk_seed, self.adrs(0, tree, R.FORS_TREE, kp, j + 1, ti), node + au)
                else:
                    ti = (ti - 1) // 2
                    node = self.H(pk_seed, self.adrs(0, tree, R.FORS_TREE, kp, j + 1, ti), au + node)
            roots += node
        return self.T(pk_seed, self.adrs(0, tree, R.FORS_ROOTS, 0 if o.get("fors_roots_kp0") else kp, 0, 0), roots)

    def verify_internal(self, msg, sig, pk):
        o = self.o
        n = self.n
        if len(pk) != 2 * n:
            return False
        if o.get("siglen_ge"):
            if len(sig) < self.sig_bytes:
                return False
            sig = sig[:self.sig_bytes]
        elif len(sig) != self.sig_bytes:
            return False
        pk_seed, pk_root = pk[:n], pk[n:]
        r = sig[:n]
        fors_len = self.k * (1 + self.a) * n
        md, idx_tree, idx_leaf = self._split_digest(self.H_msg(r, pk_seed, pk_root, msg))
        pk_fors = self.fors_pk_from_sig(sig[n:n + fors_len], md, pk_seed, idx_tree, idx_leaf)
        return self.ht_verify(pk_fors, sig[n + fors_len:], pk_seed, idx_tree, idx_leaf, pk_root)

    def _ctx(self, ctx):
        o = self.o
        if len(ctx) > 255:
            if not o.get("ctx_wrap"):
                return None
            return bytes([len(ctx) % 256]) + ctx
        if o.get("ctx_ignored"):
            return bytes([0])
        return bytes([len(ctx)]) + ctx

    def verify(self, msg, sig, ctx, pk):
        o = self.o
        if o.get("msg_empty") and len(msg) == 0:    # rejects the empty message
            return False
        c = self._ctx(ctx)
        if c is None:
            return False
        if o.get("pure_no_prefix"):
            return self.verify_internal(msg, sig, pk)
        return self.verify_internal(bytes([1 if o.get("pure_dom1") else 0]) + c + msg, sig, pk)

    def hash_verify(self, msg, sig, ctx, ph, pk):
        o = self.o
        c = self._ctx(ctx)
        if c is None:
            return False
        oid = R.prehash_oid(ph)
        if o.get("hash_no_oid"):
            oid = b""
        elif o.get("hash_oid_no_der"):
            oid = oid[2:]
        elif o.get("hash_oid_null"):
            oid = bytes([0x30, len(oid) + 2]) + oid + bytes([0x05, 0x00])
        dig = R.prehash_digest(ph, msg)
        if o.get("hash_shake_half") and ph.startswith("SHAKE"):
            dig = dig[:len(dig) // 2]
        if o.get("hash_no_hash"):
            dig = msg
        if o.get("hash_as_pure"):
            return self.verify_internal(bytes([0]) + c + dig, sig, pk)
        return self.verify_internal(bytes([0 if o.get("hash_dom0") else 1]) + c + oid + dig, sig, pk)


MUTANTS = [
    # lengths and the final comparison
    ("signature: accepts extra bytes", {"siglen_ge": 1}, "only checks that the signature is not short"),
    ("root: not compared", {"ht_root_always": 1}, "does not compare the computed root with PK.root"),
    ("root: compares n-1 bytes", {"ht_root_prefix": -1}, "comparison that leaves out the last byte"),
    ("root: compares 8 bytes", {"ht_root_prefix": 8}, "truncated comparison of the root"),
    # message digest and indices
    ("indices: idx_tree at 32 bits (when extracted)", {"split_tree32": 1}, "tree index stored in a 32-bit integer"),
    ("indices: idx_tree not masked", {"split_no_tree_mask": 1}, "does not clear the surplus bits of idx_tree"),
    ("indices: idx_leaf not masked", {"split_no_leaf_mask": 1}, "does not clear the surplus bits of idx_leaf"),
    ("indices: leaf of the upper layers not masked", {"ht_leaf_nomask": 1}, "uses the whole idx_tree as the leaf in the upper layers"),
    ("H_msg: without PK.root", {"hmsg_no_root": 1}, "message digest without the public root"),
    ("H_msg: SHA-256 in categories 3 and 5", {"hmsg_sha256": 1}, "uses SHA-256 where the standard requires SHA-512"),
    ("H_msg: MGF1 counter from 1", {"mgf_ctr1": 1}, "MGF1 counter wrongly initialised"),
    ("T and H: SHA-256 in categories 3 and 5", {"sha256_always": 1}, 'the variant from before the standard ("sha2 simple" for everything)'),
    # addresses
    ("address: tree at 32 bits", {"adrs_tree32": 1}, "tree field of the address truncated to 32 bits"),
    ("address: sign extension of the tree", {"adrs_tree_signext": 1}, "tree index treated as a signed integer"),
    ("address: layer always 0", {"adrs_layer0": 1}, "does not set the layer in the address"),
    ("WOTS+: public key without key pair", {"wots_pk_kp0": 1}, "WOTS_PK address without the leaf index"),
    ("FORS: roots without key pair", {"fors_roots_kp0": 1}, "FORS_ROOTS address without the leaf index"),
    # WOTS+
    ("WOTS+: checksum not shifted", {"wots_csum_noshift": 1}, "the 4-bit shift of the checksum is missing"),
    ("WOTS+: checksum with w instead of w-1", {"wots_csum_w": 1}, "checksum computed wrongly"),
    ("WOTS+: nibbles swapped", {"wots_nibble_swap": 1}, "order of the base-16 digits"),
    ("WOTS+: one extra step in every chain", {"wots_steps_plus1": 1}, "off by one in the length of the chain"),
    ("WOTS+: at least one step", {"wots_min1": 1}, "loop that does not allow zero steps (digit 15)"),
    ("WOTS+: full chain with one step less", {"wots_skip_full": 1}, "off by one only when the digit is 0"),
    ("WOTS+: chain index always 0", {"wots_ci0": 1}, "does not set the chain index in the address"),
    ("WOTS+: step address from 0", {"wots_hash_from0": 1}, "numbers the steps from 0 and not from the digit"),
    # trees
    ("XMSS: node always on the left", {"xmss_always_left": 1}, "ignores whether the leaf is a left or a right one"),
    ("XMSS: uses the next bit", {"xmss_bit_next": 1}, "decides the side with the wrong bit"),
    ("XMSS: index not halved", {"xmss_ti_nohalve": 1}, "does not reduce the index when going up a level"),
    ("XMSS: height k instead of k+1", {"xmss_height_k": 1}, "off by one in the height of the address"),
    # FORS
    ("FORS: index bits reversed", {"fors_bits_reversed": 1}, "bit order reversed; not the order of SPHINCS+ 3.1 (that is fors_sphincs31, in the real round)"),
    ("FORS: no tree offset", {"fors_no_offset": 1}, "leaf index without adding i·2^a"),
    # external interface
    ("context: 256 as 0", {"ctx_wrap": 1}, "does not reject a context longer than 255 bytes"),
    ("context: ignored", {"ctx_ignored": 1}, "verifies as if the context were empty"),
    ("pure: no prefix", {"pure_no_prefix": 1}, "exposes the internal interface as the public one (a known real defect)"),
    ("pure: separator 1", {"pure_dom1": 1}, "uses the pre-hash separator in a pure signature"),
    ("pre-hash: separator 0", {"hash_dom0": 1}, "uses the separator of pure signatures"),
    ("pre-hash: no OID", {"hash_no_oid": 1}, "M' without the identifier of the hash function"),
    ("pre-hash: OID without DER", {"hash_oid_no_der": 1}, "OID without tag or length"),
    ("pre-hash: AlgorithmIdentifier with NULL", {"hash_oid_null": 1}, "uses the whole X.509 identifier"),
    ("pre-hash: SHAKE with half the output", {"hash_shake_half": 1}, "wrong output length of the XOF"),
    ("pre-hash: message not hashed", {"hash_no_hash": 1}, "M' with the message instead of the digest"),
    ("pre-hash: as a pure signature of the digest", {"hash_as_pure": 1}, "verifies the digest through the pure interface"),
    ("message: only the first 64 bytes", {"msg_trunc": 64}, "does not process more than one block of the message"),
    ("message: only the first 200 bytes", {"msg_trunc": 200}, "fixed-size buffer"),
]

# Lenient verifiers: they do the correct thing and ALSO accept a variant. No valid vector exposes them; only an
# invalid vector built with that variant does. It is the kind of fault that justifies a collection of negative vectors.
LENIENT = [("lenient: " + n, dict(o, lax=1), "also accepts: " + q) for n, o, q in [
    ("extra bytes in the signature", {"siglen_ge": 1}, "a signature with bytes appended at the end"),
    ("context of 256 as 0", {"ctx_wrap": 1}, "a long context with its length reduced modulo 256"),
    ("context ignored", {"ctx_ignored": 1}, "a signature made with another context"),
    ("internal signature as pure", {"pure_no_prefix": 1}, "a signature from the internal interface, without prefix"),
    ("separator 1 in pure", {"pure_dom1": 1}, "a pure signature with the pre-hash separator"),
    ("separator 0 in pre-hash", {"hash_dom0": 1}, "a pre-hash signature with the separator of pure signatures"),
    ("pre-hash without OID", {"hash_no_oid": 1}, "M' without identifier"),
    ("OID without DER", {"hash_oid_no_der": 1}, "OID without tag or length"),
    ("AlgorithmIdentifier with NULL", {"hash_oid_null": 1}, "the whole X.509 identifier"),
    ("SHAKE with half the output", {"hash_shake_half": 1}, "XOF with another output length"),
    ("message not hashed", {"hash_no_hash": 1}, "M' with the message in clear"),
    ("pure signature of the digest", {"hash_as_pure": 1}, "a pure signature made over the digest"),
]]



# Documented real defects. Each one carries in brackets an identifier and its public source, then the step of
# FIPS 205 it breaks and the versions affected.
REAL = [
    ("real: SPHINCS+ 3.1 under the SLH-DSA name", {"fors_sphincs31": 1, "pure_no_prefix": 1},
     "[R-SLHDSA-01 · pqc-field-notes 2026-slhdsa-interoperability] FORS indices in the order of SPHINCS+ 3.1 "
     "(Alg. 17, line 1) and without the prefix of the external interface (Alg. 24, line 4): libbitcoinpqc fc08c052"),
    ("real: internal interface as the public one", {"pure_no_prefix": 1},
     "[R-SLHDSA-02 · PQMagic#15] verifies M without 0x00 || |ctx| || ctx and without a context parameter "
     "(Alg. 24, line 4): PQMagic 42f5b6e6"),
    ("real: empty message rejected", {"msg_empty": 1},
     "[R-SLHDSA-03 · pqc-field-notes 2026-mldsa-signing-and-slhdsa] verification returns false for an empty "
     "message; gmsm v0.45.4"),
]


def load(vect, acvp, sets):
    """List of (collection, parameter set, cases); case = (id, mode, hashAlg, pk, msg, ctx, sig, expected, comment,
    flags)."""
    out = {}
    for fam, pattern, pre in (("E1", "e1/*_verify*_test.json", False), ("E7", "e7/hash_slh_dsa_*_verify_test.json", True)):
        for f in sorted(glob.glob(os.path.join(vect, pattern))):
            d = json.load(open(f, encoding="utf-8"))
            if sets and d["algorithm"] not in sets:
                continue
            for g in d["testGroups"]:
                for t in g["tests"]:
                    if t["result"] == "acceptable":
                        continue
                    out.setdefault((fam, d["algorithm"]), []).append((
                        t["tcId"], "hash" if pre else "pure", g.get("hashAlg"), g["publicKey"], t["msg"],
                        t.get("ctx", ""), t["sig"], t["result"] == "valid", t.get("comment", ""),
                        ",".join(t.get("flags", []))))
    d = json.load(open(acvp, encoding="utf-8"))
    for g in d["testGroups"]:
        name = g["parameterSet"]
        if sets and name not in sets:
            continue
        itf, ph = g.get("signatureInterface", "internal"), g.get("preHash", "none")
        mode = "internal" if itf == "internal" else ("hash" if ph == "preHash" else "pure")
        for t in g["tests"]:
            out.setdefault(("A", name), []).append((
                t["tcId"], mode, t.get("hashAlg"), t["pk"], t["message"], t.get("context", ""), t["signature"],
                bool(t["testPassed"]), t.get("reason", ""), mode))
    return [(k[0], k[1], v) for k, v in sorted(out.items())]


def task(arg):
    (col, name, cases), (mi, (mn, o, _)) = arg
    s = M(name, o)
    ok = M(name, {}) if o.get("lax") else None
    n = fp = fn = err = 0
    ex = []
    seen, detected = {}, {}             # classes seen and classes that detect (printed only in the "real" round)
    for tc, mode, ha, pk, msg, ctx, sig, expected, com, flags in cases:
        n += 1
        cl = (col, "valid" if expected else "invalid", flags, re.sub(r"\d+", "#", com)[:110])
        pk, msg, ctx, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(ctx), bytes.fromhex(sig)
        try:
            if mode == "internal":
                got = s.verify_internal(msg, sig, pk)
            elif mode == "hash":
                if ha not in R.PREHASH:
                    n -= 1
                    continue
                got = s.hash_verify(msg, sig, ctx, ha, pk)
            else:
                got = s.verify(msg, sig, ctx, pk)
            if ok is not None and not got:
                got = (ok.verify_internal(msg, sig, pk) if mode == "internal" else
                       ok.hash_verify(msg, sig, ctx, ha, pk) if mode == "hash" else ok.verify(msg, sig, ctx, pk))
        except Exception as e:
            err += 1
            if len(ex) < 2:
                ex.append("ERR %s tcId %s" % (type(e).__name__, tc))
            seen[cl] = seen.get(cl, 0) + 1
            detected[cl + ("ERR",)] = detected.get(cl + ("ERR",), 0) + 1
            continue
        seen[cl] = seen.get(cl, 0) + 1
        if got and not expected:
            fp += 1
            detected[cl] = detected.get(cl, 0) + 1
            if len(ex) < 2:
                ex.append("FP tcId %s (%s)" % (tc, com[:50]))
        elif expected and not got:
            fn += 1
            detected[cl] = detected.get(cl, 0) + 1
    return mi, col, name, n, fp, fn, err, ex, seen, detected


def main(vect, acvp, processes, sets):
    cols = load(vect, acvp, sets)
    round_name = os.environ.get("ROUND")
    mutants = LENIENT if round_name == "lenient" else REAL if round_name == "real" else MUTANTS
    everything = [("reference without fault", {}, "control: must give 0 everywhere")] + mutants
    args = [(c, (i, m)) for i, m in enumerate(everything) for c in cols]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(task, args, chunksize=1)
    tab = {}
    classes_seen, classes_detected = {}, {}
    for mi, col, name, n, fp, fn, err, ex, seen, detected in res:
        e = tab.setdefault(mi, {}).setdefault(col, [0, 0, 0, 0, []])
        e[0] += n; e[1] += fp; e[2] += fn; e[3] += err
        e[4] += ["%s %s" % (name, x) for x in ex if x.startswith("FP")][:1]
        if mi == 0:
            for k, v in seen.items():
                classes_seen[k] = classes_seen.get(k, 0) + v
        dm = classes_detected.setdefault(mi, {})
        for k, v in detected.items():
            dm[k] = dm.get(k, 0) + v
    print("Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR).")
    print()
    print("| Mutant | Fault it represents | A (ACVP) | E1 | E7 | Detected by |")
    print("|---|---|---|---|---|---|")
    summary = {"A only": 0, "ours only": 0, "both": 0, "nobody": 0}
    for i, (mn, o, what) in enumerate(everything):
        t = tab[i]
        c = {k: t.get(k, [0, 0, 0, 0, []]) for k in ("A", "E1", "E7")}
        det = {k: c[k][1] + c[k][2] for k in c}
        if i == 0:
            who = "control OK" if sum(det.values()) + sum(c[k][3] for k in c) == 0 else "CONTROL WRONG"
        else:
            own = det["E1"] + det["E7"]
            who = "both" if det["A"] and own else "A only" if det["A"] else "ours only" if own else "nobody"
            summary[who] += 1
        cell = lambda x: "%d/%d/%d" % (x[1], x[2], x[3])
        print("| %s | %s | %s | %s | %s | %s |" % (mn, what, cell(c["A"]), cell(c["E1"]), cell(c["E7"]),
                                               who.upper() if who == "nobody" else who))
    print()
    t0 = tab[0]
    print('Vectors per collection (excluding "acceptable"): A %d, E1 %d, E7 %d. Parameter sets: %s' % (
        t0.get("A", [0])[0], t0.get("E1", [0])[0], t0.get("E7", [0])[0], ", ".join(sets) if sets else "all 12"))
    print("Mutants: %d. %s" % (len(mutants), "; ".join("%s: %d" % kv for kv in summary.items())))
    if round_name == "real":
        print_classes(everything, classes_seen, classes_detected)


def print_classes(everything, classes_seen, classes_detected, ours=("E1", "E7")):
    """Only in the "real" round: which vector classes detect each real defect, and which of our classes detect none.
    Class = collection, expected result, flags (in ACVP, the interface), and comment with the digits replaced by #.
    A class marked ERR is that of the vectors on which the mutant breaks (not counted as a detection)."""
    print()
    print("## Vector classes that detect each real defect")
    print()
    for i, (mn, o, what) in enumerate(everything):
        if i == 0:
            continue
        dm = classes_detected.get(i, {})
        print("- **%s**: %s" % (mn, "none" if not dm else ""))
        for k, v in sorted(dm.items(), key=lambda kv: (kv[0][0] != "A", -kv[1]))[:14]:
            print('  - %s · %s · %s · "%s"%s: %d' % (k[0], k[1], k[2] or "-", k[3], " · ERR" if len(k) > 4 else "", v))
        if len(dm) > 14:
            print("  - ... and %d more classes" % (len(dm) - 14))
    print()
    print("## Our vector classes and the real defects they detect")
    print()
    print("| Collection | Result | Flags | Comment (digits = #) | Vectors | Real defects it detects |")
    print("|---|---|---|---|---|---|")
    for k, v in sorted(classes_seen.items()):
        if k[0] not in ours:
            continue
        who = [everything[i][2].split("]")[0].lstrip("[").split(" · ")[0] for i in range(1, len(everything))
               if any(kd[:4] == k and len(kd) == 4 for kd in classes_detected.get(i, {}))]
        print("| %s | %s | %s | %s | %d | %s |" % (k[0], k[1], k[2] or "-", k[3].replace("|", "/"), v,
                                                ", ".join(who) if who else "**none**"))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 8, sys.argv[4:])
