#!/usr/bin/env python3
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Vector quality: faults injected into LMS/HSS verification (RFC 8554).

Same method as mutants_slhdsa.py: start from our own reference (generators/lms_ref.py, which reproduces the test
cases of RFC 8554 Appendix F byte for byte) and inject ONE fault at a time. Each mutant verifies every collection.

Collections (the first four are public; the class "public" counts them together):
  RB   = Botan's valid vectors (src/tests/data/pubkey/hss_lms_verify.vec: test cases 1 and 2 of RFC 8554 Appendix F
         and three of RFC 9858) and its invalid ones (hss_lms_invalid.vec, made with hash-sigs). Botan's "Too long
         signature" is the signature of test case 1 with three bytes appended at the end: in our reading of Section
         6.3 it is "acceptable", and it is not counted. HSS.
  ACVP = NIST LMS sigVer (ACVP-Server, gen-val/json-files/LMS-sigVer-*/internalProjection.json). Single-tree LMS:
         Algorithm 6 is called directly. Only the sets that the reference implements are used.
  MB   = Mbed TLS / TF-PSA-Crypto, the lms_verify_test and lmots_verify_test cases of
         tests/suites/test_suite_lms.data and test_suite_lmots.data, with their expected result (0 = valid). LMS is
         called with Algorithm 6; LM-OTS with Algorithm 4a.
  MBd  = the negatives that the Mbed TLS test functions derive from each valid case (first and last byte of the
         message and of the signature changed; the signature truncated to every shorter length), reproduced as is.
  E9   = ours (generators/gen_e9_lms_verify.py), without the "acceptable" ones.
Before the mutants, the reference without a fault is run over everything ("control") and any disagreement is listed.
For each mutant and collection, counted separately:
  FP  accepts an invalid vector (security failure)
  FN  rejects a valid vector (interoperability failure)
  ERR the mutant breaks on that input (not counted as a detection; reported apart)

Two rounds: always-active faults (MUTANTS) and lenient verifiers (ROUND=lenient: they do the correct thing and, if
the correct thing rejects, they also try the variant; they accept if either of the two accepts).

Usage:  mutants_lms.py <vectors/> <botan/src/tests/data/pubkey> [processes] [public data directory]
        ROUND=lenient mutants_lms.py ...   (second round)
The public data directory holds acvp/LMS-sigVer-*/internalProjection.json and mbedtls/test_suite_lm*s.data (downloaded
separately; URL, commit and SHA-256 in LMS_PUBLIC_DATA.md); without it, only RB and E9.
Standard library only. It does not touch any third-party library.
"""
import glob
import json
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "generators"))
import lms_ref as R

import hashlib

H, u32, u16, u8 = R.H, R.u32str, R.u16str, R.u8str
# Wrong implementations of the hash functions (RFC 9858, Section 2)
WRONG_HASH = {
    "h_wrongend": ("SHA-256/192", lambda n: (lambda d: hashlib.sha256(d).digest()[32 - n:])),
    "h_sha224": ("SHA-256/192", lambda n: (lambda d: hashlib.sha224(d).digest()[:n])),
    "h_shake128": ("SHAKE256", lambda n: (lambda d: hashlib.shake_128(d).digest(n))),
    "h_sha3": ("SHAKE256", lambda n: (lambda d: hashlib.sha3_256(d).digest()[:n])),
}
TWIN = {"SHA-256": "SHAKE256/256", "SHAKE256/256": "SHA-256", "SHA-256/192": "SHAKE256/192",
        "SHAKE256/192": "SHA-256/192"}
WIDE = {"SHA-256/192": lambda d: hashlib.sha256(d).digest(), "SHAKE256/192": lambda d: hashlib.shake_256(d).digest(32)}


class M(R.Verifier):
    """The reference with injection points. With o = {} it is exactly RFC 8554 with the sets of RFC 9858."""

    def __init__(self, o):
        self.o = o

    # --- typecodes ---
    def read_type(self, b):
        v = R.strTou32(b)
        if self.o.get("type_low8"):
            v &= 0xFF
        if self.o.get("type_low31"):
            v &= 0x7FFFFFFF
        return v

    def _hash(self, fam, n, normal):
        o = self.o
        if o.get("size_only"):                       # the function is ignored: SHA-256 truncated to the length
            return lambda d: hashlib.sha256(d).digest()[:n]
        if o.get("h_swap_fam"):
            return R.HASHES[TWIN[fam]]
        for k, (fams, fn) in WRONG_HASH.items():
            if o.get(k) and fam.startswith(fams):
                return fn(n)
        return normal

    def ots_hash(self, t):
        return self._hash(R.LMOTS_HASH[t], R.LMOTS[t][1], super().ots_hash(t))

    def lms_hash(self, t):
        return self._hash(R.LMS_HASH[t], R.LMS[t][1], super().lms_hash(t))

    def message_digits(self, t, data, n, w, p, ls, hf):
        o = self.o
        fam = R.LMOTS_HASH[t]
        if fam in WIDE and (o.get("dig_untrunc_ck") or o.get("dig_untrunc_pos")):
            Q32 = WIDE[fam](data)
            if o.get("dig_untrunc_ck"):
                S = Q32[:n] + self.cksm(Q32, 32, w, ls)
            else:
                S = Q32 + self.cksm(Q32[:n], n, w, ls)
            return [self.coef(S, i, w) for i in range(p)]
        return super().message_digits(t, data, n, w, p, ls, hf)

    def ots_type_for(self, s, k):
        if self.o.get("ots_use_key"):
            return k
        if self.o.get("ots_use_sig"):
            return s
        return super().ots_type_for(s, k)

    def lms_type_for(self, s, k):
        if self.o.get("lms_use_key"):
            return k
        if self.o.get("lms_use_sig"):
            return s
        return super().lms_type_for(s, k)

    # --- q and lengths ---
    def leaf_index(self, q, h):
        if self.o.get("q_mod"):
            return q % (2 ** h)
        if self.o.get("q_nocheck"):
            return q
        if self.o.get("q_le"):
            return q if q <= 2 ** h else None
        return super().leaf_index(q, h)

    def sig_length_ok(self, got, expected):
        if self.o.get("sig_ge"):
            return got >= expected
        return super().sig_length_ok(got, expected)

    def pub_length_ok(self, got, expected):
        if self.o.get("pub_ge"):
            return got >= expected
        return super().pub_length_ok(got, expected)

    def root_equal(self, Tc, T1):
        if self.o.get("root_skip"):
            return True
        k = self.o.get("root_prefix")
        if k:
            return Tc[:k] == T1[:k]
        return Tc == T1

    # --- LM-OTS ---
    def coef(self, S, i, w):
        if self.o.get("coef_lsb"):
            if i >= len(S) * 8 // w:
                raise ValueError("coef")
            per = 8 // w
            return (2 ** w - 1) & (S[i * w // 8] >> (w * (i % per)))
        return super().coef(S, i, w)

    def cksm(self, S, n, w, ls):
        o = self.o
        s = sum((2 ** w - (0 if o.get("ck_w") else 1)) - self.coef(S, i, w) for i in range(n * 8 // w))
        if o.get("ck_zero"):
            return b"\x00\x00"
        if o.get("ck_8bit"):
            s &= 0xFF
        if not o.get("ck_noshift"):
            s <<= ls
        c = u16(s & 0xFFFF)
        return c[::-1] if o.get("ck_swap") else c

    def chain(self, I, q, i, tmp, a, w, hf):
        o = self.o
        pre = I + u32(q) + u16(i)
        end = 2 ** w if o.get("chain_plus1") else 2 ** w - 1
        js = list(range(a, end))
        if o.get("chain_min1") and not js:
            js = [a]              # do-while loop: one iteration with j = a even if a = 2^w - 1
        if o.get("chain_from0"):
            js = list(range(0, end - a))
        for j in js:
            tmp = hf(pre + u8(j & 0xFF) + tmp)
        return tmp

    def lmots_candidate(self, sig, msg, pubtype, I, q):
        if not self.o.get("q_hash_noq") and not self.o.get("mesg_noC"):
            return super().lmots_candidate(sig, msg, pubtype, I, q)
        if len(sig) < 4:
            return None
        t = self.ots_type_for(self.read_type(sig[0:4]), pubtype)
        prm = None if t is None else self.ots_params(t)
        if prm is None:
            return None
        n, w, p, ls = prm
        hf = self.ots_hash(t)
        if not self.sig_length_ok(len(sig), 4 + n * (p + 1)):
            return None
        C = sig[4:4 + n]
        y = [sig[4 + n * (i + 1):4 + n * (i + 2)] for i in range(p)]
        Q = hf(I + u32(0 if self.o.get("q_hash_noq") else q) + u16(R.D_MESG) + (b"" if self.o.get("mesg_noC") else C)
               + msg)
        a = self.digits(Q, n, w, p, ls)
        z = [self.chain(I, q, i, y[i], a[i], w, hf) for i in range(p)]
        return hf(I + u32(q) + u16(R.D_PBLC) + b"".join(z))

    # --- tree ---
    def root_from_path(self, I, q, h, Kc, path, hf):
        o = self.o
        node_num = 2 ** h + q
        tmp = hf(I + u32(node_num) + u16(R.D_INTR if o.get("tree_dom_swap") else R.D_LEAF) + Kc)
        i = 0
        while node_num > 1:
            parent = node_num if o.get("tree_nohalve") else node_num // 2
            odd = node_num % 2 == 1
            if o.get("tree_lr_swap"):
                odd = not odd
            d = R.D_LEAF if o.get("tree_dom_swap") else R.D_INTR
            nd = path[h - 1 - i] if o.get("tree_path_rev") else path[i]
            tmp = hf(I + u32(parent) + u16(d) + (nd + tmp if odd else tmp + nd))
            node_num //= 2
            i += 1
        return tmp

    # --- HSS ---
    def levels_ok(self, nspk, L):
        o = self.o
        if o.get("lv_ignore"):
            return True
        if o.get("lv_parse_L"):
            return L >= 1
        if o.get("lv_le"):
            return nspk + 1 <= L
        if o.get("lv_max8") and L > 8:
            return False
        if o.get("lv_wrap32"):
            return (nspk + 1) & 0xFFFFFFFF == L
        if o.get("lv_zero_is_one"):
            return nspk + 1 == (L or 1)
        return nspk + 1 == L

    def levels_to_parse(self, nspk, L):
        return L - 1 if self.o.get("lv_parse_L") else nspk

    def parse_last_sig(self, S):
        if self.o.get("last_rest"):
            return S, b""
        s, rest = self.parse_lms_sig(S)
        if self.o.get("trailing_reject") and rest:
            return None, None
        return s, rest

    def hss_verify(self, msg, pk, sig):
        o = self.o
        if not (o.get("hss_skip_chain") or o.get("hss_msg_root") or o.get("hss_chain_only")
                or o.get("hss_key_from_sig") or o.get("hss_max_chain")):
            return super().hss_verify(msg, pk, sig)
        if len(pk) < 4 or len(sig) < 4:
            return False
        L, pub, nspk = R.strTou32(pk[:4]), pk[4:], R.strTou32(sig[:4])
        if not self.levels_ok(nspk, L):
            return False
        rest, sl, pl = sig[4:], [], []
        for _ in range(nspk):
            s, rest = self.parse_lms_sig(rest)
            if s is None:
                return False
            k, rest = self.parse_lms_pub(rest)
            if k is None:
                return False
            sl.append(s)
            pl.append(k)
        s, rest = self.parse_last_sig(rest)
        if s is None:
            return False
        key = pub
        if o.get("hss_skip_chain"):          # does not verify the intermediate signatures
            return self.lms_verify(msg, pl[-1] if pl else pub, s)
        if o.get("hss_msg_root"):            # the message signature is verified with pub[0]
            for i in range(nspk):
                if not self.lms_verify(pl[i], key, sl[i]):
                    return False
                key = pl[i]
            return self.lms_verify(msg, pub, s)
        if o.get("hss_max_chain"):           # the chain loop stops after the first k signatures
            for i in range(min(nspk, o["hss_max_chain"])):
                if not self.lms_verify(pl[i], key, sl[i]):
                    return False
                key = pl[i]
            return self.lms_verify(msg, pl[-1] if pl else pub, s)
        if o.get("hss_key_from_sig"):        # each signature sig[i] is verified with pub[i+1] (the key it certifies)
            for i in range(nspk):
                if not self.lms_verify(pl[i], pl[i], sl[i]):
                    return False
            return self.lms_verify(msg, pl[-1] if pl else pub, s)
        for i in range(nspk):                # hss_chain_only: checks the chain; the last signature, only that it parses
            if not self.lms_verify(pl[i], key, sl[i]):
                return False
            key = pl[i]
        return True


MUTANTS = [
    # typecodes
    ("typecodes: low byte only", {"type_low8": 1}, "reads the typecodes in one byte"),
    ("typecodes: 31 bits", {"type_low31": 1}, "typecode treated as a signed integer and masked"),
    ("family: SHA-256 for everything", {"size_only": 1},
     "takes only the lengths from the typecode; computes with truncated SHA-256"),
    ("family: SHA-256 and SHAKE256 swapped", {"h_swap_fam": 1}, "wrong function table"),
    ("SHA-256/192 from the other end", {"h_wrongend": 1}, "drops the first 64 bits instead of the last"),
    ("SHA-256/192 as SHA-224", {"h_sha224": 1}, "another initial value (RFC 9858 2.1)"),
    ("SHAKE256 as SHAKE128", {"h_shake128": 1}, "the other XOF (RFC 9858 8.1)"),
    ("SHAKE256 as SHA3-256", {"h_sha3": 1}, "the fixed-length function"),
    ("n = 24: checksum over a 32-byte Q", {"dig_untrunc_ck": 1}, "message digest not truncated"),
    ("n = 24: checksum digits read from a 32-byte Q", {"dig_untrunc_pos": 1}, "Q not truncated before the checksum"),
    ("LM-OTS: key typecode used without comparing", {"ots_use_key": 1, "last_rest": 1},
     "skips 6a 2c; uses the key's"),
    ("LM-OTS: signature typecode used without comparing", {"ots_use_sig": 1}, "skips 6a 2c; uses the signature's"),
    ("LMS: key typecode used without comparing", {"lms_use_key": 1, "last_rest": 1}, "skips 6a 2g; uses the key's"),
    ("LMS: signature typecode used without comparing", {"lms_use_sig": 1}, "skips 6a 2g; uses the signature's"),
    # lengths and q
    ("LMS signature: extra bytes accepted", {"sig_ge": 1, "last_rest": 1}, "6a 2i with >= (the last signature, whole)"),
    ("key: extra bytes accepted", {"pub_ge": 1}, "Algorithm 6 2d with >="),
    ("q: reduced modulo 2^h", {"q_mod": 1}, "reduces q instead of rejecting it"),
    ("q: not checked", {"q_nocheck": 1}, "skips 6a 2i (in C, a read outside the path)"),
    ("q: q <= 2^h", {"q_le": 1}, "off-by-one in the comparison"),
    ("root: not compared", {"root_skip": 1}, "does not compare Tc with T[1]"),
    ("root: 16 bytes", {"root_prefix": 16}, "truncated comparison"),
    ("root: without the last byte", {"root_prefix": -1}, "comparison of m - 1 bytes"),
    # LM-OTS
    ("coef: bits from the least significant", {"coef_lsb": 1}, "order of the digits within the byte"),
    ("checksum: not shifted", {"ck_noshift": 1}, "the ls shift is missing"),
    ("checksum: omitted", {"ck_zero": 1}, "checksum chains as if it were 0"),
    ("checksum: bytes reversed", {"ck_swap": 1}, "u16 in machine byte order"),
    ("checksum: 8 bits", {"ck_8bit": 1}, "one-byte accumulator"),
    ("checksum: with 2^w", {"ck_w": 1}, "2^w instead of 2^w - 1"),
    ("chain: at least one iteration", {"chain_min1": 1}, "do-while loop: fails with the digit 2^w - 1"),
    ("chain: one iteration too many", {"chain_plus1": 1}, "loop bound"),
    ("chain: j from 0", {"chain_from0": 1}, "numbers the iterations from 0 and not from the digit"),
    ("message: no q in Q", {"q_hash_noq": 1}, "Q without the leaf index"),
    ("message: no C in Q", {"mesg_noC": 1}, "Q without the randomizer"),
    # tree
    ("tree: left and right swapped", {"tree_lr_swap": 1}, "node parity reversed"),
    ("tree: D_LEAF and D_INTR swapped", {"tree_dom_swap": 1}, "domain separation"),
    ("tree: node number not halved", {"tree_nohalve": 1}, "u32str(node_num) instead of node_num/2"),
    ("tree: path reversed", {"tree_path_rev": 1}, "path[h-1-i] instead of path[i]"),
    # HSS
    ("HSS: Nspk not compared with L", {"lv_ignore": 1}, "parses with Nspk and ignores L"),
    ("HSS: Nspk ignored", {"lv_parse_L": 1}, "parses with L and ignores Nspk"),
    ("HSS: Nspk + 1 <= L", {"lv_le": 1}, "accepts fewer levels"),
    ("HSS: Nspk + 1 in 32 bits", {"lv_wrap32": 1}, "with L = 0 and Nspk = 0xFFFFFFFF it gives 0"),
    ("HSS: L = 0 treated as 1", {"lv_zero_is_one": 1}, "default value for a zero L"),
    ("HSS: at most 4 intermediate signatures", {"hss_max_chain": 4}, "bound of the chain loop"),
    ("HSS: intermediate signatures not checked", {"hss_skip_chain": 1},
     "verifies only the message signature, with the last key"),
    ("HSS: message signature with pub[0]", {"hss_msg_root": 1}, "wrong key in the last step"),
    ("HSS: each signature with the key it certifies", {"hss_key_from_sig": 1}, "order of the key update"),
    ("HSS: message signature not verified", {"hss_chain_only": 1}, "checks the chain and forgets the message"),
    # conforming to the RFC: they must give nothing (control of the "acceptable" vectors)
    ("conforming: rejects trailing bytes", {"trailing_reject": 1}, "strict reading; the RFC leaves it open"),
    ("conforming: rejects L > 8", {"lv_max8": 1}, "strict reading; the RFC leaves it open"),
]

LENIENT = [("lenient: " + n, dict(o, lax=1), "also accepts: " + q) for n, o, q in [
    ("one-byte typecodes", {"type_low8": 1}, "codes with extra high bits"),
    ("31-bit typecodes", {"type_low31": 1}, "codes with the high bit set"),
    ("family: SHA-256 for everything", {"size_only": 1}, "another function with the same lengths"),
    ("SHA-256/192 from the other end", {"h_wrongend": 1}, "SHA-256/192 truncated at the wrong end"),
    ("SHA-256/192 as SHA-224", {"h_sha224": 1}, "truncated SHA-224"),
    ("SHAKE256 as SHAKE128", {"h_shake128": 1}, "SHAKE128"),
    ("SHAKE256 as SHA3-256", {"h_sha3": 1}, "SHA3-256"),
    ("n = 24: checksum over a 32-byte Q", {"dig_untrunc_ck": 1}, "untruncated digest in the checksum"),
    ("n = 24: checksum digits from a 32-byte Q", {"dig_untrunc_pos": 1}, "untruncated digest in the digits"),
    ("key LM-OTS typecode", {"ots_use_key": 1, "last_rest": 1}, "a different LM-OTS typecode in the signature"),
    ("signature LM-OTS typecode", {"ots_use_sig": 1}, "a signature of another LM-OTS set"),
    ("key LMS typecode", {"lms_use_key": 1, "last_rest": 1}, "a different LMS typecode in the signature"),
    ("signature LMS typecode", {"lms_use_sig": 1}, "a signature of a tree of another height"),
    ("q modulo 2^h", {"q_mod": 1}, "q out of range"),
    ("long key", {"pub_ge": 1}, "a key with extra bytes"),
    ("checksum not shifted", {"ck_noshift": 1}, "checksum chains without ls"),
    ("checksum omitted", {"ck_zero": 1}, "checksum chains at zero"),
    ("checksum reversed", {"ck_swap": 1}, "checksum bytes swapped"),
    ("Nspk not compared with L", {"lv_ignore": 1}, "a chain of another depth"),
    ("Nspk ignored", {"lv_parse_L": 1}, "an altered Nspk"),
    ("Nspk + 1 <= L", {"lv_le": 1}, "fewer levels"),
    ("intermediate signatures not checked", {"hss_skip_chain": 1}, "an uncertified chain"),
    ("L = 0 as 1", {"lv_zero_is_one": 1}, "a key with L = 0"),
    ("at most 4 intermediate signatures", {"hss_max_chain": 4}, "a long chain with a bad link at the end"),
    ("16-byte root", {"root_prefix": 16}, "a key with the root changed at the end"),
]]

PUBLIC = ("RB", "ACVP", "MB", "MBd")
COLS = PUBLIC + ("E9",)
LMS_BY_NAME = {v[0]: k for k, v in R.LMS.items()}
LMOTS_BY_NAME = {v[0]: k for k, v in R.LMOTS.items()}


def flip(b, i):
    b = bytearray(b)
    b[i] ^= 1
    return bytes(b)


def load(vect, botan, public_dir):
    """({collection: [(id, kind, pk, msg, sig, expected, comment)]}, [notes]); kind = hss, lms or lmots."""
    out = {c: [] for c in COLS}
    notes = []
    for f in sorted(glob.glob(os.path.join(vect, "e9", "*_verify_test.json"))):
        d = json.load(open(f, encoding="utf-8"))
        short = os.path.basename(f).replace("hss_lms_", "").replace("_verify_test.json", "")
        for g in d["testGroups"]:
            for t in g["tests"]:
                if t["result"] == "acceptable":
                    continue
                out["E9"].append(("%s#%d" % (short, t["tcId"]), "hss", g["publicKey"], t["msg"], t["sig"],
                                  t["result"] == "valid", t["comment"]))

    def vec(path):
        res, cur, com = [], {}, ""
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line.startswith("#"):
                com = line.lstrip("# ")
            if not line or line.startswith("#"):
                if cur:
                    res.append(cur)
                    cur = {}
                continue
            k, _, v = line.partition("=")
            cur[k.strip()] = v.strip()
            cur.setdefault("_c", com)
        if cur:
            res.append(cur)
        return res

    valid = vec(os.path.join(botan, "hss_lms_verify.vec"))
    for i, e in enumerate(valid):
        if R.strTou32(bytes.fromhex(e["PublicKey"])[4:8]) in R.LMS:      # sets that the reference implements
            out["RB"].append(("botan-valid-%d" % (i + 1), "hss", e["PublicKey"], e["Msg"], e["Signature"], True,
                              e["_c"]))
    tc1 = bytes.fromhex(valid[0]["Signature"])
    for i, e in enumerate(vec(os.path.join(botan, "hss_lms_invalid.vec"))):
        s = bytes.fromhex(e["InvalidSignature"])
        if len(s) > len(tc1) and s.startswith(tc1):
            notes.append('Botan "%s" is the signature of test case 1 with %d bytes at the end: "acceptable" in our'
                         " reading; not counted" % (e["_c"], len(s) - len(tc1)))
            continue
        out["RB"].append(("botan-invalid-%d" % (i + 1), "hss", e["PublicKey"], e["Msg"], e["InvalidSignature"],
                          False, e["_c"]))
    if not public_dir:
        return out, notes

    # ACVP LMS sigVer (single tree)
    paths = sorted(glob.glob(os.path.join(public_dir, "acvp", "LMS-sigVer-*", "internalProjection.json")))
    if not paths:
        notes.append("ACVP: no files in %s" % os.path.join(public_dir, "acvp"))
    for path in paths:
        rev = os.path.basename(os.path.dirname(path))
        j = json.loads(open(path, encoding="utf-8-sig").read())
        used, left_out = 0, {}
        for g in j["testGroups"]:
            lt, ot = LMS_BY_NAME.get(g["lmsMode"]), LMOTS_BY_NAME.get(g["lmOtsMode"])
            for t in g["tests"]:
                if lt is None or ot is None:
                    k = "%s/%s" % (g["lmsMode"], g["lmOtsMode"])
                    left_out[k] = left_out.get(k, 0) + 1
                    continue
                out["ACVP"].append(("acvp-%s-tc%d" % (rev, t["tcId"]), "lms", g["publicKey"], t["message"],
                                    t["signature"], bool(t["testPassed"]), t.get("reason", "")))
                used += 1
        notes.append("ACVP %s: %d used, %d left out (%s: sets that the reference does not implement)" % (
            rev, used, sum(left_out.values()), ", ".join("%s ×%d" % kv for kv in sorted(left_out.items())) or "-"))

    # Mbed TLS / TF-PSA-Crypto
    for fname, kind in (("test_suite_lms.data", "lms"), ("test_suite_lmots.data", "lmots")):
        path = os.path.join(public_dir, "mbedtls", fname)
        if not os.path.exists(path):
            notes.append("Mbed TLS: %s is missing" % path)
            continue
        used, left_out, deriv, desc, prev_blank = 0, 0, 0, "", True
        for line in open(path, encoding="utf-8"):
            line = line.rstrip("\r\n")
            if not line:
                prev_blank = True
                continue
            if line.startswith("#"):
                continue
            if prev_blank:
                desc, prev_blank = line, False
                continue
            if not line.startswith(kind + "_verify_test:"):
                continue
            a = line.split(":")[1:]
            msg, sig, pk, rc = a[0].strip('"'), a[1].strip('"'), a[2].strip('"'), a[3].strip()
            pkb = bytes.fromhex(pk)
            supported = (len(pkb) >= 8 and R.strTou32(pkb[0:4]) in R.LMS and R.strTou32(pkb[4:8]) in R.LMOTS) \
                if kind == "lms" else (len(pkb) >= 4 and R.strTou32(pkb[0:4]) in R.LMOTS)
            if not supported:
                left_out += 1
                continue
            used += 1
            ident = "mbedtls-%s-%d" % (kind, used)
            out["MB"].append((ident, kind, pk, msg, sig, rc == "0", desc))
            if rc != "0":
                continue
            m, s = bytes.fromhex(msg), bytes.fromhex(sig)
            der = []
            if len(m) >= 1:
                der += [("msg[0]", flip(m, 0), s), ("msg[-1]", flip(m, len(m) - 1), s)]
            if len(s) >= 1:
                der += [("sig[0]", m, flip(s, 0)), ("sig[-1]", m, flip(s, len(s) - 1))]
            der += [("sig[:%d]" % k, m, s[:k]) for k in range(len(s))]
            for what, dm, ds in der:
                out["MBd"].append(("%s/%s" % (ident, what), kind, pk, dm.hex(), ds.hex(), False,
                                   'derived from "%s": %s' % (desc, what)))
                deriv += 1
        notes.append("Mbed TLS %s: %d verification cases used, %d left out (sets not implemented), %d negatives"
                     " derived by the test function" % (fname, used, left_out, deriv))
    return out, notes


def verify(v, kind, pk, msg, sig):
    if kind == "hss":
        return v.hss_verify(msg, pk, sig)
    if kind == "lms":
        return v.lms_verify(msg, pk, sig)
    return v.lmots_verify(pk, msg, sig)


def task(arg):
    col, cases, (mi, (mn, o, _)) = arg
    s = M(o)
    ok = R.Verifier() if o.get("lax") else None
    n = fp = fn = err = 0
    ex = []
    for tc, kind, pk, msg, sig, expected, com in cases:
        n += 1
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        try:
            got = verify(s, kind, pk, msg, sig)
            if ok is not None and not got:
                got = verify(ok, kind, pk, msg, sig)
        except Exception as e:
            err += 1
            if len(ex) < 3:
                ex.append("ERR %s %s" % (type(e).__name__, tc))
            continue
        if got and not expected:
            fp += 1
            if len(ex) < 3:
                ex.append("FP %s (%s)" % (tc, com[:60]))
        elif expected and not got:
            fn += 1
            if len(ex) < 3:
                ex.append("FN %s" % tc)
    return mi, col, n, fp, fn, err, ex


def klass(det, public):
    p = any(det[c] for c in public)
    return "both" if p and det["E9"] else "public only" if p else "E9 only" if det["E9"] else "none"


def main(vect, botan, processes, public_dir):
    cols, notes = load(vect, botan, public_dir)
    for n in notes:
        print("note: " + n)
    # control: the reference without a fault must agree with every expected result
    ref, bad = R.Verifier(), []
    for c, cases in cols.items():
        for tc, kind, pk, msg, sig, expected, com in cases:
            got = verify(ref, kind, bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig))
            if got != expected:
                bad.append("%s %s: expected %s, reference %s (%s)" % (c, tc, expected, got, com[:80]))
    print("control (reference without a fault): %s" % ("0 disagreements in %d vectors" % sum(map(len, cols.values()))
                                                       if not bad else "%d DISAGREEMENTS" % len(bad)))
    for m in bad:
        print("   " + m)
    print()
    mutant_list = LENIENT if os.environ.get("ROUND") == "lenient" else MUTANTS
    everything = [("reference without a fault", {}, "control: must give 0 everywhere")] + mutant_list
    chunks = []
    for c, cases in cols.items():                     # small chunks to spread the load well
        step = 20 if c in ("E9", "RB") else 400
        for k in range(0, len(cases), step):
            chunks.append((c, cases[k:k + step]))
    args = [(c, cs, (i, m)) for i, m in enumerate(everything) for c, cs in chunks]
    with multiprocessing.Pool(processes) as pool:
        res = pool.map(task, args, chunksize=1)
    tab = {}
    for mi, col, n, fp, fn, err, ex in res:
        e = tab.setdefault(mi, {}).setdefault(col, [0, 0, 0, 0, []])
        e[0] += n
        e[1] += fp
        e[2] += fn
        e[3] += err
        e[4] += ex
    print("Each cell: accepts invalid / rejects valid / breaks (FP/FN/ERR). RB = RFC 8554 and Botan; MB = Mbed TLS"
          " (the cases of the file); MBd = negatives derived by its test functions.")
    print()
    print("| Mutant | Fault it models | RB | ACVP | MB | MBd | E9 | Detected by | Class | Before (RB only) |"
          " Example |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    summary, before, changes, undetected = {}, {}, [], []
    for i, (mn, o, what) in enumerate(everything):
        t = tab[i]
        c = {k: t.get(k, [0, 0, 0, 0, []]) for k in COLS}
        det = {k: c[k][1] + c[k][2] for k in c}
        if i == 0:
            now = old = "control correct" if sum(det.values()) + sum(c[k][3] for k in c) == 0 else "CONTROL WRONG"
        else:
            now, old = klass(det, PUBLIC), klass(det, ("RB",))
            summary[now] = summary.get(now, 0) + 1
            before[old] = before.get(old, 0) + 1
            if now != old:
                changes.append("%s: %s -> %s (%s)" % (mn, old, now, ", ".join(k for k in PUBLIC if det[k])))
            if now == "none":
                undetected.append(mn)
        cell = lambda x: "%d/%d/%d" % (x[1], x[2], x[3])
        who = ", ".join(k for k in COLS if det[k]) or "—"
        ex = ([x for k in PUBLIC for x in c[k][4]] or c["E9"][4])[:1]
        print("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            mn, what, cell(c["RB"]), cell(c["ACVP"]), cell(c["MB"]), cell(c["MBd"]), cell(c["E9"]),
            who, now.upper() if now == "none" else now, old, "; ".join(ex)))
    print()
    t0 = tab[0]
    print('Vectors per collection (without "acceptable"): ' + ", ".join(
        "%s %d" % (k, t0.get(k, [0])[0]) for k in COLS))
    order = ("both", "E9 only", "public only", "none")
    print("Mutants: %d. Now: %s." % (len(mutant_list), "; ".join("%s %d" % (k, summary.get(k, 0)) for k in order)))
    print("With RB as the only public collection: %s." % "; ".join("%s %d" % (k.replace("public only", "RB only"),
                                                                               before.get(k, 0)) for k in order))
    print("Change class: " + ("; ".join(changes) if changes else "none"))
    if undetected:
        print("Detected by none: " + "; ".join(undetected))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 8,
         sys.argv[4] if len(sys.argv) > 4 else None)
