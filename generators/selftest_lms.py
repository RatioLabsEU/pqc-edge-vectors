"""Checks lms_ref.py against the test cases of RFC 8554 Appendix F and RFC 9858 Appendix A before any generator
uses it.

The test cases are parsed from the texts of the RFCs (https://www.rfc-editor.org/rfc/rfc8554.txt and rfc9858.txt),
not transcribed by hand; the script prints the SHA-256 of each file it read. Checks:

  1. Tables 1 of both RFCs against the formulas of RFC 8554 Appendix B, and the SHA-256/192("abc") example of
     RFC 9858 Section 2.1 (done when lms_ref is imported).
  2. RFC 8554 Test Case 1 (HSS, L = 2, H5/W8 over H5/W8): the HSS signature verifies; each of its two LMS signatures
     verifies on its own (Algorithm 6); one flipped bit in the signature, the message or the public key makes it fail.
  3. RFC 8554 Test Case 2 (HSS, L = 2, H10/W4 over H5/W8): the same, and with the private data the RFC gives (SEED and
     I of both trees, Appendix A method):
       - the top-level public key is recomputed and must equal the HSS public key of the RFC;
       - the second-level public key is recomputed and must equal pub[1] inside the RFC signature;
       - both LMS signatures are recomputed with the randomizer C taken from the RFC and must be equal byte for byte
         (checks Algorithm 3, the checksum and the authentication path of Appendix D);
       - informational: whether C matches the hash-sigs derivation that lms_ref uses by default.
  4. RFC 9858 A.1 to A.4 (SHA-256/192 H5/W8, SHAKE256/192 H5/W8, SHAKE256/256 H5/W8, SHA-256/192 H20/W4; L = 1):
     the signature verifies and fails with one flipped bit; with the SEED and I of the RFC, the LMS signature is
     recomputed byte for byte (C taken from the RFC) and the public key is recomputed. For A.4 (H20, a million
     leaves) the whole tree is not recomputed in Python: the LM-OTS signature is recomputed byte for byte, and the
     one-time public key of leaf q, recomputed from SEED and climbed with the RFC's path, must give the RFC's T[1].
  5. A sign/verify round trip with fresh keys for every LM-OTS parameter set of the four hash functions, H5 (and H10
     for SHA-256), and HSS with L = 1, 2, 3.

Usage: selftest_lms.py <rfc8554.txt> <rfc9858.txt>     Exit status 0 only if every check passes. Standard library only.
"""
import hashlib
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lms_ref as R

SECTION = re.compile(r"^   Test Case (\d) (Public Key|Message|Signature|Private Key)\s*$")
HEX = re.compile(r"^[0-9a-f]+$")


def parse_appendix_f(text):
    """RFC 8554: {(case, section): [(label, hex), ...]} where continuation lines are merged into the previous field."""
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("Appendix F.  Test Cases") and ". ." not in l)
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("Acknowledgements"))
    out, cur = {}, None
    for line in lines[start:end]:
        m = SECTION.match(line)
        if m:
            cur = out.setdefault((int(m.group(1)), m.group(2)), [])
            continue
        if cur is None or line.startswith("McGrew, et al.") or line.startswith("RFC 8554"):
            continue
        # Data lines: a label in columns 3..13, a blank column 14 and a hex token from column 15.
        if len(line) <= 15 or line[14] != " " or line[:3] != "   ":
            continue
        tok = line[15:].split()[0] if line[15:].split() else ""
        if not HEX.match(tok) or len(tok) % 2:
            continue
        label = line[3:14].strip()
        if label:
            cur.append([label, tok])
        else:
            assert cur, line
            cur[-1][1] += tok
    return {k: [(a, bytes.fromhex(b)) for a, b in v] for k, v in out.items()}


def parse_rfc9858(text):
    """RFC 9858 Appendix A: {"A.n": (title, [(label, bytes), ...])}. The columns are not the same in every case (A.4
    is shifted), so a data line is any line whose last token, after removing a '#' comment or an ASCII '|...|' column,
    is an even-length hex string of at least 8 digits; the tokens before it are the label (none: continuation)."""
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("Appendix A.  Test Cases"))
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("Acknowledgements"))
    out, cur, data = {}, None, False
    for line in lines[start:end]:
        m = re.match(r"^(A\.\d)\.\s+(.*)$", line)
        if m:
            cur = out.setdefault(m.group(1), (m.group(2).strip(), []))[1]
            data = False
            continue
        if cur is None:
            continue
        if line.strip().startswith("---"):
            data = True
            continue
        if not data:
            continue
        body = re.sub(r"\s#.*$", "", line)
        body = re.sub(r"\s\|.*\|\s*$", "", body)
        toks = body.split()
        if not toks or not HEX.match(toks[-1]) or len(toks[-1]) % 2 or len(toks[-1]) < 8:
            continue
        label = " ".join(toks[:-1])
        if label:
            cur.append([label, toks[-1]])
        else:
            assert cur, line
            cur[-1][1] += toks[-1]
    return {k: (t, [(a, bytes.fromhex(b)) for a, b in v]) for k, (t, v) in out.items()}


def joined(fields):
    return b"".join(v for _, v in fields)


FAILS = []


def check(what, ok):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        FAILS.append(what)


def flip(b, pos):
    b = bytearray(b)
    b[pos] ^= 1
    return bytes(b)


def test_case(n, tc):
    pk = joined(tc[(n, "Public Key")])
    msg = joined(tc[(n, "Message")])
    sig = joined(tc[(n, "Signature")])
    print("Test Case %d: public key %d bytes, message %d bytes, signature %d bytes" % (n, len(pk), len(msg), len(sig)))
    check("TC%d: HSS signature verifies (Section 6.3)" % n, R.hss_verify(msg, pk, sig))
    nspk, parts, trailing = R.hss_split(sig)
    check("TC%d: Nspk = 1, L = 2, nothing after the last LMS signature" % n,
          nspk == 1 and R.strTou32(pk[:4]) == 2 and trailing == b"")
    check("TC%d: sig[0] verifies pub[1] under pub[0] (Algorithm 6)" % n, R.lms_verify(parts[1], pk[4:], parts[0]))
    check("TC%d: sig[1] verifies the message under pub[1] (Algorithm 6)" % n, R.lms_verify(msg, parts[1], parts[2]))
    check("TC%d: one bit flipped in the last byte of the signature -> INVALID" % n,
          not R.hss_verify(msg, pk, flip(sig, len(sig) - 1)))
    check("TC%d: one bit flipped in the message -> INVALID" % n, not R.hss_verify(flip(msg, 0), pk, sig))
    check("TC%d: one bit flipped in T[1] of the public key -> INVALID" % n,
          not R.hss_verify(msg, flip(pk, len(pk) - 1), sig))
    return pk, msg, sig, parts


def test_case_2_private(tc, pk, msg, parts):
    priv = tc[(2, "Private Key")]
    labels = [a for a, _ in priv]
    check("TC2: private data has SEED, I, SEED, I", labels == ["SEED", "I", "SEED", "I"])
    seed0, I0, seed1, I1 = (v for _, v in priv)
    lms0, ots0 = R.strTou32(pk[4:8]), R.strTou32(pk[8:12])
    pub1 = parts[1]
    lms1, ots1 = R.strTou32(pub1[0:4]), R.strTou32(pub1[4:8])
    print("TC2: top %s/%s, second %s/%s" % (R.LMS[lms0][0], R.LMOTS[ots0][0], R.LMS[lms1][0], R.LMOTS[ots1][0]))
    t = time.time()
    k0 = R.LmsKey(lms0, ots0, I0, seed0)
    pub0 = k0.pub()
    check("TC2: top-level public key recomputed from SEED and I equals the RFC public key (%.1f s)"
          % (time.time() - t), pub0 == pk[4:])
    k1 = R.LmsKey(lms1, ots1, I1, seed1)
    check("TC2: second-level public key recomputed equals pub[1] in the RFC signature", k1.pub() == pub1)
    for name, key, sig, m in (("sig[0] (top level)", k0, parts[0], pub1), ("sig[1] (message)", k1, parts[2], msg)):
        q = R.strTou32(sig[0:4])
        C = sig[8:40]
        check("TC2: %s recomputed with q = %d and the RFC's C is equal byte for byte" % (name, q),
              key.sign(m, q, C=C) == sig)
        same = key.randomizer(q) == C
        print("info  TC2: %s: C %s the hash-sigs derivation H(I||q||FFFD||FF||SEED)" % (name, "equals" if same
                                                                                        else "does NOT equal"))


def rfc9858_case(name, title, fields):
    labels = [a for a, _ in fields]
    i_lev, i_msg, i_nspk = labels.index("levels"), labels.index("Message"), labels.index("Nspk")
    priv, pkf, msgf, sigf = fields[:i_lev], fields[i_lev:i_msg], fields[i_msg:i_nspk], fields[i_nspk:]
    check("%s: private key fields are SEED and I" % name, [a for a, _ in priv] == ["SEED", "I"])
    seed, I = priv[0][1], priv[1][1]
    pk, msg, sig = joined(pkf), joined(msgf), joined(sigf)
    lt, ot = R.strTou32(pk[4:8]), R.strTou32(pk[8:12])
    print("%s (%s): %s / %s, SEED %d bytes; public key %d bytes, message %d bytes, signature %d bytes"
          % (name, title, R.LMS[lt][0], R.LMOTS[ot][0], len(seed), len(pk), len(msg), len(sig)))
    if R.LMS_HASH[lt] not in title.replace("SHA256", "SHA-256"):
        print("info  %s: the title says %r but the typecodes are %s (%s)" % (name, title, R.LMS[lt][0], R.LMS_HASH[lt]))
    check("%s: HSS signature verifies (RFC 8554 6.3 with RFC 9858 Section 5)" % name, R.hss_verify(msg, pk, sig))
    check("%s: one bit flipped in the last byte of the signature -> INVALID" % name,
          not R.hss_verify(msg, pk, flip(sig, len(sig) - 1)))
    check("%s: one bit flipped in the message -> INVALID" % name, not R.hss_verify(flip(msg, 0), pk, sig))
    check("%s: I in the public key equals the I of the private data" % name, pk[12:28] == I)
    lms_sig = sig[4:]
    q = R.strTou32(lms_sig[0:4])
    n, w, p, ls = R.LMOTS[ot][1:]
    C = lms_sig[8:8 + n]
    m, h = R.LMS[lt][1:]
    if h <= 10:
        key = R.LmsKey(lt, ot, I, seed)
        check("%s: public key recomputed from SEED and I equals the RFC public key" % name, key.pub() == pk[4:])
        check("%s: LMS signature recomputed with q = %d and the RFC's C is equal byte for byte" % (name, q),
              key.sign(msg, q, C=C) == lms_sig)
        same = key.randomizer(q) == C
    else:
        ots_sig = R.lmots_sign(ot, I, q, seed, msg, C=C)
        check("%s: LM-OTS signature (q = %d) recomputed with the RFC's C is equal byte for byte" % (name, q),
              ots_sig == lms_sig[4:8 + n * (p + 1)])
        K = R.lmots_public_K(ot, I, q, seed)
        base = 12 + n * (p + 1)
        path = [lms_sig[base + m * i:base + m * (i + 1)] for i in range(h)]
        check("%s: one-time public key of leaf %d recomputed from SEED, climbed with the RFC's path, gives T[1] (the "
              "full H%d tree is not recomputed)" % (name, q, h),
              R.Verifier().root_from_path(I, q, h, K, path, R.lms_hash(lt)) == pk[28:])
        same = R.randomizer(I, q, seed, R.ots_hash(ot)) == C
    print("info  %s: C %s the hash-sigs derivation H(I||q||FFFD||FF||SEED)" % (name, "equals" if same
                                                                              else "does NOT equal"))


def round_trip():
    lab = b"RatioLabs PQC Field Notes / E9 / selftest / "
    for fam, d in R.FAMILIES.items():
        for w, ots in sorted(d["ots"].items()):
            for h in ((5, 10) if fam == "SHA-256" else (5,)):
                lms = d["lms"][h]
                if h == 10 and w == 8:
                    continue   # H10/W8 takes about 10 s in Python; H10 is covered by W1, W2, W4 and by Test Case 2
                n = R.LMOTS[ots][1]
                I = hashlib.shake_256(lab + b"I %d %d" % (lms, ots)).digest(16)
                seed = hashlib.shake_256(lab + b"SEED %d %d" % (lms, ots)).digest(n)
                k = R.LmsKey(lms, ots, I, seed)
                ok = True
                for q in (0, 2 ** h - 1):
                    s = k.sign(b"abc", q)
                    ok &= R.lms_verify(b"abc", k.pub(), s) and R.hss_verify(b"abc", R.u32str(1) + k.pub(),
                                                                             R.u32str(0) + s)
                    ok &= not R.lms_verify(b"abd", k.pub(), s)
                check("round trip %s / %s, q = 0 and 2^h - 1" % (R.LMS[lms][0], R.LMOTS[ots][0]), ok)
    for L in (1, 2, 3):
        levels = []
        for i in range(L):
            I = hashlib.shake_256(lab + b"HSS I %d %d" % (L, i)).digest(16)
            seed = hashlib.shake_256(lab + b"HSS SEED %d %d" % (L, i)).digest(32)
            levels.append(R.LmsKey(5, (4, 3, 2)[i], I, seed))
        k = R.HssKey(levels)
        s = k.sign(b"", [1] * L)
        check("round trip HSS L = %d (empty message)" % L,
              R.hss_verify(b"", k.pub(), s) and not R.hss_verify(b"\x00", k.pub(), s))


def main(path8554, path9858):
    raw = open(path8554, "rb").read()
    print("RFC 8554 text: %s, %d bytes, SHA-256 %s" % (path8554, len(raw), hashlib.sha256(raw).hexdigest()))
    tc = parse_appendix_f(raw.decode("utf-8"))
    print("Sections found:", ", ".join("%d %s" % k for k in sorted(tc)))
    test_case(1, tc)
    pk2, msg2, _, parts2 = test_case(2, tc)
    test_case_2_private(tc, pk2, msg2, parts2)
    raw = open(path9858, "rb").read()
    print("RFC 9858 text: %s, %d bytes, SHA-256 %s" % (path9858, len(raw), hashlib.sha256(raw).hexdigest()))
    cases = parse_rfc9858(raw.decode("utf-8-sig"))
    print("Cases found:", ", ".join("%s (%s)" % (k, cases[k][0]) for k in sorted(cases)))
    check("RFC 9858: four test cases found", sorted(cases) == ["A.1", "A.2", "A.3", "A.4"])
    for k in sorted(cases):
        rfc9858_case(k, *cases[k])
    round_trip()
    print()
    print("SELFTEST %s: %d failure(s)" % ("PASSED" if not FAILS else "FAILED", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
