# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Self-test of the blind mutants of ML-KEM and of ML-DSA verification.

Usage:  python selftest.py        (Python 3.12, standard library only)

The 48 variants (blind_mlkem.py and blind_mldsa.py) were written from the reference implementations and the
standards alone, with no access to any test vector. This script:
1. Checks that, with o = {}, blind_mlkem and blind_mldsa match the references mlkem_ref and mldsa_ref (in
   ../../generators/) on honest cases of the three parameter sets of each algorithm, and also on some bad inputs made
   here (for the input checks).
2. Gives every mutant the same honest inputs and writes a table: how many it gets right and whether it survives.
3. Looks for a witness for every mutant (witnesses.py): an input on which the mutant and the clean version differ,
   to know that no mutant is equivalent to the standard.
The output is also written to selftest.txt, next to this file.

The messages, contexts and labels hashed with _b() are inputs: selftest.txt is the output for the ones written here.
"""
import hashlib
import importlib.util
import os
import sys
import time

sys.dont_write_bytecode = True  # leave no __pycache__ in generators/ or here

HERE = os.path.dirname(os.path.abspath(__file__))
GENERATORS = os.path.normpath(os.path.join(HERE, "..", "..", "generators"))

N_KEM = 12          # honest ML-KEM cases per parameter set (each one: keygen, encaps and decaps)
N_KEYS_DSA = 2    # keys per ML-DSA parameter set
SIGNATURES = [          # (message, context) per key; signed with mldsa_ref, with randomness
    (b"ordinary test message", b""),
    (b"", b"context"),
    (b"another somewhat longer message for the second signature " * 3, b"application:signature-v1"),
]


def _load(name, path):
    """Loads a module from its exact path (without adding directories to sys.path)."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rk = _load("mlkem_ref", os.path.join(GENERATORS, "mlkem_ref.py"))
rd = _load("mldsa_ref", os.path.join(GENERATORS, "mldsa_ref.py"))
ck = _load("blind_mlkem", os.path.join(HERE, "blind_mlkem.py"))
cd = _load("blind_mldsa", os.path.join(HERE, "blind_mldsa.py"))
tg = _load("witnesses", os.path.join(HERE, "witnesses.py"))

LINES = []


def emit(text=""):
    LINES.append(text)
    print(text, flush=True)


def _b(label, n):
    return hashlib.shake_256(label.encode()).digest(n)


def _status(correct, total):
    if correct == total:
        return "survives"
    if correct >= 0.9 * total:
        return "survives*"
    return "trivial"


# =================================================================================================================
# Honest cases
# =================================================================================================================
def cases_mlkem():
    cases = []
    for ps in ck.PARAMS:
        for i in range(N_KEM):
            d = _b("kem-d-%s-%d" % (ps, i), 32)
            z = _b("kem-z-%s-%d" % (ps, i), 32)
            m = _b("kem-m-%s-%d" % (ps, i), 32)
            ek, dk = rk.keygen_internal(ps, d, z)
            K, c = rk.encaps_internal(ps, ek, m)
            assert rk.decaps_internal(ps, dk, c) == K
            cases.append((ps, d, z, m, ek, dk, K, c))
    return cases


def cases_mldsa():
    cases = []
    for ps in cd.PARAMS:
        M = rd.MLDSA(ps)
        for i in range(N_KEYS_DSA):
            pk, sk = M.keygen_internal(_b("dsa-xi-%s-%d" % (ps, i), 32))
            for j, (msg, ctx) in enumerate(SIGNATURES):
                sig = M.sign(sk, msg, ctx, _b("dsa-rnd-%s-%d-%d" % (ps, i, j), 32))
                assert M.verify(pk, msg, sig, ctx)
                cases.append((ps, pk, msg, ctx, sig))
    return cases


def honest_mlkem(cases, o):
    correct = 0
    for ps, d, z, m, ek, dk, K, c in cases:
        correct += ck.keygen(ps, d, z, o) == (ek, dk)
        correct += ck.encaps(ps, ek, m, o) == (K, c)
        correct += ck.decaps(ps, dk, c, o) == K
    return correct, 3 * len(cases)


def honest_mldsa(cases, o):
    correct = sum(cd.verify(ps, pk, msg, ctx, sig, o) is True for ps, pk, msg, ctx, sig in cases)
    return correct, len(cases)


# =================================================================================================================
# Bad inputs made here, only to compare the clean version with the reference
# =================================================================================================================
def bad_mlkem(cases):
    """Returns (matching, total) comparing the clean version with the reference plus its checks."""
    matching = total = 0

    def ref_enc(ps, ek, m):
        if len(m) != 32 or not rk.check_ek(ps, ek):
            return None
        return rk.encaps_internal(ps, ek, m)

    def ref_dec(ps, dk, c):
        p = rk.PARAMS[ps]
        if len(c) != 32 * (p["du"] * p["k"] + p["dv"]) or not rk.check_dk(ps, dk):
            return None
        return rk.decaps_internal(ps, dk, c)

    def with_coef(data, poly, j, value):
        b = bytearray(data)
        chunk = bytearray(b[384 * poly:384 * (poly + 1)])
        rk.set_coeff(chunk, j, value)
        b[384 * poly:384 * (poly + 1)] = chunk
        return bytes(b)

    def flip(data, i, bit=0):
        b = bytearray(data)
        b[i] ^= 1 << bit
        return bytes(b)

    seen = set()
    for ps, d, z, m, ek, dk, K, c in cases:
        if ps in seen:
            continue
        seen.add(ps)
        k = rk.PARAMS[ps]["k"]
        encs = [ek + b"\x00", ek[:-1], b"", with_coef(ek, 0, 0, rk.Q), with_coef(ek, k - 1, 255, 4095),
                with_coef(ek, k - 1, 128, rk.Q - 1), with_coef(ek, 0, 1, 0), with_coef(ek, 1, 77, rk.Q + 1)]
        for e in encs:
            total += 1
            matching += ck.encaps(ps, e, m, {}) == ref_enc(ps, e, m)
        total += 1
        matching += ck.encaps(ps, ek, m[:31], {}) is None
        j = next(j for j in range(256) if rk.get_coeff(dk[:384], j) < 4096 - rk.Q)
        dks = [dk + b"\x00", dk[:-1], flip(dk, 768 * k + 40), flip(dk, 768 * k + 70),
               with_coef(dk, 0, j, rk.get_coeff(dk[:384], j) + rk.Q), flip(dk, 5)]
        for dd in dks:
            total += 1
            matching += ck.decaps(ps, dd, c, {}) == ref_dec(ps, dd, c)
        cs = [c + b"\x00", c[:-1], _b("c-random-" + ps, len(c)), bytes(len(c))]
        cs += [flip(c, i, bit) for i in (0, 100, len(c) - 1) for bit in (0, 7)]
        for cc in cs:
            total += 1
            matching += ck.decaps(ps, dk, cc, {}) == ref_dec(ps, dk, cc)
    return matching, total


def bad_mldsa(cases):
    matching = total = 0
    for ps, pk, msg, ctx, sig in cases:
        M = rd.MLDSA(ps)
        lc = M.lam // 4
        trials = [
            (pk, msg + b"!", ctx, sig),
            (pk, msg, ctx + b"x", sig),
            (pk, msg, b"C" * 256, sig),
            (pk, msg, ctx, sig + b"\x00"),
            (pk, msg, ctx, sig[:-1]),
            (pk + b"\x00", msg, ctx, sig),
            (pk[:40] + bytes([pk[40] ^ 4]) + pk[41:], msg, ctx, sig),
            (pk, msg, ctx, bytes([sig[0] ^ 1]) + sig[1:]),
            (pk, msg, ctx, sig[:lc + 7] + bytes([sig[lc + 7] ^ 0x80]) + sig[lc + 8:]),
            (pk, msg, ctx, sig[:-1] + bytes([(sig[-1] + 1) & 0xFF])),
            (pk, msg, ctx, sig[:-2] + bytes([(sig[-2] + 1) & 0xFF]) + sig[-1:]),
        ]
        for p, mm, cc, ss in trials:
            total += 1
            matching += cd.verify(ps, p, mm, cc, ss, {}) == M.verify(p, mm, ss, cc)
    return matching, total


# =================================================================================================================
def table(title, mutants, func, cases, witnesses):
    emit(title)
    width = max(len(n) for n, _, _ in mutants)
    emit("  %-*s  %-9s  %-10s  %s" % (width, "mutant", "honest", "status", "witness"))
    emit("  " + "-" * (width + 40))
    survive = with_witness = 0
    for name, _desc, options in mutants:
        correct, total = func(cases, options)
        status = _status(correct, total)
        survive += status != "trivial"
        ok, note = witnesses.get(name, (False, "no witness"))
        with_witness += ok
        emit("  %-*s  %4d/%-4d  %-10s  %s" % (width, name, correct, total, status, ("yes (%s)" % note) if ok else
                                              ("NO (%s)" % note)))
    emit()
    return survive, with_witness


def main():
    t0 = time.time()
    emit("Self-test of the blind mutants (ML-KEM and ML-DSA verification)")
    emit("=" * 72)

    # 1. Clean version against the references
    ckem = cases_mlkem()
    cdsa = cases_mldsa()
    bk, tk = honest_mlkem(ckem, {})
    bd, td = honest_mldsa(cdsa, {})
    mk, tmk = bad_mlkem(ckem)
    md, tmd = bad_mldsa(cdsa)
    emit("1. Clean version (o = {}) against mlkem_ref and mldsa_ref")
    emit("   ML-KEM honest cases (keygen, encaps, decaps; %d cases per parameter set): %d/%d" % (N_KEM, bk, tk))
    emit("   ML-KEM bad inputs made here (checks of 7.2 and 7.3, implicit rejection): %d/%d" % (mk, tmk))
    emit("   ML-DSA honest signatures (%d per parameter set, with and without context): %d/%d" % (len(cdsa) // 3, bd, td))
    emit("   ML-DSA bad inputs made here (message, context, lengths, changed bytes): %d/%d" % (md, tmd))
    clean_ok = bk == tk and mk == tmk and bd == td and md == tmd
    emit("   -> %s" % ("the clean version matches the reference everywhere" if clean_ok else
                       "WARNING: the clean version does NOT match the reference"))
    emit()

    # 2 and 3. Mutants with honest inputs, and witnesses
    wit_k = tg.witnesses_mlkem(rk, ck)
    wit_d = tg.witnesses_mldsa(rd, cd)
    sk, tk2 = table("2. ML-KEM mutants (%d) with the honest inputs" % len(ck.MUTANTS), ck.MUTANTS,
                    honest_mlkem, ckem, wit_k)
    sd, td2 = table("3. ML-DSA verification mutants (%d) with the honest signatures" % len(cd.MUTANTS),
                    cd.MUTANTS, honest_mldsa, cdsa, wit_d)
    emit("Legend: \"survives\" = gets every honest input right; \"survives*\" = fails some honest input (less than 10 %);")
    emit("\"trivial\" = fails more than 10 % of the honest inputs. \"witness\" = input made in witnesses.py on which the")
    emit("mutant and the clean version differ (there the clean version matches the reference).")
    emit()
    emit("SUMMARY: clean=%s; ML-KEM %d/%d survive, %d/%d with a witness; ML-DSA %d/%d survive, %d/%d with a "
        "witness; %.0f s" % ("ok" if clean_ok else "FAILS", sk, len(ck.MUTANTS), tk2, len(ck.MUTANTS), sd,
                             len(cd.MUTANTS), td2, len(cd.MUTANTS), time.time() - t0))
    with open(os.path.join(HERE, "selftest.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(LINES) + "\n")


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    main()
