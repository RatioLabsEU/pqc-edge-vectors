"""Family E13: ML-DSA verification where a coefficient of w' = A z - c t1 2^d is exactly on an edge of Decompose.

Decompose (FIPS 204, Algorithm 36) splits r into r1 * 2*gamma2 + r0 with r0 in (-gamma2, gamma2], and has one special
case: when r - r0 = q - 1 it gives r1 = 0 and r0 - 1. Implementations replace the division by a multiplication by a
constant and a shift. A wrong constant or a wrong comparison shows only at the edges:

  top of interval k      r = k * 2*gamma2 + gamma2          r0 = +gamma2, the largest; r1 = k
  bottom of interval k   r = (k - 1) * 2*gamma2 + gamma2 + 1   r0 = -gamma2 + 1, the smallest; r1 = k   (k >= 1)
  first value that wraps r = q - gamma2                      r1 = 0, r0 = -gamma2
  last value             r = q - 1                           r1 = 0, r0 = -1
  zero                   r = 0                               r1 = 0, r0 = 0

Each of these is a single value among q = 8380417. In a signature made by Algorithm 7 a given coefficient of w' takes
a given value about once in q, so no collection of honestly made signatures is sure to contain them.

Here the signer holds the private key and follows Algorithm 7 except that it does not restart when the low bits or
c*t0 are large (the verifier cannot tell): y fixed by a counter, w = A y, W = HighBits(w), c~ = H(mu || w1Encode(W)),
z = y + c s1, w' = w - c s2 + c t0, and a hint wherever HighBits(w') differs from W. A counter is kept when some
coefficient of w' is exactly on an edge and the whole signature verifies by Algorithm 8. Every vector is VALID, for an
ordinary public key made by ML-DSA.KeyGen_internal. A verifier that rounds wrongly at that edge computes another w1
and rejects it.

Two steps, so that the vector files can be rebuilt quickly and to the byte:
  gen_e13_mldsa_decompose.py search <ML-DSA-44|65|87> <first counter> <how many> [processes]
        looks for counters and adds what it finds to e13_hits.json, next to this script
  gen_e13_mldsa_decompose.py generate <output directory>
        rebuilds each signature from (counter, polynomial, coefficient) in e13_hits.json and checks it

Deterministic: every byte derives from SHAKE-256 of a fixed label. Standard library only.
"""
import hashlib
import json
import multiprocessing
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mldsa_ref as R
from gen_e7_hashmldsa import spki

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E13 / "
HITS = os.path.join(HERE, "e13_hits.json")
Q = R.Q
NAMES = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


class Maker:
    def __init__(self, name):
        self.s = s = R.MLDSA(name)
        self.name = name
        self.seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(32)
        self.pk, self.sk = s.keygen_internal(self.seed)
        rho, _key, tr, s1, s2, t0 = s.sk_decode(self.sk)
        self.s1h, self.s2h, self.t0h = [R.ntt(p) for p in s1], [R.ntt(p) for p in s2], [R.ntt(p) for p in t0]
        self.a_hat = R.expand_a(rho, s.k, s.l)
        self.msg = (LABEL + name + " / message").encode()
        self.mu = R.H(tr + bytes([0, 0]) + self.msg, 64)
        self.m = (Q - 1) // (2 * s.gamma2)

    def cell(self, r):
        """Name of the edge r is on, or None."""
        g = self.s.gamma2
        if r == 0:
            return "zero"
        if r == Q - 1:
            return "last"
        if r == Q - g:
            return "wrap"
        r1, r0 = R.decompose(r, g)
        if r0 == g:
            return "top%d" % r1
        if r0 == -g + 1 and r1 >= 1:
            return "bottom%d" % r1
        return None

    def cells(self):
        return (["top%d" % k for k in range(self.m)] + ["bottom%d" % k for k in range(1, self.m)]
                + ["wrap", "last", "zero"])

    def build(self, counter):
        """(signature, w', hints) for this counter, or None if it does not verify by Algorithm 8."""
        s = self.s
        rhopp = hashlib.shake_256(("%s%s / y / %d" % (LABEL, self.name, counter)).encode()).digest(64)
        y = R.expand_mask(rhopp, 0, s.l, s.gamma1)
        w = [R.intt(p) for p in R.mat_vec(self.a_hat, [R.ntt(p) for p in y])]
        big = [[R.high_bits(c, s.gamma2) for c in p] for p in w]
        ctilde = R.H(self.mu + s.w1_encode(big), s.lam // 4)
        ch = R.ntt(R.sample_in_ball(ctilde, s.tau))
        z = [R.padd(a, R.intt(R.pmul(ch, b))) for a, b in zip(y, self.s1h)]
        if R.inf_norm(z) >= s.gamma1 - s.beta:
            return None
        wp = [[x % Q for x in R.padd(R.psub(a, R.intt(R.pmul(ch, b))), R.intt(R.pmul(ch, t)))]
              for a, b, t in zip(w, self.s2h, self.t0h)]                     # w - c s2 + c t0 = A z - c t1 2^d
        h = [[int(R.high_bits(a, s.gamma2) != b) for a, b in zip(pa, pb)] for pa, pb in zip(wp, big)]
        if sum(sum(q) for q in h) > s.omega:
            return None
        if [[R.use_hint(hb, a, s.gamma2) for hb, a in zip(ph, pa)] for ph, pa in zip(h, wp)] != big:
            return None                                                      # some coefficient cannot be hinted
        return s.sig_encode(ctilde, z, h), wp, h

    def hits(self, counter):
        """[(cell, hint bit, polynomial, coefficient)] of this counter."""
        b = self.build(counter)
        if b is None:
            return []
        _sig, wp, h = b
        out = []
        for p, poly in enumerate(wp):
            for j, r in enumerate(poly):
                c = self.cell(r)
                if c is not None:
                    out.append((c, h[p][j], p, j))
        return out


_M = {}


def _one(arg):
    name, counter = arg
    mk = _M.get(name) or _M.setdefault(name, Maker(name))
    return counter, mk.hits(counter)


def load():
    if os.path.exists(HITS):
        with open(HITS, encoding="utf-8") as f:
            return json.load(f)
    return {}


def search(name, first, count, procs):
    data = load()
    found = {(c, hb): rest for c, hb, *rest in data.get(name, [])}
    mk = Maker(name)
    with multiprocessing.Pool(procs) as pool:
        for counter, hits in pool.imap(_one, [(name, n) for n in range(first, first + count)], chunksize=64):
            for c, hb, p, j in hits:
                if (c, hb) not in found:
                    found[(c, hb)] = [counter, p, j]
                    print(name, c, "hint", hb, "counter", counter, "polynomial", p, "coefficient", j, flush=True)
    data[name] = sorted([[c, hb] + rest for (c, hb), rest in found.items()], key=lambda e: (e[2], e[0], e[1]))
    with open(HITS, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    have = {c for c, _hb in found}
    missing = [c for c in mk.cells() if c not in have]
    print("END", name, "counters", first, "to", first + count - 1, "| edges with a vector:", len(have), "of",
          len(mk.cells()), "| missing:", " ".join(missing) or "none", flush=True)


def describe(mk, cell, r):
    g, m = mk.s.gamma2, mk.m
    r1, r0 = R.decompose(r, g)
    if cell == "zero":
        return "w' = 0", ["DecomposeEdge"]
    if cell == "last":
        return "w' = q - 1 = %d, the last value: Decompose gives r1 = 0, r0 = -1 (the special case r - r0 = q - 1)" % r, \
            ["DecomposeEdge", "DecomposeWrap"]
    if cell == "wrap":
        return ("w' = q - gamma2 = %d, the first value of the special case r - r0 = q - 1: Decompose gives r1 = 0,"
                " r0 = -gamma2" % r), ["DecomposeEdge", "DecomposeWrap"]
    if cell.startswith("top"):
        extra = "; the next value is the first of the special case" if r1 == m - 1 else ""
        return ("w' = %d * 2*gamma2 + gamma2 = %d, the top of interval %d: Decompose gives r1 = %d, r0 = +gamma2%s"
                % (r1, r, r1, r1, extra)), ["DecomposeEdge"]
    return ("w' = %d * 2*gamma2 + gamma2 + 1 = %d, the bottom of interval %d: Decompose gives r1 = %d,"
            " r0 = -gamma2 + 1" % (r1 - 1, r, r1, r1)), ["DecomposeEdge"]


def document(name, entries):
    mk = Maker(name)
    s = mk.s
    order = {c: n for n, c in enumerate(mk.cells())}
    tests = []
    for cell, hb, counter, p, j in sorted(entries, key=lambda e: (order[e[0]], e[1])):
        b = mk.build(counter)
        assert b is not None, (name, counter)
        sig, wp, h = b
        r = wp[p][j]
        assert mk.cell(r) == cell and h[p][j] == hb, (name, cell, counter)
        assert s.verify(mk.pk, mk.msg, sig), (name, cell, counter)
        text, flags = describe(mk, cell, r)
        tests.append({"comment": "%s at coefficient %d of polynomial %d, hint %d there (UseHint gives %d)"
                                 % (text, j, p, hb, R.use_hint(hb, r, s.gamma2)),
                      "msg": mk.msg.hex(), "ctx": "", "sig": sig.hex(), "result": "valid",
                      "flags": ["ValidSignature"] + flags})
    for i, t in enumerate(tests, 1):
        t["tcId"] = i
    tests = [{k: t[k] for k in ("tcId", "comment", "msg", "ctx", "sig", "result", "flags")} for t in tests]
    have = {e[0] for e in entries}
    missing = [c for c in mk.cells() if c not in have]
    return {
        "algorithm": name,
        "header": [
            "ML-DSA verification where one coefficient of w' = A z - c t1 2^d (FIPS 204, Algorithm 8, line 10) is"
            " exactly on an edge of Decompose (Algorithm 36): the top or the bottom of an interval of 2*gamma2, the"
            " first and the last value of the special case r - r0 = q - 1, and zero.",
            "Every signature is valid. The signer held the private key and did not restart on large low bits, which"
            " the verifier cannot tell. A verifier that rounds wrongly at the edge rejects the signature.",
            "Edges of this parameter set: %d. With a vector here: %d.%s"
            % (len(mk.cells()), len(have), (" Without one: " + ", ".join(missing) + ".") if missing else ""),
        ],
        "notes": {
            "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
            "DecomposeEdge": {"bugType": "EDGE_CASE",
                              "description": "A coefficient of w' is exactly on an edge of Decompose. UseHint must"
                                             " use the r1 and r0 of Algorithm 36 there."},
            "DecomposeWrap": {"bugType": "EDGE_CASE",
                              "description": "The coefficient is in the special case of Algorithm 36, line 4:"
                                             " r - r0 = q - 1, where r1 is 0 and r0 is decreased by one."},
        },
        "numberOfTests": len(tests),
        "schema": "mldsa_verify_schema.json",
        "testGroups": [{"type": "MlDsaVerify", "publicKey": mk.pk.hex(), "publicKeyDer": spki(name, mk.pk).hex(),
                        "source": SOURCE, "tests": tests}],
    }


def generate(out):
    os.makedirs(out, exist_ok=True)
    data = load()
    for name in NAMES:
        if not data.get(name):
            continue
        doc = document(name, data[name])
        fname = "mldsa_%s_verify_decompose_test.json" % name.split("-")[-1]
        text = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print(fname, doc["numberOfTests"], "tests", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    if sys.argv[1] == "search":
        search(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]) if len(sys.argv) > 5 else 8)
    elif sys.argv[1] == "generate":
        generate(sys.argv[2])
    else:
        sys.exit(__doc__)
