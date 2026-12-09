"""Family E4: ML-DSA verification, boundary values placed by vector lane.

Expected results from FIPS 204, Algorithm 8 (ML-DSA.Verify_internal), line 13: a signature is valid only if
||z||_inf < gamma1 - beta, and Algorithm 40 (UseHint).

What is here and what is not in the public Wycheproof vectors (which violate the norm at ten random positions per
polynomial and put the exact bound only at the first and last coefficient of the first polynomial):

  Group 1. One coefficient of z EXACTLY at the bound, +(gamma1 - beta) or -(gamma1 - beta), at every position of the
           first and of the last 16 coefficients of the first and of the last polynomial of z. That is every lane
           of a 4, 8 or 16 lane register, at the start and at the tail of the loop. Everything else in the signature
           is consistent: the same signature would verify if that one coefficient were not checked. Invalid.
  Group 2. The same positions with the coefficient one step inside, +-(gamma1 - beta - 1). Valid.
  Group 3. Ordinary deterministic signatures chosen so that UseHint wraps around (r1 goes from m-1 to 0, or from 0 to
           m-1) at a coefficient in every lane of a 16 lane register, in both directions. Valid.

How groups 1 and 2 are made. An instrumented signer with the real private key: the mask y comes from SHAKE-256 of a
fixed label, the chosen coefficient of y is set to the target, and the attempt is kept only when c*s1 is 0 at that
position (so z = y there) and the remaining checks of Algorithm 7 pass. No forgery and no special public key.

Deterministic; standard library only. Every vector is checked with the reference verifier before it is written, and
the invalid ones also with a verifier that skips the norm check (it must accept them).
Usage: gen_e4_mldsa_lanes.py <output directory> [parameter set ...]
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as R

SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors", "version": "0.1"}
LABEL = "RatioLabs PQC Field Notes / E4 / "
SPKI_OID = {"ML-DSA-44": 17, "ML-DSA-65": 18, "ML-DSA-87": 19}
INDICES = list(range(16)) + list(range(240, 256))
MSG = b"Hello world"

NOTES = {
    "ValidSignature": {"bugType": "BASIC", "description": "The test vector contains a valid signature."},
    "InfinityNormViolation": {"bugType": "BASIC",
                              "description": "The signature violates an infinity norm condition."},
    "BoundaryCondition": {
        "bugType": "EDGE_CASE",
        "description": "One coefficient of z is exactly at the bound gamma1 - beta (invalid) or one step inside it"
                       " (valid), at a chosen position. The rest of the signature is consistent, so a verifier that"
                       " skips the norm check for that position gives the wrong answer.",
    },
    "UseHintWrapAround": {
        "bugType": "EDGE_CASE",
        "description": "During verification UseHint wraps around modulo m = (q-1)/(2*gamma2) at the positions"
                       " given in the comment.",
    },
}


def spki(name, pk):
    def tlv(tag, body):
        n = len(body)
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | len(nb)]) + nb) + body
    alg = tlv(0x30, bytes.fromhex("06096086480165030403") + bytes([SPKI_OID[name]]))
    return tlv(0x30, alg + tlv(0x03, bytes(1) + pk))


class Maker:
    def __init__(self, name):
        self.name = name
        self.s = s = R.MLDSA(name)
        self.seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(32)
        self.pk, self.sk = s.keygen_internal(self.seed)
        rho, _key, self.tr, s1, s2, t0 = s.sk_decode(self.sk)
        self.s1h, self.s2h, self.t0h = [R.ntt(p) for p in s1], [R.ntt(p) for p in s2], [R.ntt(p) for p in t0]
        self.a_hat = R.expand_a(rho, s.k, s.l)
        _, t1 = s.pk_decode(self.pk)
        self.t1h = [R.ntt([c << R.D for c in p]) for p in t1]
        self.bound = s.gamma1 - s.beta
        self.mu = s.mu(self.tr, bytes([0, 0]) + MSG)
        self.trials = 0

    def place(self, tag, pi, idx, target):
        """Signature of MSG whose z has z[pi][idx] = target and every other coefficient inside the bound."""
        s, g1, g2 = self.s, self.s.gamma1, self.s.gamma2
        epoch = 0
        while True:
            rhopp = R.H((LABEL + self.name + " / " + tag + " / %d" % epoch).encode(), 64)
            epoch += 1
            for kappa in range(0, 60000, s.l):
                self.trials += 1
                y = R.expand_mask(rhopp, kappa, s.l, g1)
                y[pi][idx] = target % R.Q
                w = [R.intt(p) for p in R.mat_vec(self.a_hat, [R.ntt(p) for p in y])]
                w1 = [[R.high_bits(c, g2) for c in p] for p in w]
                ctilde = R.H(self.mu + s.w1_encode(w1), s.lam // 4)
                ch = R.ntt(R.sample_in_ball(ctilde, s.tau))
                if R.intt(R.pmul(ch, self.s1h[pi]))[idx] != 0:
                    continue
                z = [R.padd(a, R.intt(R.pmul(ch, p))) for a, p in zip(y, self.s1h)]
                assert R.centered(z[pi][idx]) == target
                rest = max(abs(R.centered(c)) for i, p in enumerate(z) for j, c in enumerate(p) if (i, j) != (pi, idx))
                if rest >= self.bound:
                    continue
                wcs2 = [R.psub(a, R.intt(R.pmul(ch, p))) for a, p in zip(w, self.s2h)]
                if R.inf_norm([[R.low_bits(c, g2) % R.Q for c in p] for p in wcs2]) >= g2 - s.beta:
                    continue
                ct0 = [R.intt(R.pmul(ch, p)) for p in self.t0h]
                if R.inf_norm(ct0) >= g2:
                    continue
                h = [[R.make_hint((-a) % R.Q, (b + a) % R.Q, g2) for a, b in zip(pa, pb)]
                     for pa, pb in zip(ct0, wcs2)]
                if sum(sum(p) for p in h) > s.omega:
                    continue
                return s.sig_encode(ctilde, z, h)

    def w_approx(self, sig):
        """What the verifier computes before UseHint: (hints, A*z - c*t1*2^d)."""
        s = self.s
        ctilde, z, h = s.sig_decode(sig)
        ch = R.ntt(R.sample_in_ball(ctilde, s.tau))
        az = R.mat_vec(self.a_hat, [R.ntt(p) for p in z])
        return ctilde, z, h, [R.intt(R.psub(a, R.pmul(ch, t))) for a, t in zip(az, self.t1h)]

    def verify_without_norm(self, sig):
        s = self.s
        ctilde, _z, h, w = self.w_approx(sig)
        w1 = [[R.use_hint(hb, c, s.gamma2) for hb, c in zip(hp, p)] for hp, p in zip(h, w)]
        return ctilde == R.H(self.mu + s.w1_encode(w1), s.lam // 4)

    def wraps(self, sig):
        """Positions where UseHint wraps: list of (direction, polynomial, index)."""
        s = self.s
        m = (R.Q - 1) // (2 * s.gamma2)
        _c, _z, h, w = self.w_approx(sig)
        out = []
        for i in range(s.k):
            for j in range(256):
                if h[i][j]:
                    r1, r0 = R.decompose(w[i][j], s.gamma2)
                    if r0 > 0 and r1 == m - 1:
                        out.append(("up", i, j))
                    elif r0 <= 0 and r1 == 0:
                        out.append(("down", i, j))
        return out


def lanes(idx):
    return "lane %d of 4, %d of 8, %d of 16" % (idx % 4, idx % 8, idx % 16)


def build(name):
    mk = Maker(name)
    s = mk.s
    polys = [0, s.l - 1]
    invalid, valid, hints = [], [], []

    for pi in polys:
        for idx in INDICES:
            for sign, word in ((1, "+"), (-1, "-")):
                tag = "invalid z[%d][%d] %s" % (pi, idx, word)
                sig = mk.place(tag, pi, idx, sign * mk.bound)
                assert not s.verify(mk.pk, MSG, sig) and mk.verify_without_norm(sig), tag
                invalid.append({"comment": "z[%d][%d] = %s(gamma1 - beta), exactly at the bound (%s); the rest of the"
                                           " signature is consistent" % (pi, idx, word, lanes(idx)),
                                "msg": MSG.hex(), "sig": sig.hex(), "result": "invalid",
                                "flags": ["InfinityNormViolation", "BoundaryCondition"]})
            sign, word = ((1, "+"), (-1, "-"))[idx % 2]
            tag = "valid z[%d][%d] %s" % (pi, idx, word)
            sig = mk.place(tag, pi, idx, sign * (mk.bound - 1))
            assert s.verify(mk.pk, MSG, sig), tag
            valid.append({"comment": "z[%d][%d] = %s(gamma1 - beta - 1), the largest value allowed (%s)"
                                     % (pi, idx, word, lanes(idx)),
                          "msg": MSG.hex(), "sig": sig.hex(), "result": "valid",
                          "flags": ["ValidSignature", "BoundaryCondition"]})
        print(name, "polynomial", pi, "done;", mk.trials, "attempts so far", file=sys.stderr, flush=True)

    # Group 3: ordinary deterministic signatures (rnd = 0) of numbered messages, kept when they add a new
    # (direction, lane of 16) pair.
    m = (R.Q - 1) // (2 * s.gamma2)
    missing = {(d, ln) for d in ("up", "down") for ln in range(16)}
    n = 0
    while missing and n < 3000:
        msg = ("E4 message %d" % n).encode()
        n += 1
        sig = s.sign(mk.sk, msg)
        # w_approx does not depend on mu, so wraps() can be used for any message
        found = mk.wraps(sig)
        new = {(d, j % 16) for d, _i, j in found} & missing
        if not new:
            continue
        missing -= new
        assert s.verify(mk.pk, msg, sig)
        text = "; ".join("%s at h[%d][%d] (lane %d of 16)"
                         % ("%d -> 0" % (m - 1) if d == "up" else "0 -> %d" % (m - 1), i, j, j % 16)
                         for d, i, j in found)
        hints.append({"comment": "UseHint wraps around: " + text, "msg": msg.hex(), "sig": sig.hex(),
                      "result": "valid", "flags": ["ValidSignature", "UseHintWrapAround"]})
    print(name, "hints:", len(hints), "signatures out of", n, "; missing", sorted(missing), file=sys.stderr, flush=True)

    # Group 4: the polynomials in the middle of z (the first and the last are in groups 1 and 2). A verifier whose
    # comparison is right in the first polynomial and inclusive in the others is the case of C2SP/wycheproof pull
    # request 291. One coefficient at each sign of the exact bound, and one a step inside, per polynomial.
    middle = []
    for pi in range(1, s.l - 1):
        for idx, sign, word in ((100, 1, "+"), (7, -1, "-")):
            tag = "invalid z[%d][%d] %s" % (pi, idx, word)
            sig = mk.place(tag, pi, idx, sign * mk.bound)
            assert not s.verify(mk.pk, MSG, sig) and mk.verify_without_norm(sig), tag
            middle.append({"comment": "z[%d][%d] = %s(gamma1 - beta), exactly at the bound, in a polynomial that is"
                                      " neither the first nor the last (%s)" % (pi, idx, word, lanes(idx)),
                           "msg": MSG.hex(), "sig": sig.hex(), "result": "invalid",
                           "flags": ["InfinityNormViolation", "BoundaryCondition"]})
        tag = "valid z[%d][100] +" % pi
        sig = mk.place(tag, pi, 100, mk.bound - 1)
        assert s.verify(mk.pk, MSG, sig), tag
        middle.append({"comment": "z[%d][100] = +(gamma1 - beta - 1), the largest value allowed, in a polynomial"
                                  " that is neither the first nor the last" % pi,
                       "msg": MSG.hex(), "sig": sig.hex(), "result": "valid",
                       "flags": ["ValidSignature", "BoundaryCondition"]})

    groups = []
    tc = 0
    for tests in (invalid, valid, hints, middle):
        numbered = []
        for t in tests:
            tc += 1
            numbered.append({"tcId": tc, **t})
        groups.append({"type": "MlDsaVerify", "publicKey": mk.pk.hex(), "publicKeyDer": spki(name, mk.pk).hex(),
                       "source": SOURCE, "tests": numbered})
    used = {f for g in groups for t in g["tests"] for f in t["flags"]}
    return {"algorithm": name,
            "header": ["Test vectors of type MlDsaVerify are meant for the verification of ML-DSA signatures.",
                       "Boundary values of z and wrap-arounds of UseHint placed at chosen positions, so that every"
                       " lane of a 4, 8 or 16 lane vector register is exercised at the start and at the tail of a"
                       " polynomial. All groups use the same key."],
            "notes": {k: v for k, v in NOTES.items() if k in used}, "numberOfTests": tc,
            "schema": "mldsa_verify_schema.json", "testGroups": groups}


def main(out, names):
    os.makedirs(out, exist_ok=True)
    for name in names:
        doc = build(name)
        fname = name.lower().replace("-", "_").replace("ml_dsa", "mldsa") + "_verify_lanes_test.json"
        data = json.dumps(doc, indent=2) + "\n"
        with open(os.path.join(out, fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        print(fname, doc["numberOfTests"], "tests", hashlib.sha256(data.encode()).hexdigest(), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or list(R.PARAMS))
