"""ML-DSA signatures whose verification meets UseHint with h = 1 and r0 = 0 (FIPS 204, Algorithm 40, line 4).

In verification, w' = A z - c t1 2^d, and UseHint(1, r) must give r1 - 1 when r0 <= 0. The case r0 = 0 is the centre
of an interval of HighBits, not its edge: an honest signer only sets a hint where c*t0 carries a coefficient over an
edge, and it refuses to sign when a coefficient of c*t0 reaches gamma2. So no honest signature ever asks for
UseHint(1, r) with r0 = 0, and a verifier that is wrong there passes every honestly made signature.

The verifier does not see how the signature was made. It only checks the norm of z, the number of hints, and that
c~ = H(mu || w1Encode(UseHint(h, w'))). So a signer that holds the private key can commit to a vector W of its own
choice instead of HighBits(w):

    y fixed, w = A y, W = HighBits(w) except at one coefficient (p, j), where W = HighBits(w) + shift
    c~ = H(mu || w1Encode(W)), c = SampleInBall(c~), z = y + c s1, w' = w - c s2 + c t0

and try coefficients and values of y until w'[p][j] is an exact multiple of 2*gamma2 (r0 = 0) with the same HighBits
as w[p][j], which happens about once in 2*gamma2 tries. Then, with the hint of (p, j) set to 1:

  kind "down" (shift = -1): W[p][j] = r1 - 1, what UseHint(1, r) gives. The signature is VALID by Algorithm 8.
  kind "up"   (shift = +1): W[p][j] = r1 + 1. INVALID; accepted by a verifier that adds 1 when r0 = 0.
  kind "stay" (shift =  0): W[p][j] = r1.     INVALID; accepted by a verifier that returns r1 when h = 1, r0 = 0.

The rest of the signature is as in Algorithm 7: norm of z, hints wherever HighBits(w') differs from W, at most omega.

The key is the one of family E10. The generator gen_e7_hashmldsa.py has the (counter, p, j) found here written in it
and rebuilds each signature with forge(); this script is how they were found.

Usage: find_usehint_r0.py <ML-DSA-44|ML-DSA-65|ML-DSA-87> <down|up|stay> <first counter> <how many> [processes]
       Stops at the end of the block of counters; prints every hit. Standard library only.
"""
import hashlib
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as R

LABEL = "RatioLabs PQC Field Notes / E7 / "
SHIFT = {"down": -1, "up": 1, "stay": 0}
Q = R.Q


def message(name, kind):
    return ("%s%s / use_hint(1, r) with r0 = 0 / %s" % (LABEL, name, kind)).encode()


class Forger:
    def __init__(self, name, kind):
        self.s = s = R.MLDSA(name)
        self.name, self.kind, self.shift = name, kind, SHIFT[kind]
        seed = hashlib.shake_256((LABEL + name + " / key seed").encode()).digest(32)
        self.pk, self.sk = s.keygen_internal(seed)
        rho, _key, tr, s1, s2, t0 = s.sk_decode(self.sk)
        self.s1h, self.s2h, self.t0h = [R.ntt(p) for p in s1], [R.ntt(p) for p in s2], [R.ntt(p) for p in t0]
        self.delta = [[R.centered((a - b) % Q) for a, b in zip(pa, pb)] for pa, pb in zip(s2, t0)]   # s2 - t0
        self.a_hat = R.expand_a(rho, s.k, s.l)
        self.msg = message(name, kind)
        self.mu = R.H(tr + bytes([0, 0]) + self.msg, 64)
        self.m = (Q - 1) // (2 * s.gamma2)

    def commitment(self, counter):
        s = self.s
        rhopp = hashlib.shake_256(("%s%s / use_hint y / %s / %d" % (LABEL, self.name, self.kind, counter)).encode()
                                  ).digest(64)
        y = R.expand_mask(rhopp, 0, s.l, s.gamma1)
        w = [R.intt(p) for p in R.mat_vec(self.a_hat, [R.ntt(p) for p in y])]
        return y, w, [[R.high_bits(c, s.gamma2) for c in p] for p in w]

    def challenge(self, enc, w0, p, j):
        """c~ and c for W = W0 with coefficient (p, j) shifted. enc: W0 encoded polynomial by polynomial."""
        s = self.s
        poly = w0[p][:]
        poly[j] = (poly[j] + self.shift) % self.m
        ctilde = R.H(self.mu + b"".join(enc[:p]) + s.w1_encode([poly]) + b"".join(enc[p + 1:]), s.lam // 4)
        return ctilde, R.sample_in_ball(ctilde, s.tau)

    def hits(self, counter):
        """Coefficients (p, j) of this counter for which w'[p][j] has r0 = 0 and the HighBits of w[p][j]."""
        s = self.s
        y, w, w0 = self.commitment(counter)
        enc = [s.w1_encode([p]) for p in w0]
        assert b"".join(enc) == s.w1_encode(w0)
        out = []
        for p in range(s.k):
            d = self.delta[p]
            for j in range(256):
                _ct, c = self.challenge(enc, w0, p, j)
                acc = 0                                        # coefficient j of c * delta, negacyclic
                for i, ci in enumerate(c):
                    if ci:
                        ci = R.centered(ci)
                        acc += ci * d[j - i] if i <= j else -ci * d[256 + j - i]
                r1, r0 = R.decompose(w[p][j] - acc, s.gamma2)
                if r0 == 0 and r1 == w0[p][j]:
                    out.append((p, j))
        return out

    def forge(self, counter, p, j):
        """The whole signature for (counter, p, j), or None if it does not meet the rest of the conditions."""
        s = self.s
        y, w, w0 = self.commitment(counter)
        enc = [s.w1_encode([q]) for q in w0]
        ctilde, c = self.challenge(enc, w0, p, j)
        ch = R.ntt(c)
        z = [R.padd(a, R.intt(R.pmul(ch, b))) for a, b in zip(y, self.s1h)]
        if R.inf_norm(z) >= s.gamma1 - s.beta:
            return None
        wp = [R.padd(R.psub(a, R.intt(R.pmul(ch, b))), R.intt(R.pmul(ch, t)))
              for a, b, t in zip(w, self.s2h, self.t0h)]                     # w - c s2 + c t0 = A z - c t1 2^d
        big = [q[:] for q in w0]
        big[p][j] = (big[p][j] + self.shift) % self.m
        if R.decompose(wp[p][j], s.gamma2) != (w0[p][j], 0):
            return None
        h = [[int(R.high_bits(a, s.gamma2) != b) for a, b in zip(pa, pb)] for pa, pb in zip(wp, big)]
        h[p][j] = 1
        if sum(sum(q) for q in h) > s.omega:
            return None
        got = [[R.use_hint(hb, a, s.gamma2) for hb, a in zip(ph, pa)] for ph, pa in zip(h, wp)]
        wanted = [q[:] for q in big]
        wanted[p][j] = (w0[p][j] - 1) % self.m                               # what UseHint(1, r) gives at r0 = 0
        if got != wanted:
            return None                                                      # some other coefficient cannot be hinted
        sig = s.sig_encode(ctilde, z, h)
        assert s.verify(self.pk, self.msg, sig) == (self.kind == "down"), (self.name, self.kind, counter)
        return sig


_F = {}


def one(arg):
    name, kind, counter = arg
    f = _F.get((name, kind)) or _F.setdefault((name, kind), Forger(name, kind))
    return counter, [(p, j, f.forge(counter, p, j) is not None) for p, j in f.hits(counter)]


def main(name, kind, first, count, procs):
    with multiprocessing.Pool(procs) as pool:
        for counter, found in pool.imap(one, [(name, kind, n) for n in range(first, first + count)], chunksize=2):
            for p, j, whole in found:
                print(name, kind, "counter", counter, "polynomial", p, "coefficient", j,
                      "SIGNATURE" if whole else "r0 = 0 only", flush=True)
    print("SEARCH_DONE", name, kind, first, count, flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]) if len(sys.argv) > 5 else 8)
