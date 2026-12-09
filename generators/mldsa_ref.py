"""Plain reference of ML-DSA (FIPS 204, 13 August 2024) used only to GENERATE test vectors.

Not constant time, not for production. It follows the numbered algorithms of the standard.
`selftest_mldsa.py` checks it against the public Wycheproof vectors before any generator is allowed to use it.

Python standard library only (hashlib).
"""
import hashlib

Q = 8380417
D = 13
ZETA = 1753

#             k  l  eta tau  beta  gamma1   gamma2          omega lambda
PARAMS = {
    "ML-DSA-44": (4, 4, 2, 39, 78, 1 << 17, (Q - 1) // 88, 80, 128),
    "ML-DSA-65": (6, 5, 4, 49, 196, 1 << 19, (Q - 1) // 32, 55, 192),
    "ML-DSA-87": (8, 7, 2, 60, 120, 1 << 19, (Q - 1) // 32, 75, 256),
}

# Pre-hash functions for HashML-DSA (Section 5.4.1). name -> (last OID byte of 2.16.840.1.101.3.4.2.x, digest
# function, bits of classical strength against collisions). SHA-256, SHA-512 and SHAKE128 (256 bits of output) are
# spelled out in Algorithm 4; the rest are other approved functions. SHAKE-256 is used with 512 bits of output.
PREHASH = {
    "SHA2-256": (0x01, lambda m: hashlib.sha256(m).digest(), 128),
    "SHA2-384": (0x02, lambda m: hashlib.sha384(m).digest(), 192),
    "SHA2-512": (0x03, lambda m: hashlib.sha512(m).digest(), 256),
    "SHA2-224": (0x04, lambda m: hashlib.sha224(m).digest(), 112),
    "SHA2-512/224": (0x05, lambda m: hashlib.new("sha512_224", m).digest(), 112),
    "SHA2-512/256": (0x06, lambda m: hashlib.new("sha512_256", m).digest(), 128),
    "SHA3-224": (0x07, lambda m: hashlib.sha3_224(m).digest(), 112),
    "SHA3-256": (0x08, lambda m: hashlib.sha3_256(m).digest(), 128),
    "SHA3-384": (0x09, lambda m: hashlib.sha3_384(m).digest(), 192),
    "SHA3-512": (0x0A, lambda m: hashlib.sha3_512(m).digest(), 256),
    "SHAKE-128": (0x0B, lambda m: hashlib.shake_128(m).digest(32), 128),
    "SHAKE-256": (0x0C, lambda m: hashlib.shake_256(m).digest(64), 256),
}


def prehash_oid(name):
    """DER encoding of the OID, tag and length included (11 bytes)."""
    return bytes.fromhex("06096086480165030402") + bytes([PREHASH[name][0]])


def prehash_digest(name, msg):
    return PREHASH[name][1](msg)


def H(data, n):
    return hashlib.shake_256(data).digest(n)


def _brv8(x):
    return int("{:08b}".format(x)[::-1], 2)


ZETAS = [pow(ZETA, _brv8(i), Q) for i in range(256)]


def ntt(w):
    """Algorithm 41."""
    w = list(w)
    m, ln = 0, 128
    while ln >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + ln):
                t = z * w[j + ln] % Q
                w[j + ln] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * ln
        ln //= 2
    return w


def intt(w):
    """Algorithm 42."""
    w = list(w)
    m, ln = 256, 1
    while ln < 256:
        start = 0
        while start < 256:
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = (t - w[j + ln]) * z % Q
            start += 2 * ln
        ln *= 2
    return [x * 8347681 % Q for x in w]


def pmul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def padd(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def psub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def centered(x):
    """Representative of x mod q in (-(q-1)/2, (q-1)/2]."""
    x %= Q
    return x - Q if x > (Q - 1) // 2 else x


def inf_norm(vec):
    return max(abs(centered(c)) for p in vec for c in p)


def mod_pm(x, alpha):
    r = x % alpha
    return r - alpha if r > alpha // 2 else r


# --- bit packing (Algorithms 16 to 21) -------------------------------------------------------------------------
def _pack(values, bits):
    acc = 0
    for i, v in enumerate(values):
        acc |= v << (bits * i)
    return acc.to_bytes((bits * len(values) + 7) // 8, "little")


def _unpack(data, bits, count=256):
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (bits * i)) & mask for i in range(count)]


def simple_bit_pack(w, b):
    return _pack(w, b.bit_length())


def bit_pack(w, a, b):
    return _pack([(b - centered(x)) for x in w], (a + b).bit_length())


def simple_bit_unpack(v, b):
    return _unpack(v, b.bit_length())


def bit_unpack(v, a, b):
    return [(b - z) % Q for z in _unpack(v, (a + b).bit_length())]


def hint_bit_pack(h, omega, k):
    y = bytearray(omega + k)
    index = 0
    for i in range(k):
        for j in range(256):
            if h[i][j]:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def hint_bit_unpack(y, omega, k):
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


# --- sampling (Algorithms 29 to 34) ----------------------------------------------------------------------------
def sample_in_ball(ctilde, tau):
    xof = hashlib.shake_256(ctilde).digest(8 + 1024)
    signs = int.from_bytes(xof[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - tau, 256):
        while True:
            j = xof[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (Q - 1) if (signs >> (i + tau - 256)) & 1 else 1
    return c


def rej_ntt_poly(seed):
    data = hashlib.shake_128(seed).digest(3 * 400)
    out, pos = [], 0
    while len(out) < 256:
        if pos + 3 > len(data):
            data = hashlib.shake_128(seed).digest(len(data) * 2)
        z = data[pos] | (data[pos + 1] << 8) | ((data[pos + 2] & 0x7F) << 16)
        pos += 3
        if z < Q:
            out.append(z)
    return out


def rej_bounded_poly(seed, eta):
    data = hashlib.shake_256(seed).digest(600)
    out, pos = [], 0
    while len(out) < 256:
        if pos >= len(data):
            data = hashlib.shake_256(seed).digest(len(data) * 2)
        for b in (data[pos] & 15, data[pos] >> 4):
            if eta == 2 and b < 15:
                out.append((2 - b % 5) % Q)
            elif eta == 4 and b < 9:
                out.append((4 - b) % Q)
        pos += 1
    return out[:256]


def expand_a(rho, k, l):
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def expand_s(rhop, k, l, eta):
    s1 = [rej_bounded_poly(rhop + r.to_bytes(2, "little"), eta) for r in range(l)]
    s2 = [rej_bounded_poly(rhop + (r + l).to_bytes(2, "little"), eta) for r in range(k)]
    return s1, s2


def expand_mask(rhopp, mu, l, gamma1):
    c = 1 + (gamma1 - 1).bit_length()
    return [bit_unpack(H(rhopp + (mu + r).to_bytes(2, "little"), 32 * c), gamma1 - 1, gamma1) for r in range(l)]


# --- rounding (Algorithms 35 to 40) ----------------------------------------------------------------------------
def power2round(r):
    r %= Q
    r0 = mod_pm(r, 1 << D)
    return (r - r0) >> D, r0


def decompose(r, gamma2):
    r %= Q
    r0 = mod_pm(r, 2 * gamma2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * gamma2), r0


def high_bits(r, gamma2):
    return decompose(r, gamma2)[0]


def low_bits(r, gamma2):
    return decompose(r, gamma2)[1]


def make_hint(z, r, gamma2):
    return int(high_bits(r, gamma2) != high_bits(r + z, gamma2))


def use_hint(h, r, gamma2):
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


def mat_vec(a_hat, v_hat):
    out = []
    for row in a_hat:
        acc = [0] * 256
        for a, v in zip(row, v_hat):
            acc = padd(acc, pmul(a, v))
        out.append(acc)
    return out


class MLDSA:
    def __init__(self, name):
        self.name = name
        (self.k, self.l, self.eta, self.tau, self.beta, self.gamma1, self.gamma2, self.omega, self.lam) = PARAMS[name]
        self.zbits = 1 + (self.gamma1 - 1).bit_length()
        self.ebits = (2 * self.eta).bit_length()
        self.pk_bytes = 32 + 320 * self.k
        self.sk_bytes = 32 + 32 + 64 + 32 * ((self.l + self.k) * self.ebits + D * self.k)
        self.sig_bytes = self.lam // 4 + self.l * 32 * self.zbits + self.omega + self.k
        self.w1max = (Q - 1) // (2 * self.gamma2) - 1

    # --- encodings (Algorithms 22 to 28) -----------------------------------------------------------------------
    def pk_decode(self, pk):
        return pk[:32], [simple_bit_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 1023) for i in range(self.k)]

    def sk_decode(self, sk):
        rho, key, tr = sk[:32], sk[32:64], sk[64:128]
        o, n = 128, 32 * self.ebits
        s1 = [bit_unpack(sk[o + n * i:o + n * (i + 1)], self.eta, self.eta) for i in range(self.l)]
        o += n * self.l
        s2 = [bit_unpack(sk[o + n * i:o + n * (i + 1)], self.eta, self.eta) for i in range(self.k)]
        o += n * self.k
        t0 = [bit_unpack(sk[o + 416 * i:o + 416 * (i + 1)], (1 << (D - 1)) - 1, 1 << (D - 1)) for i in range(self.k)]
        return rho, key, tr, s1, s2, t0

    def sig_encode(self, ctilde, z, h):
        return ctilde + b"".join(bit_pack(p, self.gamma1 - 1, self.gamma1) for p in z) + \
            hint_bit_pack(h, self.omega, self.k)

    def sig_decode(self, sig):
        c = self.lam // 4
        n = 32 * self.zbits
        z = [bit_unpack(sig[c + n * i:c + n * (i + 1)], self.gamma1 - 1, self.gamma1) for i in range(self.l)]
        return sig[:c], z, hint_bit_unpack(sig[c + n * self.l:], self.omega, self.k)

    def w1_encode(self, w1):
        return b"".join(simple_bit_pack(p, self.w1max) for p in w1)

    # --- internal functions (Algorithms 6 to 8) ----------------------------------------------------------------
    def keygen_internal(self, xi):
        """Algorithm 6. Returns (pk, sk)."""
        k, l = self.k, self.l
        seed = H(xi + bytes([k, l]), 128)
        rho, rhop, key = seed[:32], seed[32:96], seed[96:]
        a_hat = expand_a(rho, k, l)
        s1, s2 = expand_s(rhop, k, l, self.eta)
        t = [padd(intt(p), s) for p, s in zip(mat_vec(a_hat, [ntt(p) for p in s1]), s2)]
        t1, t0 = [], []
        for p in t:
            pairs = [power2round(c) for c in p]
            t1.append([a for a, _ in pairs])
            t0.append([b % Q for _, b in pairs])
        pk = rho + b"".join(simple_bit_pack(p, 1023) for p in t1)
        tr = H(pk, 64)
        sk = rho + key + tr + b"".join(bit_pack(p, self.eta, self.eta) for p in s1 + s2) + \
            b"".join(bit_pack(p, (1 << (D - 1)) - 1, 1 << (D - 1)) for p in t0)
        return pk, sk

    def mu(self, pk_or_tr, mprime):
        tr = pk_or_tr if len(pk_or_tr) == 64 else H(pk_or_tr, 64)
        return H(tr + mprime, 64)

    def sign_mu(self, sk, mu, rnd=bytes(32)):
        """Algorithm 7 from line 7 on (mu already computed). rnd = 32 zero bytes is the deterministic variant."""
        k, l, g1, g2, beta = self.k, self.l, self.gamma1, self.gamma2, self.beta
        rho, key, _tr, s1, s2, t0 = self.sk_decode(sk)
        s1h, s2h, t0h = [ntt(p) for p in s1], [ntt(p) for p in s2], [ntt(p) for p in t0]
        a_hat = expand_a(rho, k, l)
        rhopp = H(key + rnd + mu, 64)
        kappa = 0
        while True:
            y = expand_mask(rhopp, kappa, l, g1)
            kappa += l
            w = [intt(p) for p in mat_vec(a_hat, [ntt(p) for p in y])]
            w1 = [[high_bits(c, g2) for c in p] for p in w]
            ctilde = H(mu + self.w1_encode(w1), self.lam // 4)
            ch = ntt(sample_in_ball(ctilde, self.tau))
            cs1 = [intt(pmul(ch, p)) for p in s1h]
            cs2 = [intt(pmul(ch, p)) for p in s2h]
            z = [padd(a, b) for a, b in zip(y, cs1)]
            wcs2 = [psub(a, b) for a, b in zip(w, cs2)]
            r0 = [[low_bits(c, g2) % Q for c in p] for p in wcs2]
            if inf_norm(z) >= g1 - beta or inf_norm(r0) >= g2 - beta:
                continue
            ct0 = [intt(pmul(ch, p)) for p in t0h]
            if inf_norm(ct0) >= g2:
                continue
            h = [[make_hint((-a) % Q, (b + a) % Q, g2) for a, b in zip(pa, pb)] for pa, pb in zip(ct0, wcs2)]
            if sum(sum(p) for p in h) > self.omega:
                continue
            return self.sig_encode(ctilde, z, h)

    def sign_internal(self, sk, mprime, rnd=bytes(32)):
        """Algorithm 7."""
        return self.sign_mu(sk, H(sk[64:128] + mprime, 64), rnd)

    def verify_mu(self, pk, mu, sig):
        """Algorithm 8 from line 7 on. Length checks first (the type of the inputs)."""
        if len(pk) != self.pk_bytes or len(sig) != self.sig_bytes:
            return False
        rho, t1 = self.pk_decode(pk)
        ctilde, z, h = self.sig_decode(sig)
        if h is None:
            return False
        a_hat = expand_a(rho, self.k, self.l)
        ch = ntt(sample_in_ball(ctilde, self.tau))
        az = mat_vec(a_hat, [ntt(p) for p in z])
        ct1 = [pmul(ch, ntt([c << D for c in p])) for p in t1]
        w = [intt(psub(a, b)) for a, b in zip(az, ct1)]
        w1 = [[use_hint(hb, c, self.gamma2) for hb, c in zip(hp, p)] for hp, p in zip(h, w)]
        return inf_norm(z) < self.gamma1 - self.beta and ctilde == H(mu + self.w1_encode(w1), self.lam // 4)

    def verify_internal(self, pk, mprime, sig):
        """Algorithm 8."""
        return self.verify_mu(pk, H(H(pk, 64) + mprime, 64), sig)

    # --- external functions: pure ML-DSA (Algorithms 2 and 3) and HashML-DSA (Algorithms 4 and 5) --------------
    def sign(self, sk, msg, ctx=b"", rnd=bytes(32)):
        if len(ctx) > 255:
            return None
        return self.sign_internal(sk, bytes([0, len(ctx)]) + ctx + msg, rnd)

    def verify(self, pk, msg, sig, ctx=b""):
        if len(ctx) > 255:
            return False
        return self.verify_internal(pk, bytes([0, len(ctx)]) + ctx + msg, sig)

    def hash_sign(self, sk, msg, ctx, ph, rnd=bytes(32)):
        if len(ctx) > 255:
            return None
        return self.sign_internal(sk, bytes([1, len(ctx)]) + ctx + prehash_oid(ph) + prehash_digest(ph, msg), rnd)

    def hash_verify(self, pk, msg, sig, ctx, ph):
        if len(ctx) > 255:
            return False
        return self.verify_internal(pk, bytes([1, len(ctx)]) + ctx + prehash_oid(ph) + prehash_digest(ph, msg), sig)
