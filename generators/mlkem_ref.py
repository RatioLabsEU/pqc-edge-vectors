"""Plain reference of ML-KEM (FIPS 203, 13 August 2024) used only to GENERATE test vectors.

Not constant time, not for production. It follows the numbered algorithms of the standard one to one so that it
can be read next to it. `selftest_mlkem.py` checks it against the public Wycheproof vectors before any generator
is allowed to use it.

Python standard library only (hashlib).
"""
import hashlib

Q = 3329
N = 256
PARAMS = {
    "ML-KEM-512": dict(k=2, eta1=3, eta2=2, du=10, dv=4),
    "ML-KEM-768": dict(k=3, eta1=2, eta2=2, du=10, dv=4),
    "ML-KEM-1024": dict(k=4, eta1=2, eta2=2, du=11, dv=5),
}


def _bitrev7(i):
    return int(format(i, "07b")[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


# --- Section 4.1: hashes -------------------------------------------------------------------------------------
def H(b):
    return hashlib.sha3_256(b).digest()


def J(b):
    return hashlib.shake_256(b).digest(32)


def G(b):
    d = hashlib.sha3_512(b).digest()
    return d[:32], d[32:]


def PRF(eta, s, n):
    return hashlib.shake_256(s + bytes([n])).digest(64 * eta)


# --- Section 4.2.1: encodings and compression ----------------------------------------------------------------
def bytes_to_bits(b):
    return [(x >> j) & 1 for x in b for j in range(8)]


def bits_to_bytes(bits):
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def byte_encode(d, f):
    """Algorithm 5."""
    bits = []
    for a in f:
        bits.extend((a >> j) & 1 for j in range(d))
    return bits_to_bytes(bits)


def byte_decode(d, b, reduce=True):
    """Algorithm 6. With d = 12 the standard reduces modulo q; reduce=False returns the raw 12-bit integers."""
    bits = bytes_to_bits(b)
    f = []
    for i in range(N):
        a = sum(bits[i * d + j] << j for j in range(d))
        f.append(a % Q if (d == 12 and reduce) else a)
    return f


def compress(d, x):
    return ((x << d) + Q // 2) // Q % (1 << d)


def decompress(d, y):
    return (y * Q + (1 << (d - 1))) >> d


# --- Section 4.2.2: sampling ---------------------------------------------------------------------------------
def sample_ntt(seed34):
    """Algorithm 7."""
    stream = hashlib.shake_128(seed34).digest(3 * 1024)
    a, p = [], 0
    while len(a) < N:
        c0, c1, c2 = stream[p], stream[p + 1], stream[p + 2]
        p += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def sample_poly_cbd(eta, b):
    """Algorithm 8."""
    bits = bytes_to_bits(b)
    return [
        (sum(bits[2 * i * eta + j] for j in range(eta)) - sum(bits[2 * i * eta + eta + j] for j in range(eta))) % Q
        for i in range(N)
    ]


# --- Section 4.3: NTT ----------------------------------------------------------------------------------------
def ntt(f):
    """Algorithm 9."""
    f = f[:]
    i, length = 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = z * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    """Algorithm 10."""
    f = f[:]
    i, length = 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = z * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply_ntts(f, g):
    """Algorithms 11 and 12."""
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def _sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def _matrix(rho, k):
    # A_hat[i][j] = SampleNTT(rho || j || i)   (Algorithm 13, lines 3-7)
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


# --- Section 5: K-PKE ----------------------------------------------------------------------------------------
def kpke_keygen(ps, d):
    """Algorithm 13."""
    p = PARAMS[ps]
    k = p["k"]
    rho, sigma = G(d + bytes([k]))
    a_hat = _matrix(rho, k)
    n = 0
    s, e = [], []
    for _ in range(k):
        s.append(sample_poly_cbd(p["eta1"], PRF(p["eta1"], sigma, n)))
        n += 1
    for _ in range(k):
        e.append(sample_poly_cbd(p["eta1"], PRF(p["eta1"], sigma, n)))
        n += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = []
    for i in range(k):
        acc = e_hat[i]
        for j in range(k):
            acc = _add(acc, multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)
    ek = b"".join(byte_encode(12, x) for x in t_hat) + rho
    dk = b"".join(byte_encode(12, x) for x in s_hat)
    return ek, dk


def kpke_encrypt(ps, ek, m, r):
    """Algorithm 14. The encapsulation key is decoded with reduction, as the standard says."""
    p = PARAMS[ps]
    k = p["k"]
    t_hat = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(k)]
    rho = ek[384 * k:384 * k + 32]
    a_hat = _matrix(rho, k)
    n = 0
    y, e1 = [], []
    for _ in range(k):
        y.append(sample_poly_cbd(p["eta1"], PRF(p["eta1"], r, n)))
        n += 1
    for _ in range(k):
        e1.append(sample_poly_cbd(p["eta2"], PRF(p["eta2"], r, n)))
        n += 1
    e2 = sample_poly_cbd(p["eta2"], PRF(p["eta2"], r, n))
    y_hat = [ntt(x) for x in y]
    u = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = _add(acc, multiply_ntts(a_hat[j][i], y_hat[j]))
        u.append(_add(ntt_inv(acc), e1[i]))
    mu = [decompress(1, b) for b in byte_decode(1, m)]
    acc = [0] * N
    for j in range(k):
        acc = _add(acc, multiply_ntts(t_hat[j], y_hat[j]))
    v = _add(_add(ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode(p["du"], [compress(p["du"], x) for x in poly]) for poly in u)
    c2 = byte_encode(p["dv"], [compress(p["dv"], x) for x in v])
    return c1 + c2


def kpke_decrypt(ps, dk, c):
    """Algorithm 15."""
    p = PARAMS[ps]
    k, du, dv = p["k"], p["du"], p["dv"]
    c1, c2 = c[:32 * du * k], c[32 * du * k:]
    u = [[decompress(du, x) for x in byte_decode(du, c1[32 * du * i:32 * du * (i + 1)])] for i in range(k)]
    v = [decompress(dv, x) for x in byte_decode(dv, c2)]
    s_hat = [byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(k)]
    acc = [0] * N
    for j in range(k):
        acc = _add(acc, multiply_ntts(s_hat[j], ntt(u[j])))
    w = _sub(v, ntt_inv(acc))
    return byte_encode(1, [compress(1, x) for x in w])


# --- Section 6: internal algorithms --------------------------------------------------------------------------
def keygen_internal(ps, d, z):
    """Algorithm 16. Returns (ek, dk)."""
    ek, dk_pke = kpke_keygen(ps, d)
    return ek, dk_pke + ek + H(ek) + z


def encaps_internal(ps, ek, m):
    """Algorithm 17. Returns (K, c). Performs NO input checking (that is Section 7.2)."""
    K, r = G(m + H(ek))
    return K, kpke_encrypt(ps, ek, m, r)


def decaps_internal(ps, dk, c):
    """Algorithm 18. Performs NO input checking (that is Section 7.3)."""
    k = PARAMS[ps]["k"]
    dk_pke = dk[:384 * k]
    ek = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    m2 = kpke_decrypt(ps, dk_pke, c)
    K2, r2 = G(m2 + h)
    k_bar = J(z + c)
    return K2 if kpke_encrypt(ps, ek, m2, r2) == c else k_bar


# --- Section 7: input checks ---------------------------------------------------------------------------------
def ek_lengths(ps):
    return 384 * PARAMS[ps]["k"] + 32


def check_ek(ps, ek):
    """Section 7.2: type check (length) and modulus check (ByteEncode12(ByteDecode12(ek)) == ek)."""
    k = PARAMS[ps]["k"]
    if len(ek) != 384 * k + 32:
        return False
    test = b"".join(byte_encode(12, byte_decode(12, ek[384 * i:384 * (i + 1)])) for i in range(k))
    return test == ek[:384 * k]


def check_dk(ps, dk):
    """Section 7.3: type check (length) and hash check. There is no modulus check on decapsulation."""
    k = PARAMS[ps]["k"]
    if len(dk) != 768 * k + 96:
        return False
    return H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]


# --- Helpers for vector generators ---------------------------------------------------------------------------
def get_coeff(buf, i):
    """12-bit integer number i of a ByteEncode12 string, without reduction."""
    o = i // 2 * 3
    if i % 2 == 0:
        return buf[o] | (buf[o + 1] & 0x0F) << 8
    return buf[o + 1] >> 4 | buf[o + 2] << 4


def set_coeff(buf, i, v):
    """Writes the 12-bit integer v as number i of a ByteEncode12 bytearray, touching no other integer."""
    assert 0 <= v < 4096
    o = i // 2 * 3
    if i % 2 == 0:
        buf[o] = v & 0xFF
        buf[o + 1] = (buf[o + 1] & 0xF0) | (v >> 8)
    else:
        buf[o + 1] = (buf[o + 1] & 0x0F) | ((v & 0x0F) << 4)
        buf[o + 2] = v >> 4
