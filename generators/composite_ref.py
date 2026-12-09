"""Reference implementation of Composite ML-DSA (RFC 10073), for generating test vectors. Standard library only.

Not for production: nothing here is constant time. It follows the numbered steps of the texts:

  RFC 10073  Sections 2.2 (message representative), 3.2 (Sign), 3.3 (Verify), 4 (serialization), 6 (algorithms)
  FIPS 204   ML-DSA, through mldsa_ref.py
  RFC 8017   RSASSA-PKCS1-v1_5 (8.2, 9.2) and RSASSA-PSS (8.1, 9.1), MGF1 (B.2.1)
  FIPS 186-5 ECDSA (6.4), with the signature as an Ecdsa-Sig-Value in DER (RFC 3279, 2.2.3)
  RFC 8032   Ed25519 (5.1) and Ed448 (5.2), pure, empty context

The verifier is strict where the texts are: lengths of the components, DER of the ECDSA signature, range of r and
s, canonical S in EdDSA, signature of exactly k octets in RSA, salt length fixed in PSS. Options let a caller
relax or change one rule at a time (for the mutation study).
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as D
from composite_curves import CURVES, EDWARDS448

PREFIX = b"CompositeAlgorithmSignatures2025"


# --- hashes -------------------------------------------------------------------------------------------------------
def digest(name, data):
    if name == "SHAKE256/64":
        return hashlib.shake_256(data).digest(64)
    return hashlib.new(name.lower(), data).digest()


HLEN = {"SHA256": 32, "SHA384": 48, "SHA512": 64}
# DigestInfo prefixes of RFC 8017, Section 9.2, Note 1
DIGEST_INFO = {"SHA256": bytes.fromhex("3031300d060960864801650304020105000420"),
               "SHA384": bytes.fromhex("3041300d060960864801650304020205000430"),
               "SHA512": bytes.fromhex("3051300d060960864801650304020305000440")}


# --- DER (only what is needed: INTEGER and SEQUENCE, definite lengths) --------------------------------------------
class DerError(ValueError):
    pass


def tlv(tag, body):
    n = len(body)
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | len(nb)]) + nb) + body


def der_int(x):
    return tlv(0x02, x.to_bytes(x.bit_length() // 8 + 1, "big"))


def der_read(data, off, tag):
    """One TLV with the given tag at data[off:], DER lengths only. Returns (body, next offset)."""
    if off + 2 > len(data) or data[off] != tag:
        raise DerError("tag")
    n = data[off + 1]
    off += 2
    if n >= 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or off + k > len(data):
            raise DerError("length")
        n = int.from_bytes(data[off:off + k], "big")
        if n < 128 or data[off] == 0:
            raise DerError("length not minimal")
        off += k
    if off + n > len(data):
        raise DerError("short")
    return data[off:off + n], off + n


def der_uint(body):
    """Value of a DER INTEGER that must be non-negative and minimally encoded."""
    if not body or body[0] & 0x80 or (len(body) > 1 and body[0] == 0 and not body[1] & 0x80):
        raise DerError("integer")
    return int.from_bytes(body, "big")


def der_two_ints(data):
    seq, end = der_read(data, 0, 0x30)
    if end != len(data):
        raise DerError("trailing")
    a, off = der_read(seq, 0, 0x02)
    b, off = der_read(seq, off, 0x02)
    if off != len(seq):
        raise DerError("trailing in sequence")
    return der_uint(a), der_uint(b)


# --- Weierstrass curves and ECDSA --------------------------------------------------------------------------------
class Curve:
    def __init__(self, name):
        c = CURVES[name]
        self.name, self.p, self.a, self.b, self.n = name, c["p"], c["a"], c["b"], c["n"]
        self.g = (c["gx"], c["gy"])
        self.size = (self.p.bit_length() + 7) // 8

    def on_curve(self, P):
        x, y = P
        return 0 <= x < self.p and 0 <= y < self.p and (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        p = self.p
        if P[0] == Q[0]:
            if (P[1] + Q[1]) % p == 0:
                return None
            lam = (3 * P[0] * P[0] + self.a) * pow(2 * P[1], -1, p) % p
        else:
            lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        x = (lam * lam - P[0] - Q[0]) % p
        return x, (lam * (P[0] - x) - P[1]) % p

    def mul(self, k, P):
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R

    def encode(self, P):
        return b"\x04" + P[0].to_bytes(self.size, "big") + P[1].to_bytes(self.size, "big")

    def decode(self, b):
        """Uncompressed X9.62 point (RFC 10073, Section 4). None if it is anything else."""
        if len(b) != 1 + 2 * self.size or b[0] != 4:
            return None
        P = (int.from_bytes(b[1:1 + self.size], "big"), int.from_bytes(b[1 + self.size:], "big"))
        return P if self.on_curve(P) else None

    def e(self, hname, msg):
        h = digest(hname, msg)
        e = int.from_bytes(h, "big")
        extra = 8 * len(h) - self.n.bit_length()
        return e >> extra if extra > 0 else e

    def sign(self, d, hname, msg, k):
        r = self.mul(k, self.g)[0] % self.n
        s = pow(k, -1, self.n) * (self.e(hname, msg) + r * d) % self.n
        assert r and s
        return r, s

    def verify(self, Q, hname, msg, r, s):
        if not (1 <= r < self.n and 1 <= s < self.n):
            return False
        w = pow(s, -1, self.n)
        P = self.add(self.mul(self.e(hname, msg) * w % self.n, self.g), self.mul(r * w % self.n, Q))
        return P is not None and P[0] % self.n == r


def ecdsa_sig(r, s):
    return tlv(0x30, der_int(r) + der_int(s))


# --- Edwards curves and EdDSA (RFC 8032) -------------------------------------------------------------------------
class Edwards:
    """Twisted Edwards curve a x^2 + y^2 = 1 + d x^2 y^2 in affine coordinates."""

    def __init__(self, name):
        self.name = name
        if name == "Ed25519":
            self.p, self.a, self.len = 2**255 - 19, -1, 32
            self.d = -121665 * pow(121666, -1, self.p) % self.p
            self.L = 2**252 + 27742317777372353535851937790883648493
            self.cofactor = 8
            y = 4 * pow(5, -1, self.p) % self.p
            self.B = (self.recover_x(y, 0), y)
        else:
            e = EDWARDS448
            self.p, self.a, self.len, self.d, self.L, self.cofactor = e["p"], 1, 57, e["d"], e["L"], 4
            self.B = (e["bx"], e["by"])

    def recover_x(self, y, sign):
        p = self.p
        num, den = (y * y - 1) % p, (self.d * y * y - self.a) % p
        x2 = num * pow(den, -1, p) % p
        if x2 == 0:
            return None if sign else 0
        if p % 8 == 5:
            x = pow(x2, (p + 3) // 8, p)
            if (x * x - x2) % p:
                x = x * pow(2, (p - 1) // 4, p) % p
        else:                                              # p = 3 mod 4
            x = pow(x2, (p + 1) // 4, p)
        if (x * x - x2) % p:
            return None
        return p - x if (x & 1) != sign else x

    def add(self, P, Q):
        p = self.p
        x1, y1 = P
        x2, y2 = Q
        t = self.d * x1 * x2 * y1 * y2 % p
        return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, p) % p,
                (y1 * y2 - self.a * x1 * x2) * pow(1 - t, -1, p) % p)

    def mul(self, k, P):
        R = (0, 1)
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R

    def encode(self, P):
        return (P[1] | ((P[0] & 1) << (8 * self.len - 1))).to_bytes(self.len, "little")

    def decode(self, b):
        if len(b) != self.len:
            return None
        v = int.from_bytes(b, "little")
        sign = v >> (8 * self.len - 1)
        y = v & ((1 << (8 * self.len - 1)) - 1)
        if y >= self.p:
            return None
        x = self.recover_x(y, sign)
        return None if x is None else (x, y)

    def H(self, data):
        if self.name == "Ed25519":
            return hashlib.sha512(data).digest()
        return hashlib.shake_256(b"SigEd448\x00\x00" + data).digest(114)        # dom4(0, "")

    def expand(self, sk):
        if self.name == "Ed25519":
            h = hashlib.sha512(sk).digest()
            a = int.from_bytes(h[:32], "little")
            a = (a & ((1 << 254) - 8)) | (1 << 254)
            return a, h[32:]
        h = hashlib.shake_256(sk).digest(114)
        b = bytearray(h[:57])
        b[0] &= 0xFC
        b[55] |= 0x80
        b[56] = 0
        return int.from_bytes(b, "little"), h[57:]

    def public(self, sk):
        return self.encode(self.mul(self.expand(sk)[0], self.B))

    def sign(self, sk, msg):
        a, prefix = self.expand(sk)
        A = self.encode(self.mul(a, self.B))
        r = int.from_bytes(self.H(prefix + msg), "little") % self.L
        R = self.encode(self.mul(r, self.B))
        k = int.from_bytes(self.H(R + A + msg), "little") % self.L
        return R + ((r + k * a) % self.L).to_bytes(self.len, "little")

    def verify(self, pk, msg, sig):
        if len(sig) != 2 * self.len:
            return False
        A, R = self.decode(pk), self.decode(sig[:self.len])
        S = int.from_bytes(sig[self.len:], "little")
        if A is None or R is None or S >= self.L:
            return False
        k = int.from_bytes(self.H(sig[:self.len] + pk + msg), "little") % self.L
        c = self.cofactor
        return self.mul(c * S, self.B) == self.add(self.mul(c, R), self.mul(c * k, A))


# --- RSA (RFC 8017) ----------------------------------------------------------------------------------------------
def mgf1(hname, seed, n):
    out = b""
    for c in range((n + HLEN[hname] - 1) // HLEN[hname]):
        out += digest(hname, seed + c.to_bytes(4, "big"))
    return out[:n]


def rsa_public_key(n, e):
    return tlv(0x30, der_int(n) + der_int(e))


def rsa_parse_public(b):
    try:
        return der_two_ints(b)
    except DerError:
        return None


def emsa_pkcs1(hname, msg, k):
    t = DIGEST_INFO[hname] + digest(hname, msg)
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def emsa_pss_encode(hname, msg, em_bits, salt):
    h, em_len = HLEN[hname], (em_bits + 7) // 8
    m_hash = digest(hname, msg)
    hh = digest(hname, bytes(8) + m_hash + salt)
    db = bytes(em_len - len(salt) - h - 2) + b"\x01" + salt
    masked = bytearray(x ^ y for x, y in zip(db, mgf1(hname, hh, em_len - h - 1)))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(masked) + hh + b"\xbc"


def emsa_pss_verify(hname, msg, em, em_bits, s_len):
    """RFC 8017, 9.1.2, with the salt length fixed to s_len."""
    h, em_len = HLEN[hname], (em_bits + 7) // 8
    if em_len < h + s_len + 2 or em[-1] != 0xBC:
        return False
    masked, hh = em[:em_len - h - 1], em[em_len - h - 1:-1]
    if masked[0] & ~(0xFF >> (8 * em_len - em_bits)) & 0xFF:
        return False
    db = bytearray(x ^ y for x, y in zip(masked, mgf1(hname, hh, em_len - h - 1)))
    db[0] &= 0xFF >> (8 * em_len - em_bits)
    pad = em_len - h - s_len - 2
    if any(db[:pad]) or db[pad] != 1:
        return False
    return digest(hname, bytes(8) + digest(hname, msg) + bytes(db[pad + 1:])) == hh


def rsa_sign_em(n, d, em):
    return pow(int.from_bytes(em, "big"), d, n).to_bytes((n.bit_length() + 7) // 8, "big")


def rsa_open(n, e, sig):
    """RSAVP1 with the length check of 8.1.2 and 8.2.2, step 1. None if the signature is out of range."""
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return None
    s = int.from_bytes(sig, "big")
    return None if s >= n else pow(s, e, n).to_bytes(k, "big")


_SMALL = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p**0.5) + 1, 2))]


def _is_prime(n, stream):
    if any(n % p == 0 for p in _SMALL):
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(8):
        a = 2 + int.from_bytes(stream(len(n.to_bytes((n.bit_length() + 7) // 8, "big"))), "big") % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def rsa_keygen(bits, label, e=65537):
    """Deterministic RSA key from a label: (n, e, d). For test vectors only."""
    xof = hashlib.shake_256(label)
    pos = [0]

    def stream(n):
        pos[0] += n
        return xof.digest(pos[0])[-n:]

    def prime():
        while True:
            c = int.from_bytes(stream(bits // 16), "big") | (3 << (bits // 2 - 2)) | 1
            if c % e != 1 and _is_prime(c, stream):
                return c

    while True:
        p, q = prime(), prime()
        n = p * q
        if p != q and n.bit_length() == bits:
            return n, e, pow(e, -1, (p - 1) * (q - 1))


# --- Composite ML-DSA (RFC 10073) --------------------------------------------------------------------------------
def _alg(oid, label, ph, mldsa, kind, *par):
    return dict(oid="1.3.6.1.5.5.7.6.%d" % oid, label=("COMPSIG-" + label).encode(), ph=ph, mldsa=mldsa, kind=kind,
                par=par)


# Section 6. par: RSA -> (bits, hash, salt length); ECDSA -> (curve, hash); EdDSA -> ()
ALGS = {
    "MLDSA44-RSA2048-PSS-SHA256": _alg(37, "MLDSA44-RSA2048-PSS-SHA256", "SHA256", "ML-DSA-44", "pss", 2048, "SHA256", 32),
    "MLDSA44-RSA2048-PKCS15-SHA256": _alg(38, "MLDSA44-RSA2048-PKCS15-SHA256", "SHA256", "ML-DSA-44", "pkcs15", 2048, "SHA256"),
    "MLDSA44-Ed25519-SHA512": _alg(39, "MLDSA44-Ed25519-SHA512", "SHA512", "ML-DSA-44", "Ed25519"),
    "MLDSA44-ECDSA-P256-SHA256": _alg(40, "MLDSA44-ECDSA-P256-SHA256", "SHA256", "ML-DSA-44", "ecdsa", "P-256", "SHA256"),
    "MLDSA65-RSA3072-PSS-SHA512": _alg(41, "MLDSA65-RSA3072-PSS-SHA512", "SHA512", "ML-DSA-65", "pss", 3072, "SHA256", 32),
    "MLDSA65-RSA3072-PKCS15-SHA512": _alg(42, "MLDSA65-RSA3072-PKCS15-SHA512", "SHA512", "ML-DSA-65", "pkcs15", 3072, "SHA256"),
    "MLDSA65-RSA4096-PSS-SHA512": _alg(43, "MLDSA65-RSA4096-PSS-SHA512", "SHA512", "ML-DSA-65", "pss", 4096, "SHA384", 48),
    "MLDSA65-RSA4096-PKCS15-SHA512": _alg(44, "MLDSA65-RSA4096-PKCS15-SHA512", "SHA512", "ML-DSA-65", "pkcs15", 4096, "SHA384"),
    "MLDSA65-ECDSA-P256-SHA512": _alg(45, "MLDSA65-ECDSA-P256-SHA512", "SHA512", "ML-DSA-65", "ecdsa", "P-256", "SHA256"),
    "MLDSA65-ECDSA-P384-SHA512": _alg(46, "MLDSA65-ECDSA-P384-SHA512", "SHA512", "ML-DSA-65", "ecdsa", "P-384", "SHA384"),
    "MLDSA65-ECDSA-brainpoolP256r1-SHA512": _alg(47, "MLDSA65-ECDSA-BP256-SHA512", "SHA512", "ML-DSA-65", "ecdsa", "brainpoolP256r1", "SHA256"),
    "MLDSA65-Ed25519-SHA512": _alg(48, "MLDSA65-Ed25519-SHA512", "SHA512", "ML-DSA-65", "Ed25519"),
    "MLDSA87-ECDSA-P384-SHA512": _alg(49, "MLDSA87-ECDSA-P384-SHA512", "SHA512", "ML-DSA-87", "ecdsa", "P-384", "SHA384"),
    "MLDSA87-ECDSA-brainpoolP384r1-SHA512": _alg(50, "MLDSA87-ECDSA-BP384-SHA512", "SHA512", "ML-DSA-87", "ecdsa", "brainpoolP384r1", "SHA384"),
    "MLDSA87-Ed448-SHAKE256": _alg(51, "MLDSA87-Ed448-SHAKE256", "SHAKE256/64", "ML-DSA-87", "Ed448"),
    "MLDSA87-RSA3072-PSS-SHA512": _alg(52, "MLDSA87-RSA3072-PSS-SHA512", "SHA512", "ML-DSA-87", "pss", 3072, "SHA256", 32),
    "MLDSA87-RSA4096-PSS-SHA512": _alg(53, "MLDSA87-RSA4096-PSS-SHA512", "SHA512", "ML-DSA-87", "pss", 4096, "SHA384", 48),
    "MLDSA87-ECDSA-P521-SHA512": _alg(54, "MLDSA87-ECDSA-P521-SHA512", "SHA512", "ML-DSA-87", "ecdsa", "P-521", "SHA512"),
}


def message_rep(name, msg, ctx):
    """M' = Prefix || Label || len(ctx) || ctx || PH(M)   (Section 2.2)."""
    a = ALGS[name]
    return PREFIX + a["label"] + bytes([len(ctx)]) + ctx + digest(a["ph"], msg)


def xof(label, n):
    return hashlib.shake_256(label).digest(n)


class Composite:
    def __init__(self, name):
        self.name, self.a = name, ALGS[name]
        self.m = D.MLDSA(self.a["mldsa"])
        self.kind, self.par = self.a["kind"], self.a["par"]

    # ---- traditional component -------------------------------------------------------------------------------
    def trad_keygen(self, seed):
        """Returns (public key bytes, private key object)."""
        if self.kind in ("Ed25519", "Ed448"):
            ed = Edwards(self.kind)
            sk = xof(b"eddsa" + seed, ed.len)
            return ed.public(sk), sk
        if self.kind == "ecdsa":
            c = Curve(self.par[0])
            d = 1 + int.from_bytes(xof(b"ecdsa" + seed, c.size + 8), "big") % (c.n - 1)
            return c.encode(c.mul(d, c.g)), d
        n, e, d = rsa_keygen(self.par[0], b"rsa" + seed)
        return rsa_public_key(n, e), (n, e, d)

    def trad_sign(self, sk, msg, nonce=b"", kind=None, hname=None, salt_len=None):
        kind = kind or self.kind
        if kind in ("Ed25519", "Ed448"):
            return Edwards(kind).sign(sk, msg)
        if kind == "ecdsa":
            c = Curve(self.par[0])
            k = 1 + int.from_bytes(xof(b"k" + nonce + sk.to_bytes(c.size, "big") + msg, c.size + 8), "big") % (c.n - 1)
            return ecdsa_sig(*c.sign(sk, hname or self.par[1], msg, k))
        n, _e, d = sk
        hname = hname or self.par[1]
        k = (n.bit_length() + 7) // 8
        if kind == "pkcs15":
            return rsa_sign_em(n, d, emsa_pkcs1(hname, msg, k))
        s_len = self.par[2] if salt_len is None else salt_len
        return rsa_sign_em(n, d, emsa_pss_encode(hname, msg, n.bit_length() - 1, xof(b"salt" + nonce + msg, s_len)))

    def trad_verify(self, pk, msg, sig):
        if self.kind in ("Ed25519", "Ed448"):
            return Edwards(self.kind).verify(pk, msg, sig)
        if self.kind == "ecdsa":
            c = Curve(self.par[0])
            Q = c.decode(pk)
            if Q is None:
                return False
            try:
                r, s = der_two_ints(sig)
            except DerError:
                return False
            return c.verify(Q, self.par[1], msg, r, s)
        key = rsa_parse_public(pk)
        if key is None or key[0].bit_length() != self.par[0]:
            return False
        n, e = key
        em = rsa_open(n, e, sig)
        if em is None:
            return False
        if self.kind == "pkcs15":
            return em == emsa_pkcs1(self.par[1], msg, len(em))
        em_bits = n.bit_length() - 1
        em = em[len(em) - (em_bits + 7) // 8:]
        return emsa_pss_verify(self.par[1], msg, em, em_bits, self.par[2])

    # ---- composite (Sections 3.1 to 3.3 and 4) ---------------------------------------------------------------
    def keygen(self, seed):
        """Returns (pk, (mldsa private key, traditional private key))."""
        mpk, msk = self.m.keygen_internal(xof(b"mldsa" + seed, 32))
        tpk, tsk = self.trad_keygen(seed)
        return mpk + tpk, (msk, tsk)

    def sign(self, sk, msg, ctx=b"", rnd=bytes(32), nonce=b""):
        if len(ctx) > 255:
            return None
        mp = message_rep(self.name, msg, ctx)
        return self.m.sign(sk[0], mp, self.a["label"], rnd) + self.trad_sign(sk[1], mp, nonce)

    def split(self, pk, sig):
        m = self.m
        if len(pk) < m.pk_bytes or len(sig) < m.sig_bytes:
            return None
        return pk[:m.pk_bytes], pk[m.pk_bytes:], sig[:m.sig_bytes], sig[m.sig_bytes:]

    def verify(self, pk, msg, sig, ctx=b""):
        if len(ctx) > 255:
            return False
        parts = self.split(pk, sig)
        if parts is None:
            return False
        mpk, tpk, msig, tsig = parts
        mp = message_rep(self.name, msg, ctx)
        return self.m.verify(mpk, mp, msig, self.a["label"]) and self.trad_verify(tpk, mp, tsig)
