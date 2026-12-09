"""Reference of X-Wing (draft-connolly-cfrg-xwing-kem-11, 23 September 2026), over mlkem_ref.py.

X25519 follows Section 5 of RFC 7748, which the draft names as the definition: the scalar is clamped, the most
significant bit of the u-coordinate is masked ("implementations MUST mask the most significant bit in the final
byte"), and a u-coordinate of p or more is accepted and reduced.

Note on the draft: the Python of its Appendix B.2 decodes u as the 256-bit integer modulo p, without masking that bit.
For a u-coordinate with the bit set the two give different results (2^255 = 19 mod p). The text of Section 4 is the
normative part and points to RFC 7748, so this file masks. x25519(k, u, mask=False) gives what Appendix B.2 gives.

Standard library only.
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_ref as R

PS = "ML-KEM-768"
P = 2 ** 255 - 19
A24 = 121665
BASE = b"\x09" + bytes(31)
LABEL = bytes.fromhex("5c2e2f2f5e5c")            # "\./" + "/^\"
EK_LEN, CT_LEN, SK_LEN, CT_M_LEN, EK_M_LEN = 1216, 1120, 32, 1088, 1184


def x25519(k, u, mask=True):
    assert len(k) == 32 and len(u) == 32
    kb = bytearray(k)
    kb[0] &= 248
    kb[31] &= 127
    kb[31] |= 64
    ks = int.from_bytes(kb, "little")
    ui = int.from_bytes(u, "little")
    if mask:
        ui &= (1 << 255) - 1
    x1 = ui % P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (ks >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def expand(sk):
    """expandDecapsulationKey: (sk_M, sk_X, pk_M, pk_X)."""
    e = hashlib.shake_256(sk).digest(96)
    pk_m, sk_m = R.keygen_internal(PS, e[:32], e[32:64])
    sk_x = e[64:96]
    return sk_m, sk_x, pk_m, x25519(sk_x, BASE)


def keygen(sk):
    _sk_m, _sk_x, pk_m, pk_x = expand(sk)
    return sk, pk_m + pk_x


def combiner(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + LABEL).digest()


def encaps_derand(pk, eseed):
    """(ss, ct), or None where the draft says an error is raised: a key of the wrong length or one that does not
    pass the encapsulation key check of FIPS 203, Section 7.2."""
    if len(pk) != EK_LEN or len(eseed) != 64:
        return None
    pk_m, pk_x = pk[:EK_M_LEN], pk[EK_M_LEN:]
    if not R.check_ek(PS, pk_m):
        return None
    ek_x = eseed[32:]
    ct_x = x25519(ek_x, BASE)
    ss_x = x25519(ek_x, pk_x)
    ss_m, ct_m = R.encaps_internal(PS, pk_m, eseed[:32])
    return combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decaps(ct, sk):
    """The shared secret, or None for inputs of the wrong length."""
    if len(ct) != CT_LEN or len(sk) != SK_LEN:
        return None
    sk_m, sk_x, _pk_m, pk_x = expand(sk)
    ct_m, ct_x = ct[:CT_M_LEN], ct[CT_M_LEN:]
    return combiner(R.decaps_internal(PS, sk_m, ct_m), x25519(sk_x, ct_x), ct_x, pk_x)
