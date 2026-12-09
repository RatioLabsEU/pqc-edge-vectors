"""Compares slhdsa_ref.py with OpenSSL (>= 3.5, command line) for the given parameter sets.

For each set: key generation from a fixed seed, one deterministic signature with a context, byte for byte, and
verification of that signature by both. Usage: selftest_slhdsa.py [set ...]   (default: the twelve sets)
Needs the `openssl` command; used only for this comparison, never by the generators.
"""
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import slhdsa_ref as R


def run(*a):
    return subprocess.run(a, capture_output=True)


def main(names):
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        p = lambda x: os.path.join(d, x)
        for name in names:
            s = R.SLH(name)
            n = s.n
            seed = bytes((7 * i + 1) % 256 for i in range(3 * n))
            msg, ctx = b"selftest " + name.encode(), bytes(range(10))
            t0 = time.time()
            sk, pk = s.keygen_internal(seed[:n], seed[n:2 * n], seed[2 * n:])
            sig = s.sign(msg, ctx, sk)
            own = s.verify(msg, sig, ctx, pk) and not s.verify(msg + b"x", sig, ctx, pk)
            t1 = time.time()
            run("openssl", "genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + seed.hex(), "-out", p("sk.pem"))
            run("openssl", "pkey", "-in", p("sk.pem"), "-pubout", "-out", p("pk.pem"))
            raw = run("openssl", "pkey", "-in", p("sk.pem"), "-outform", "DER").stdout
            open(p("m"), "wb").write(msg)
            run("openssl", "pkeyutl", "-sign", "-rawin", "-in", p("m"), "-inkey", p("sk.pem"), "-pkeyopt",
                "deterministic:1", "-pkeyopt", "hexcontext-string:" + ctx.hex(), "-out", p("s"))
            theirs = open(p("s"), "rb").read() if os.path.exists(p("s")) else b""
            open(p("s2"), "wb").write(sig)
            v = run("openssl", "pkeyutl", "-verify", "-rawin", "-in", p("m"), "-pubin", "-inkey", p("pk.pem"),
                    "-sigfile", p("s2"), "-pkeyopt", "hexcontext-string:" + ctx.hex())
            ok = own and raw.endswith(sk) and theirs == sig and v.returncode == 0
            bad += not ok
            print("%-20s key %s  signature %s  openssl verifies ours %s  own verify %s  (%.0f s)" % (
                name, raw.endswith(sk), theirs == sig, v.returncode == 0, own, t1 - t0), flush=True)
            if os.path.exists(p("s")):
                os.remove(p("s"))
    print("MISMATCHES:", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or list(R.PARAMS)))
