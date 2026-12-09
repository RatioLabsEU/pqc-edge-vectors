"""E9 adapter for pyhsslms (pure-Python HSS/LMS, https://pypi.org/project/pyhsslms).
Usage: lms_pyhsslms.py <directory that contains the pyhsslms package> <vectors.txt> [expected version]
Prints the version and path it actually loaded on stderr and stops if it is not the expected one.
An exception while decoding the key is reported as "keyreject"; during verification as "invalid:exc:<class>".

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import sys

sys.path.insert(0, sys.argv[1])
import pyhsslms  # noqa: E402
from pyhsslms.pyhsslms import HssPublicKey  # noqa: E402

print("pyhsslms %s loaded from %s" % (pyhsslms.__version__, pyhsslms.__file__), file=sys.stderr)
if len(sys.argv) > 3 and pyhsslms.__version__ != sys.argv[3]:
    sys.exit("pyhsslms version %s is not the expected %s" % (pyhsslms.__version__, sys.argv[3]))


def unhex(s):
    return b"" if s == "-" else bytes.fromhex(s)


for line in open(sys.argv[2]):
    t = line.split()
    if len(t) < 5:
        continue
    try:
        key = HssPublicKey.deserialize(unhex(t[2]))
    except Exception as e:
        print(t[0], "keyreject:" + type(e).__name__, flush=True)
        continue
    try:
        out = "valid" if key.verify(unhex(t[3]), unhex(t[4])) else "invalid"
    except Exception as e:
        out = "invalid:exc:" + type(e).__name__
    print(t[0], out, flush=True)
