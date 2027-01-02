#!/usr/bin/env bash
# Regenerates every family from scratch into a new directory and compares the SHA-256 of each file with SHA256SUMS.
# Nothing in the repository is modified.
#
#   bash regenerate.sh [parallel jobs] [output directory]
#
# Needs Python 3.10 or later and nothing else: the generators use the standard library only. It takes about 15
# minutes with 8 jobs; the SLH-DSA, pre-hash and composite families are the slow ones.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; G="$HERE/generators"; P="${1:-8}"; O="${2:-$(mktemp -d)}"
mkdir -p "$O/log"; cd "$O"
echo "# regenerating into $O with $P jobs, $(python3 --version)"
SETS="SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f"
{
  for s in $SETS; do
    echo "python3 -B $G/gen_e1_slhdsa_verify.py e1 $s > log/e1v_$s.log 2>&1"
    echo "python3 -B $G/gen_e1_slhdsa_sign.py e1 $s > log/e1s_$s.log 2>&1"
    echo "python3 -B $G/gen_e1_slhdsa_root_compare.py e1 $s > log/e1r_$s.log 2>&1"
    echo "python3 -B $G/gen_e1_slhdsa_root_changed.py e1 $s > log/e1k_$s.log 2>&1"
    echo "python3 -B $G/gen_e7_hashslhdsa.py e7 $s > log/e7_$s.log 2>&1"
  done
  python3 -B -c "import sys; sys.path.insert(0, '$G'); import composite_ref as C; print('\n'.join(C.ALGS))" | while read -r a; do
    echo "python3 -B $G/gen_e8_composite_verify.py e8 $a > log/e8_$a.log 2>&1"
  done
  for n in ML-DSA-44 ML-DSA-65 ML-DSA-87; do
    echo "python3 -B $G/gen_e4_mldsa_lanes.py e4 $n > log/e4_$n.log 2>&1"
    echo "python3 -B $G/gen_e7_hashmldsa.py e7 $n > log/e7m_$n.log 2>&1"     # also writes e10
  done
  echo "python3 -B $G/gen_e3_mlkem_encaps.py e3 > log/e3.log 2>&1"
  echo "python3 -B $G/gen_e2c_mlkem_decaps_hash.py e2c > log/e2c.log 2>&1"
  echo "python3 -B $G/gen_e5_private_key_formats.py e5 > log/e5.log 2>&1"
  echo "python3 -B $G/gen_e11_mlkem_decaps_rounding.py e11 > log/e11.log 2>&1"
  echo "python3 -B $G/gen_e12_mlkem_decaps_every_w.py e12 > log/e12.log 2>&1"
  echo "python3 -B $G/gen_e13_mldsa_decompose.py generate e13 > log/e13.log 2>&1"
  echo "python3 -B $G/gen_e14_xwing.py e14 > log/e14.log 2>&1"
  echo "python3 -B $G/gen_e15_xmss_verify.py e15 4 > log/e15.log 2>&1"
  echo "python3 -B $G/gen_e9_lms_verify.py e9 > log/e9.log 2>&1"
} > tasks.txt
echo "# tasks: $(wc -l < tasks.txt)"
xargs -P "$P" -I{} sh -c '{} || echo "FAILED: {}"' < tasks.txt
python3 -B - "$HERE" "$O" <<'PY'
import hashlib, os, sys
here, out = sys.argv[1], sys.argv[2]
digest = lambda p: hashlib.sha256(open(p, "rb").read().replace(b"\r\n", b"\n")).hexdigest()
same = different = missing = 0
listed = set()
for line in open(os.path.join(here, "SHA256SUMS")):
    if not line.strip():
        continue
    want, name = line.split()[0], line.split()[1].lstrip("*")
    listed.add(name)
    p = os.path.join(out, name[len("vectors/"):])
    if not os.path.exists(p):
        missing += 1
        print("NOT GENERATED", name)
    elif digest(p) == want:
        same += 1
    else:
        different += 1
        print("DIFFERENT", name)
extra = sorted("vectors/" + os.path.relpath(os.path.join(d, f), out).replace(os.sep, "/")
               for d, _, fs in os.walk(out) for f in fs if f.endswith("_test.json"))
print("identical: %d, different: %d, not generated: %d, generated but not listed: %d"
      % (same, different, missing, len(set(extra) - listed)))
sys.exit(0 if different == missing == 0 else 1)
PY
