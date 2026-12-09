#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# E11 and E12 (ML-KEM decapsulation, the rounding of the message) against the released versions of wolfSSL built for
# x86_64 with its assembly (--enable-intelasm), before and after two fixes:
#   - pull request 10430, fixed in 5.9.2: Decompress_5 with the mask 0x00fb instead of 0x00f8 (ML-KEM-1024);
#   - pull request 11472, fixed in 5.9.4: mlkem_to_msg with -831 instead of -832 (w = 833 and 2496 give bit 0).
# wolfSSL chooses its x86_64 code at run time from the CPU flags it detects. The script prints the flags of the
# machine and counts the mlkem_*_avx2 symbols in the test program.
#
# Usage:  bash run_wolfssl_x86_older.sh [tag ...]
#         default: v5.8.0-stable v5.8.2-stable v5.8.4-stable v5.9.0-stable v5.9.1-stable v5.9.2-stable v5.9.4-stable
# Needs: Linux x86_64 with AVX2, git, autoconf, automake, libtool, make, gcc (with nm), python3. Everything is
# downloaded and built under $WORK/wolfssl-x86-older (WORK defaults to ${TMPDIR:-/tmp}/pqc-edge-vectors-work).
# Output: standard output, and a copy in $WORK/wolfssl-x86-older/run_wolfssl_x86_older.log. Paths are printed
# relative to $WORK. The adapter and the harness are the ones of ../wolfssl-neon.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
WOLFSSL_URL=https://github.com/wolfSSL/wolfssl.git
# The commit of each tag, checked after the clone.
declare -A WOLFSSL_COMMIT=( [v5.8.0-stable]=b077c81eb635392e694ccedbab8b644297ec0285
                            [v5.8.2-stable]=decea12e223869c8f8f3ab5a53dc90b69f436eb2
                            [v5.8.4-stable]=59f4fa568615396fbf381b073b220d1e8d61e4c2
                            [v5.9.0-stable]=922d04b3568c6428a9fb905ddee3ef5a68db3108
                            [v5.9.1-stable]=1d363f3adceba9d1478230ede476a37b0dcdef24
                            [v5.9.2-stable]=ac01707f552c611fbd135cc723b2682b3e7f80f2
                            [v5.9.4-stable]=3c5eead44904df64e6a5a1f4ebdce377d35a849a )
M=$WORK/wolfssl-x86-older
mkdir -p "$M/adapter" "$M/vectors"
clean() { sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

main() {
  cp "$HERE/../wolfssl-neon/mlkem_wolfssl.c" "$HERE/../wolfssl-neon/mlkem_harness.h" "$M/adapter/"
  # The E11 and E12 files as text for mlkem_harness.h: one "X" line (expanded decapsulation key) per vector, all
  # written as "valid". They are "acceptable": "different result" shows a wrong rounding; refusing the key is "error",
  # which is allowed.
  python3 -I - "$ROOT/vectors" "$M/vectors" <<'PY'
import json, glob, os, sys
for fam in ("e11", "e12"):
    for f in sorted(glob.glob(os.path.join(sys.argv[1], fam, "*.json"))):
        d = json.load(open(f, encoding="utf-8"))
        p = d["testGroups"][0]["parameterSet"].split("-")[-1]
        with open(os.path.join(sys.argv[2], "%s_mlkem_%s.txt" % (fam, p)), "w", encoding="utf-8", newline="\n") as o:
            for g in d["testGroups"]:
                for t in g["tests"]:
                    com = ("%s %s %s" % (fam.upper(), t["comment"], ",".join(t["flags"]))).replace("|", "/")
                    o.write("|".join(["X", str(t["tcId"]), "valid", t["dk"], t["c"], t["K"], "", com]) + "\n")
PY
  [ $# -eq 0 ] && set -- v5.8.0-stable v5.8.2-stable v5.8.4-stable v5.9.0-stable v5.9.1-stable v5.9.2-stable v5.9.4-stable
  echo "# E11 and E12 against released versions of wolfSSL on x86_64 (--enable-intelasm) · $(date -u '+%d-%m-%Y %H:%M') UTC · $(uname -srm) · $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs) · $(gcc --version | head -1)"
  echo "# CPU flags: avx2=$(grep -m1 '^flags' /proc/cpuinfo | grep -cw avx2) bmi2=$(grep -m1 '^flags' /proc/cpuinfo | grep -cw bmi2) avx512f=$(grep -m1 '^flags' /proc/cpuinfo | grep -cw avx512f)"
  echo "# vectors: $(cat "$M"/vectors/e11_*.txt | wc -l) of E11 and $(cat "$M"/vectors/e12_*.txt | wc -l) of E12. They are \"acceptable\": \"different result\" shows the rounding defect; refusing the key (\"error\") is not a failure."
  for REF in "$@"; do
    S=$M/src-$REF; I=$S/_inst
    if [ ! -f "$I/lib/libwolfssl.a" ]; then
      rm -rf "$S"; git clone -q --depth 1 -b "$REF" "$WOLFSSL_URL" "$S" 2>/dev/null || { echo "== $REF: could not clone"; continue; }
      ( cd "$S" && ./autogen.sh >_autogen.log 2>&1 && ./configure --enable-intelasm --enable-mlkem --enable-static --disable-shared \
          --disable-examples --disable-crypttests --prefix="$I" >_configure.log 2>&1 \
          && make -j"$(nproc)" >_make.log 2>&1 && make install >_install.log 2>&1 ) \
        || { echo "== $REF: does not build: $(grep -m3 -iE 'error|cannot' "$S/_configure.log" "$S/_make.log" 2>/dev/null | cut -c1-200 | tr '\n' ' ')"; continue; }
    fi
    C=$(git -C "$S" rev-parse HEAD)
    echo; echo "== wolfSSL $REF  commit ${C:0:12} of $(git -C "$S" log -1 --format=%cd --date=format:%d-%m-%Y)"
    [ -n "${WOLFSSL_COMMIT[$REF]:-}" ] && [ "$C" != "${WOLFSSL_COMMIT[$REF]}" ] && echo "   WARNING: the tag does not point to the expected commit ${WOLFSSL_COMMIT[$REF]}"
    gcc -O2 -w -I"$I/include" -I"$M/adapter" "$M/adapter/mlkem_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$S/_mk" 2>"$S/_mk.log" \
      || { echo "   the adapter does not build: $(grep -m2 error "$S/_mk.log" | cut -c1-160 | tr '\n' ' ')"; continue; }
    echo "   options.h: $(grep -ow 'USE_INTEL_SPEEDUP\|WOLFSSL_X86_64_BUILD\|WOLFSSL_HAVE_MLKEM\|WOLFSSL_HAVE_KYBER' "$I/include/wolfssl/options.h" | sort -u | tr '\n' ' '); mlkem_*_avx2 symbols in the test program: $(nm "$S/_mk" | grep -ciE ' (mlkem|kyber)_.*_avx2$')"
    for FAM in e11 e12; do for P in 512 768 1024; do
      "$S/_mk" "$M/vectors/${FAM}_mlkem_$P.txt" $P 2>&1 | cut -c1-260 | sed "s/^/   [$FAM] /"
    done; done
  done
  echo "END $(date -u +%H:%M) UTC"
}

main "$@" 2>&1 | clean | tee "$M/run_wolfssl_x86_older.log"
