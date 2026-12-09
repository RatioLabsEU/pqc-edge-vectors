#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# E11 and E12 (ML-KEM decapsulation, the rounding of the message) against wolfSSL built for ARM64 with its NEON
# assembly, in released versions before and after the fix of pull request 11472 (mlkem_to_msg_neon used the lower
# limit 883 instead of 833; fixed in 5.9.4). Cross-compiled with aarch64-linux-gnu-gcc and run with
# qemu-aarch64 -cpu max (user-mode emulation): this is not a run on ARM64 hardware.
#
# For each version the script also checks that mlkem_to_msg_neon is in the binary and that it runs: qemu -d in_asm
# logs every block it translates, with the name of the function that contains it.
#
# Usage:  bash run_wolfssl_neon.sh [tag ...]        default: v5.9.1-stable v5.9.2-stable v5.9.4-stable
# Needs: git, autoconf, automake, libtool, gcc-aarch64-linux-gnu (aarch64-linux-gnu-gcc, -nm), qemu-user
# (qemu-aarch64), file, python3. Everything is downloaded and built under $WORK/wolfssl-neon (WORK defaults to
# ${TMPDIR:-/tmp}/pqc-edge-vectors-work).
# Output: standard output, and a copy in $WORK/wolfssl-neon/run_wolfssl_neon.log. Paths are printed relative to $WORK.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
WOLFSSL_URL=https://github.com/wolfSSL/wolfssl.git
# The commit of each tag, checked after the clone.
declare -A WOLFSSL_COMMIT=( [v5.9.1-stable]=1d363f3adceba9d1478230ede476a37b0dcdef24
                            [v5.9.2-stable]=ac01707f552c611fbd135cc723b2682b3e7f80f2
                            [v5.9.4-stable]=3c5eead44904df64e6a5a1f4ebdce377d35a849a )
M=$WORK/wolfssl-neon
mkdir -p "$M/adapter" "$M/vectors"
clean() { sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

main() {
  cp "$HERE/mlkem_wolfssl.c" "$HERE/mlkem_harness.h" "$M/adapter/"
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
  [ $# -eq 0 ] && set -- v5.9.1-stable v5.9.2-stable v5.9.4-stable
  echo "# E11 and E12 against wolfSSL on ARM64 with NEON · $(date -u '+%d-%m-%Y %H:%M') UTC · $(aarch64-linux-gnu-gcc --version | head -1) · $(qemu-aarch64 --version | head -1)"
  echo "# vectors: $(cat "$M"/vectors/e11_*.txt | wc -l) of E11 and $(cat "$M"/vectors/e12_*.txt | wc -l) of E12. They are \"acceptable\": \"different result\" shows the rounding defect; refusing the key (\"error\") is not a failure."
  for REF in "$@"; do
    S=$M/src-$REF; I=$S/_inst
    if [ ! -f "$I/lib/libwolfssl.a" ]; then
      rm -rf "$S"; git clone -q --depth 1 -b "$REF" "$WOLFSSL_URL" "$S" 2>/dev/null || { echo "== $REF: could not clone"; continue; }
      ( cd "$S" && ./autogen.sh >_autogen.log 2>&1 && ./configure --host=aarch64-linux-gnu --enable-armasm --enable-cryptonly --enable-mlkem --enable-static \
          --disable-shared --disable-examples --disable-crypttests --prefix="$I" CC=aarch64-linux-gnu-gcc AR=aarch64-linux-gnu-ar RANLIB=aarch64-linux-gnu-ranlib >_configure.log 2>&1 \
          && make -j"$(nproc)" >_make.log 2>&1 && make install >_install.log 2>&1 ) \
        || { echo "== $REF: does not build: $(grep -m3 -iE 'error|cannot' "$S/_configure.log" "$S/_make.log" 2>/dev/null | cut -c1-200 | tr '\n' ' ')"; continue; }
    fi
    C=$(git -C "$S" rev-parse HEAD)
    echo; echo "== wolfSSL $REF  commit ${C:0:12} of $(git -C "$S" log -1 --format=%cd --date=format:%d-%m-%Y)"
    [ -n "${WOLFSSL_COMMIT[$REF]:-}" ] && [ "$C" != "${WOLFSSL_COMMIT[$REF]}" ] && echo "   WARNING: the tag does not point to the expected commit ${WOLFSSL_COMMIT[$REF]}"
    aarch64-linux-gnu-gcc -O2 -static -w -I"$I/include" -I"$M/adapter" "$M/adapter/mlkem_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$S/_mk" 2>"$S/_mk.log" \
      || { echo "   the adapter does not build: $(grep -m2 error "$S/_mk.log" | cut -c1-160 | tr '\n' ' ')"; continue; }
    echo "   binary: $(file -b "$S/_mk" | cut -d, -f1-2); mlkem_*_neon symbols: $(aarch64-linux-gnu-nm "$S/_mk" | grep -c ' mlkem_.*_neon$'); mlkem_to_msg_neon: $(aarch64-linux-gnu-nm "$S/_mk" | grep -c ' mlkem_to_msg_neon$')"
    qemu-aarch64 -cpu max -d in_asm -D "$S/_trace.log" "$S/_mk" "$M/vectors/e11_mlkem_768.txt" 768 >/dev/null 2>&1
    echo "   mlkem_to_msg_neon runs: $(grep -c '^IN: mlkem_to_msg_neon$' "$S/_trace.log") blocks (qemu -d in_asm, E11 of ML-KEM-768)"; rm -f "$S/_trace.log"
    for FAM in e11 e12; do for P in 512 768 1024; do
      qemu-aarch64 -cpu max "$S/_mk" "$M/vectors/${FAM}_mlkem_$P.txt" $P 2>&1 | cut -c1-260 | sed "s/^/   [$FAM] /"
    done; done
  done
  echo "END $(date -u +%H:%M) UTC"
}

main "$@" 2>&1 | clean | tee "$M/run_wolfssl_neon.log"
