#!/usr/bin/env bash
# E1 (SLH-DSA), the verification vectors, against liboqs built with AddressSanitizer: a control with a defect that
# liboqs fixed in 0.17.0-rc1 (pull request 2587). It shows whether the wrong-length signatures of E1 reach that defect
# in 0.16.0 and no longer in 0.17.0-rc1. It is not a search for memory faults.
#
# The adapter is the published liboqs adapter of the harness tests/slh-dsa of RatioLabsEU/pqc-field-notes
# (5b0fb83a779f; c/slhdsa_liboqs.c with c/slhdsa_harness.h, cloned and unchanged), included by
# adapters/slhdsa_liboqs_exact.c, which only hands each signature to the library in a heap buffer of exactly its
# length (the harness keeps every signature in one static buffer, where a read past the end stays inside it and a
# memory checker cannot see it), and writes a line WRONG-LENGTH to stderr for each signature of the wrong length.
#
# liboqs is built with only the SLH-DSA "pure" variants (OQS_MINIMAL_BUILD), OQS_DIST_BUILD, static, with
# -fsanitize=address -fno-omit-frame-pointer -g:
#   0.16.0      (tag, 5a1a854b0dc9)
#   0.17.0-rc1  (tag, 7a3ace82dff5)
#
# For each parameter set the output says either where AddressSanitizer stopped (the last vector handed to the
# library, the error and the first frames) or that there was no warning, with the harness's summary line.
#
# Needs: Linux x86_64, git, gcc with AddressSanitizer, cmake, make, python3. Everything goes under $WORK/slhdsa;
# nothing is installed system-wide and nothing is written in the repository.
#
# Usage:  bash run_slhdsa_liboqs_asan.sh [tag ...]       (default: 0.16.0 0.17.0-rc1)
#         WORK=/some/dir to choose the working directory; default ${TMPDIR:-/tmp}/pqc-edge-vectors-work
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"
T0=$SECONDS
M="$W/liboqs-asan"; mkdir -p "$M"
commit_of() { case "$1" in 0.16.0) echo 5a1a854b0dc9f2141bdc771c555ee60c37950183 ;; 0.17.0-rc1) echo 7a3ace82dff5e2f70a70da49fa382eef4106c086 ;; *) echo "" ;; esac; }

[ $# -gt 0 ] || set -- 0.16.0 0.17.0-rc1
echo "# E1, wrong-length signatures, liboqs with AddressSanitizer"
echo "# Machine: $(uname -sm), $(nproc) cores; $(gcc --version | head -1)"
prepare
for f in slhdsa_harness.h slhdsa_liboqs.c; do cp "$H/c/$f" "$M/$f"; done

for TAG in "$@"; do
    S="$M/src-$TAG"; B="$S/_build"; C=$(commit_of "$TAG")
    [ -n "$C" ] || { echo "== $TAG: no pinned commit for this tag"; continue; }
    if [ ! -f "$B/lib/liboqs.a" ]; then
        fetch_commit https://github.com/open-quantum-safe/liboqs.git "$S" "$C"
        LIST=$(grep -o '#define OQS_SIG_alg_slh_dsa_pure_[a-z0-9_]*' "$S/src/sig/sig.h" | sed 's/#define OQS_SIG_alg_/SIG_/' | tr '\n' ';' | sed 's/;$//')
        { cmake -S "$S" -B "$B" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON \
              -DOQS_MINIMAL_BUILD="$LIST" -DCMAKE_C_FLAGS="-fsanitize=address -fno-omit-frame-pointer -g" >"$W/logs/asan-cmake-$TAG.log" 2>&1 \
          && cmake --build "$B" -j"$(nproc)" >"$W/logs/asan-make-$TAG.log" 2>&1; } \
            || { echo "== $TAG: does not build: $(tail -3 "$W/logs/asan-make-$TAG.log" | tr '\n' ' ' | sed "s|$WORK|\$WORK|g")"; continue; }
    fi
    echo; echo "########## liboqs $TAG ($(git -C "$S" log -1 --format='%h %cs'); $(grep -c 'OQS_ENABLE_SIG_slh_dsa_pure_[a-z0-9_]* 1' "$B/include/oqs/oqsconfig.h") SLH-DSA variants; -fsanitize=address)"
    gcc -O1 -g -w -fsanitize=address -fno-omit-frame-pointer -I"$B/include" -I"$M" "$AD/slhdsa_liboqs_exact.c" "$B/lib/liboqs.a" -lm -lpthread \
        -o "$M/slh_$TAG" 2>"$W/logs/asan-cc-$TAG.log" || { echo "the adapter does not build: $(head -3 "$W/logs/asan-cc-$TAG.log" | tr '\n' ' ' | sed "s|$WORK|\$WORK|g")"; continue; }
    for f in "$W"/text/SLH-DSA-*.txt; do
        J=$(basename "$f" .txt)
        "$M/slh_$TAG" "$f" sv >"$M/out-$TAG-$J.txt" 2>"$M/err-$TAG-$J.txt"; RC=$?
        N=$(grep -c "^WRONG-LENGTH" "$M/err-$TAG-$J.txt")
        if grep -q "ERROR: AddressSanitizer" "$M/err-$TAG-$J.txt"; then
            echo "$J: AddressSanitizer stops. Last vector handed to the library: $(grep "^WRONG-LENGTH" "$M/err-$TAG-$J.txt" | tail -1 | cut -c14-120)"
            grep -m1 "ERROR: AddressSanitizer" "$M/err-$TAG-$J.txt" | sed 's/^=*[0-9]*=*/   /; s/ on address 0x[0-9a-f]* at pc 0x[0-9a-f]* bp 0x[0-9a-f]* sp 0x[0-9a-f]*//' | cut -c1-150
            grep -m1 "^READ\|^WRITE" "$M/err-$TAG-$J.txt" | sed 's/ at 0x[0-9a-f]*//; s/^/   /' | cut -c1-80
            grep -m4 "^ *#[0-9]" "$M/err-$TAG-$J.txt" | sed "s/ 0x[0-9a-f]* / /; s#$S/##" | cut -c1-150
        else
            echo "$J: no memory warnings; $N wrong-length signatures handed to the library; exit code $RC; $(grep -h "sigVer external/pure" "$M/out-$TAG-$J.txt" | sed 's/.*vectors=/vectors=/' | cut -c1-90)"
        fi
    done
done
echo
echo "# total time $((SECONDS - T0)) s"
