#!/usr/bin/env bash
# E1 (SLH-DSA) and the HashSLH-DSA part of E7, against the current versions pinned by the published harness
# tests/slh-dsa of RatioLabsEU/pqc-field-notes (commit 5b0fb83a779f). The harness is cloned from GitHub and run
# unchanged; our vectors take the place of its own edge cases. Prints what the cross-check tables of
# vectors/e1/README.md and vectors/e7/README.md are based on.
#
# Parts (arguments; no argument: all, in this order):
#   c             C and C++ libraries, the E1 vectors and the valid and invalid HashSLH-DSA vectors:
#                 sphincsplus (ef36d20ff358), OpenSSL (354f1cf64842), BoringSSL (12cb59022ae9), wolfSSL (511ea63482eb,
#                 modes auto, no-avx512, no-avx2), liboqs 0.16.0, Botan (3a5a820fa54e), leancrypto 1.9.1, with the
#                 build options of the harness. Signing runs on all 12 parameter sets (SIGGEN_SETS), so the harness
#                 also signs its NIST sigGen vectors with the slow "s" sets.
#   c-acceptable  the acceptable HashSLH-DSA vectors, written as "valid": here a "valid rejected" or "refused by
#                 policy" is not a discrepancy, it only records what the library does. The libraries with a
#                 pre-hash interface: sphincsplus, wolfSSL, liboqs, leancrypto, BoringSSL. The builds of part c are
#                 copied if they exist.
#   languages     the other-language implementations of the harness: per library the NIST sigVer control (harness
#                 part "verify") and our four files in the place of its own cases: e-verify (valid and invalid
#                 sigVer), e-acceptable (acceptable sigVer, written as valid), e-sign-f and e-sign-s (sigGen).
#                 The slow ones skip e-sign-s and, except python-pqcrypto, the control, as in our run.
#   noble         HashSLH-DSA with @noble/post-quantum 0.7.1 (the package-lock.json of the harness), adapters/noble_hash.mjs
#   node          E1 verification files through node:crypto (the OpenSSL inside Node.js), adapters/node_crypto_slhdsa_verify.mjs
#
# The languages part runs, by default: rust-slh01 rust-slh02 rust-fips205 rust-purecrypto go-circl go-gmsm
# go-trailofbits java-bc python-pqcrypto python-slhdsa dart-pqcrypto. Set LANGS to change the list (csharp-bc and
# swift-sphincs are also accepted; they were not run with this script).
#
# Needs what the harness needs (see its README): Linux x86_64, git, curl, python3 with venv, gcc, g++, cmake, make,
# perl, autoconf, automake, libtool; for the languages rustup and cargo, a JDK, Go 1.27, Node.js and npm (the Dart SDK
# is downloaded by the harness). Everything goes under $WORK/slhdsa; nothing is installed system-wide and nothing is
# written in the repository.
#
# Usage:  bash run_slhdsa.sh [c] [c-acceptable] [languages] [noble] [node]
#         WORK=/some/dir to choose the working directory; default ${TMPDIR:-/tmp}/pqc-edge-vectors-work
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"
T0=$SECONDS
C_LIBS="sphincsplus openssl boringssl wolfssl liboqs botan leancrypto"
C_ACC_LIBS="sphincsplus wolfssl liboqs leancrypto boringssl"
LANGS="${LANGS:-rust-slh01 rust-slh02 rust-fips205 rust-purecrypto go-circl go-gmsm go-trailofbits java-bc python-pqcrypto python-slhdsa dart-pqcrypto}"

[ $# -gt 0 ] || set -- c c-acceptable languages noble node
echo "# E1 (SLH-DSA) and E7 (HashSLH-DSA) through the published harness: $*"
echo "# Machine: $(uname -sm), $(nproc) cores; $(gcc --version | head -1)"
prepare

# own_files <harness work> <prefix...>: writes c/vectors/own_<set>.txt as the concatenation of $W/text/<prefix><set>.txt
own_files() {
    local HW="$1" J p; shift
    mkdir -p "$HW/slh-dsa/c/vectors"
    for J in $ALL_SETS; do
        : >"$HW/slh-dsa/c/vectors/own_$J.txt"
        for p in "$@"; do [ -f "$W/text/$p$J.txt" ] && cat "$W/text/$p$J.txt" >>"$HW/slh-dsa/c/vectors/own_$J.txt"; done
        [ -s "$HW/slh-dsa/c/vectors/own_$J.txt" ] || die "no vectors for $J (the harness would write its own cases)"
    done
    echo "# Our vectors in the place of the harness's own cases: $(cat "$HW"/slh-dsa/c/vectors/own_*.txt | wc -l) lines in 12 parameter sets"
}

part_c() {
    local HW="$W/harness-c"
    echo; echo "################ C and C++ libraries: E1 and the valid and invalid HashSLH-DSA vectors (OWN lines)"
    own_files "$HW" "" hash_
    ( cd "$H" && WORK="$HW" SIGGEN_SETS="$ALL_SETS" bash run.sh $C_LIBS ) 2>&1 | clean
}

part_c_acceptable() {
    local HW="$W/harness-c" HA="$W/harness-c-acceptable" d
    echo; echo "################ C and C++ libraries: the acceptable HashSLH-DSA vectors, written as valid."
    echo "################ Here \"valid rejected\" and \"refused by policy\" are NOT discrepancies."
    mkdir -p "$HA/slh-dsa/c"
    for d in libs sphincsplus-fips205 acvp sources; do
        [ -e "$HW/slh-dsa/c/$d" ] && [ ! -e "$HA/slh-dsa/c/$d" ] && cp -a "$HW/slh-dsa/c/$d" "$HA/slh-dsa/c/" \
            && echo "# copied the builds of part c: \$WORK/slhdsa/harness-c/slh-dsa/c/$d"
    done
    own_files "$HA" hash_acceptable_
    ( cd "$H" && WORK="$HA" SIGGEN_SETS="$ALL_SETS" bash run.sh $C_ACC_LIBS ) 2>&1 | clean
}

# Other languages: the harness's vectors are made once (its own l_init and l_vectors, from languages.sh), then for each
# of our files the directory own/ is filled with it and the harness is run with PARTS=own.
part_languages() {
    local LH="$W/harness-languages" LV lib p parts
    LV="$LH/slh-dsa/languages/vectors"
    echo; echo "################ Other languages"
    if [ ! -f "$LV/.done" ]; then
        ( cd "$H" && HERE="$H" WORK="$LH" W="$LH/slh-dsa" && . ./languages.sh && l_init >/dev/null && l_vectors ) 2>&1 | clean \
            || die "could not prepare the harness's vectors"
    fi
    mkdir -p "$LV/own-harness"; [ -n "$(ls "$LV/own-harness")" ] || cp "$LV"/own/*.txt "$LV/own-harness/"
    for lib in $LANGS; do
        case "$lib" in
            python-slhdsa|dart-pqcrypto|swift-sphincs) parts="e-verify e-acceptable e-sign-f" ;;
            python-pqcrypto) parts="verify e-verify e-acceptable e-sign-f" ;;
            *) parts="verify e-verify e-acceptable e-sign-f e-sign-s" ;;
        esac
        echo; echo "################ $lib"
        for p in $parts; do
            if [ "$p" = verify ]; then
                echo "#### control: the NIST ACVP sigVer vectors (harness part \"verify\")"
                ( cd "$H" && WORK="$LH" PARTS=verify bash run.sh "$lib" ) 2>&1 | clean
            else
                rm -f "$LV"/own/*.txt; cp "$W/text-languages/$p"/*.txt "$LV/own/"
                case "$p" in
                    e-verify) echo "#### our file e-verify: E1 and HashSLH-DSA sigVer, valid and invalid ($(cat "$LV"/own/*.txt | wc -l) lines)" ;;
                    e-acceptable) echo "#### our file e-acceptable: HashSLH-DSA sigVer, acceptable, written as valid ($(cat "$LV"/own/*.txt | wc -l) lines); a rejection here is NOT a discrepancy" ;;
                    e-sign-f) echo "#### our file e-sign-f: E1 and HashSLH-DSA sigGen, \"f\" sets ($(cat "$LV"/own/*.txt | wc -l) lines)" ;;
                    e-sign-s) echo "#### our file e-sign-s: E1 and HashSLH-DSA sigGen, \"s\" sets ($(cat "$LV"/own/*.txt | wc -l) lines)" ;;
                esac
                ( cd "$H" && WORK="$LH" PARTS=own bash run.sh "$lib" ) 2>&1 | clean
            fi
        done
    done
    rm -f "$LV"/own/*.txt; cp "$LV"/own-harness/*.txt "$LV/own/"     # the harness's own cases back in place
}

part_noble() {
    local D="$W/noble"
    echo; echo "################ HashSLH-DSA with @noble/post-quantum (verification, and deterministic signing compared byte for byte)"
    mkdir -p "$D" && cp "$H/js/package.json" "$H/js/package-lock.json" "$D/"
    [ -d "$D/node_modules/@noble/post-quantum" ] || ( cd "$D" && npm ci --ignore-scripts --no-audit --no-fund ) >"$W/logs/npm-noble.log" 2>&1 \
        || { echo "## npm ci failed"; tail -5 "$W/logs/npm-noble.log"; return; }
    echo "# node $(node --version); $(cd "$D" && node -e 'const l=require("./package-lock.json").packages; for (const [k,v] of Object.entries(l)) if (k) process.stdout.write(k.replace("node_modules/","")+" "+v.version+" ")')"
    node "$AD/noble_hash.mjs" "$D/node_modules" "$ROOT"/vectors/e7/hash_slh_dsa_*.json 2>&1
}

part_node() {
    echo; echo "################ E1 verification through node:crypto (a quick first pass)"
    echo "# node $(node --version), OpenSSL $(node -p process.versions.openssl)"
    node "$AD/node_crypto_slhdsa_verify.mjs" "$ROOT"/vectors/e1/*_verify*_test.json 2>&1
}

for a in "$@"; do
    t=$SECONDS
    case "$a" in
        c) part_c ;;
        c-acceptable) part_c_acceptable ;;
        languages) part_languages ;;
        noble) part_noble ;;
        node) part_node ;;
        *) echo "## unknown part: $a"; continue ;;
    esac
    echo "# part $a: $((SECONDS - t)) s"
done
echo
echo "# total time $((SECONDS - T0)) s"
