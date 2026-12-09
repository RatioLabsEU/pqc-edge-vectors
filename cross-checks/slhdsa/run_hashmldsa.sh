#!/usr/bin/env bash
# E7, HashML-DSA: the verification vectors (vectors/e7/hash_ml_dsa_*_verify_test.json) against wolfSSL and SymCrypt,
# and the verification and signing vectors against @noble/post-quantum. Prints the HashML-DSA rows of the table in
# vectors/e7/README.md.
#
#   wolfSSL     development branch at 511ea63482eb, wc_MlDsaKey_VerifyCtxHash; built as the ML-DSA build of
#               tests/major-libraries/run.sh of RatioLabsEU/pqc-field-notes: ./configure --enable-intelasm
#               --enable-mldsa --enable-static --disable-shared --disable-examples --disable-crypttests
#   SymCrypt    286762b7730e, SymCryptHashMlDsaVerify; cmake RelWithDebInfo, SYMCRYPT_FIPS_BUILD=OFF,
#               SYMCRYPT_FIPS_POSTPROCESS=OFF (also as tests/major-libraries/run.sh)
#   noble       @noble/post-quantum 0.7.1 with @noble/hashes 2.4.0 (the package-lock.json of tests/slh-dsa/js of
#               RatioLabsEU/pqc-field-notes at 5b0fb83a779f); deterministic signatures compared byte for byte
#
# The C programs (adapters/hashmldsa_core.h with hashmldsa_wolfssl.c or hashmldsa_symcrypt.c) receive PH(M) already
# computed by adapters/to_text.py with generators/mldsa_ref.py. "valid" must be accepted and "invalid" rejected;
# "acceptable" (a hash weaker than the parameter set, or a SHAKE256 output length by convention) is only counted:
# accepted, rejected, or refused (an argument error: the library does not get to verify).
#
# Needs: Linux x86_64, git, curl, gcc, make, cmake, autoconf, automake, libtool, python3, Node.js and npm.
# Everything goes under $WORK/slhdsa; nothing is installed system-wide and nothing is written in the repository.
#
# Usage:  bash run_hashmldsa.sh [wolfssl] [symcrypt] [noble]      (no arguments: all three)
#         WORK=/some/dir to choose the working directory; default ${TMPDIR:-/tmp}/pqc-edge-vectors-work
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"
T0=$SECONDS
WOLFSSL_COMMIT=511ea63482eb3e3a226f0ce05ae595e6e35e5f4d
SYMCRYPT_COMMIT=286762b7730e2b780678f5ab11fef2b1bad639e0
L="$W/hashmldsa"; X="$L/bin"; mkdir -p "$L" "$X"

[ $# -gt 0 ] || set -- wolfssl symcrypt noble
echo "# E7, HashML-DSA: $*"
echo "# Machine: $(uname -sm), $(nproc) cores; $(gcc --version | head -1)"
prepare

run_wolfssl() {
    local S="$L/wolfssl" I="$L/wolfssl/_inst" P
    echo; echo "== wolfSSL"
    fetch_commit https://github.com/wolfSSL/wolfssl.git "$S" "$WOLFSSL_COMMIT"
    if [ ! -f "$I/lib/libwolfssl.a" ]; then
        ( cd "$S" && ./autogen.sh >_autogen.log 2>&1 && ./configure --enable-intelasm --enable-mldsa --enable-static --disable-shared \
              --disable-examples --disable-crypttests --prefix="$I" >_configure.log 2>&1 && make -j"$(nproc)" install >_make.log 2>&1 ) \
            || { echo "## wolfSSL does not build: $(grep -m2 -i error "$S/_configure.log" "$S/_make.log" | cut -c1-200)"; return; }
    fi
    echo "   commit $(git -C "$S" rev-parse --short=12 HEAD)"
    gcc -O2 -w -I"$I/include" -I"$AD" "$AD/hashmldsa_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$X/hm_wolfssl" 2>"$X/hm_wolfssl.log" \
        || { echo "## the adapter does not build:"; grep -m5 -E 'error|undefined' "$X/hm_wolfssl.log" | sed "s|$WORK|\$WORK|g"; return; }
    for P in 44 65 87; do "$X/hm_wolfssl" "$W/text/hashmldsa_$P.txt" "$P"; done
}

run_symcrypt() {
    local S="$L/SymCrypt" B="$L/SymCrypt/_build" P
    echo; echo "== SymCrypt"
    fetch_commit https://github.com/microsoft/SymCrypt.git "$S" "$SYMCRYPT_COMMIT"
    if [ ! -f "$B/lib/libsymcrypt_common.a" ]; then
        { cmake -S "$S" -B "$B" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DSYMCRYPT_FIPS_BUILD=OFF -DSYMCRYPT_FIPS_POSTPROCESS=OFF >"$S/_cmake.log" 2>&1 \
          && cmake --build "$B" -j"$(nproc)" --target symcrypt_common symcrypt_mlkem symcrypt_posixusermode >"$S/_make.log" 2>&1; } \
            || { echo "## SymCrypt does not build: $(grep -m2 -E 'error|Error' "$S/_cmake.log" "$S/_make.log" | cut -c1-200)"; return; }
    fi
    echo "   commit $(git -C "$S" rev-parse --short=12 HEAD), RelWithDebInfo, non-FIPS"
    gcc -O2 -w -I"$S/inc" -I"$B/inc" -I"$AD" "$AD/hashmldsa_symcrypt.c" -Wl,--start-group "$B"/lib/libsymcrypt_common.a \
        $(ls "$B"/lib/libsymcrypt_mlkem.a 2>/dev/null) "$B"/lib/libsymcrypt_posixusermode.a -Wl,--end-group -lpthread \
        -o "$X/hm_symcrypt" 2>"$X/hm_symcrypt.log" \
        || { echo "## the adapter does not build:"; grep -E 'error|undefined' "$X/hm_symcrypt.log" | sort -u | head -5 | sed "s|$WORK|\$WORK|g"; return; }
    for P in 44 65 87; do "$X/hm_symcrypt" "$W/text/hashmldsa_$P.txt" "$P"; done
}

run_noble() {
    local D="$W/noble"
    echo; echo "== @noble/post-quantum (verification, and deterministic signing compared byte for byte)"
    mkdir -p "$D" && cp "$H/js/package.json" "$H/js/package-lock.json" "$D/"
    [ -d "$D/node_modules/@noble/post-quantum" ] || ( cd "$D" && npm ci --ignore-scripts --no-audit --no-fund ) >"$W/logs/npm-noble.log" 2>&1 \
        || { echo "## npm ci failed"; tail -5 "$W/logs/npm-noble.log"; return; }
    echo "   node $(node --version); $(cd "$D" && node -e 'const l=require("./package-lock.json").packages; for (const [k,v] of Object.entries(l)) if (k) process.stdout.write(k.replace("node_modules/","")+" "+v.version+" ")')"
    node "$AD/noble_hash.mjs" "$D/node_modules" "$ROOT"/vectors/e7/hash_ml_dsa_*.json 2>&1
}

for a in "$@"; do
    case "$a" in
        wolfssl) run_wolfssl ;;
        symcrypt) run_symcrypt ;;
        noble) run_noble ;;
        *) echo "## unknown argument: $a" ;;
    esac
done
echo
echo "# total time $((SECONDS - T0)) s"
