#!/usr/bin/env bash
# E1 (SLH-DSA) and the valid and invalid HashSLH-DSA vectors of E7, against earlier released versions of the C
# libraries, through the published harness tests/slh-dsa of RatioLabsEU/pqc-field-notes (commit 5b0fb83a779f).
#
# The harness code is not changed: in a private copy under $WORK, only the commits it pins are replaced (the lines
# C_OPENSSL_COMMIT, C_WOLFSSL_COMMIT, C_LIBOQS_COMMIT, C_BOTAN_COMMIT and C_LEANCRYPTO of run.sh), and our vectors are
# given to it in the place of its own edge cases (c/vectors/own_<set>.txt). The versions:
#
#   OpenSSL     3.5.0 (tag openssl-3.5.0, 636dfadc70ce)
#   wolfSSL     5.9.1 (tag v5.9.1-stable, 1d363f3adceb); with the harness's configure options this version does not
#               build, and the harness says so
#   liboqs      0.15.0 (97f6b86b1b6d)
#   Botan       3.6.0 (76a8996c6246)
#   leancrypto  1.7.0 (the harness names its adapter "leancrypto 1.9.1" in every line; the library is 1.7.0)
#   sphincsplus the same commit as the harness (ef36d20ff358), the baseline
#
# BoringSSL is not run (the harness pins one commit of its development branch). sigGen runs on the harness's default
# SIGGEN_SETS: the six "f" sets and SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s, so our signing vectors of the other
# four "s" sets are not run here.
#
# Needs: as the C part of the harness (Linux x86_64, git, curl, python3 with venv, gcc, g++, cmake, make, perl,
# autoconf, automake, libtool). Everything goes under $WORK/slhdsa; nothing is installed system-wide and nothing is
# written in the repository.
#
# Usage:  bash run_slhdsa_older.sh [library ...]   (default: sphincsplus openssl wolfssl liboqs botan leancrypto)
#         WORK=/some/dir to choose the working directory;
#         default ${TMPDIR:-/tmp}/pqc-edge-vectors-work. Builds are kept: a second run rebuilds only what is missing.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
. "$(cd "$(dirname "$0")" && pwd)/common.sh"
T0=$SECONDS
OLD_OPENSSL=636dfadc70ce26f2473870570bfd9ec352806b1d    # openssl-3.5.0
OLD_WOLFSSL=1d363f3adceba9d1478230ede476a37b0dcdef24    # v5.9.1-stable
OLD_LIBOQS=97f6b86b1b6d109cfd43cf276ae39c2e776aed80     # 0.15.0
OLD_BOTAN=76a8996c624624f5bb68fe224554cb58ad860371      # 3.6.0
OLD_LEANCRYPTO=1.7.0
LIBS="${*:-sphincsplus openssl wolfssl liboqs botan leancrypto}"

echo "# E1 (SLH-DSA) and E7 (HashSLH-DSA, valid and invalid) through the published harness, earlier library versions"
echo "# Machine: $(uname -sm), $(nproc) cores; $(gcc --version | head -1)"
prepare

C="$W/harness-older-code"; HW="$W/harness-older"
rm -rf "$C"; mkdir -p "$C"
( cd "$W/pqc-field-notes/tests" && tar cf - --exclude=results slh-dsa major-libraries ) | ( cd "$C" && tar xf - )
S="$C/slh-dsa/run.sh"
sed -i "s/^C_OPENSSL_COMMIT=.*/C_OPENSSL_COMMIT=$OLD_OPENSSL/; s/^C_WOLFSSL_COMMIT=.*/C_WOLFSSL_COMMIT=$OLD_WOLFSSL/;
        s/^C_LIBOQS_COMMIT=.*/C_LIBOQS_COMMIT=$OLD_LIBOQS/; s/^C_BOTAN_COMMIT=.*/C_BOTAN_COMMIT=$OLD_BOTAN/;
        s/^C_LEANCRYPTO=.*/C_LEANCRYPTO=$OLD_LEANCRYPTO/" "$S"
echo "# Private copy of the harness, with only these lines changed (diff against the published run.sh):"
diff "$W/pqc-field-notes/tests/slh-dsa/run.sh" "$S" | grep '^>' | cut -c1-100 | sed 's/^>/#  /'

mkdir -p "$HW/slh-dsa/c/vectors"
for J in $ALL_SETS; do
    cat "$W/text/$J.txt" "$W/text/hash_$J.txt" >"$HW/slh-dsa/c/vectors/own_$J.txt"
done
echo "# Our vectors in the place of the harness's own cases: $(cat "$HW"/slh-dsa/c/vectors/own_*.txt | wc -l) lines in 12 parameter sets"
echo
( cd "$C/slh-dsa" && WORK="$HW" bash run.sh $LIBS ) 2>&1 | clean
echo
echo "# total time $((SECONDS - T0)) s"
