#!/usr/bin/env bash
# E9 (LMS and HSS verification): runs the 1,356 vectors of vectors/e9 against seven builds and prints the tables of
# vectors/e9/README.md (section "Cross-checks", first table).
#
#   hash-sigs-master   github.com/cisco/hash-sigs, main branch at 77688282cbfc (RFC 8554 sets only), hss_verify.a;
#                      the adapter is compiled with -DONLY_RFC8554: top-level keys of RFC 9858 sets are not passed
#   hash-sigs-192      the same repository, branch 192 at d711fa7c8a7a (RFC 8554 and RFC 9858 sets)
#   BouncyCastle-1.87  bcprov-jdk18on 1.87 from Maven Central, lightweight API (HSSPublicKeyParameters, HSSSigner)
#   Botan              github.com/randombit/botan at 3a5a820fa54e (3.14.1 development), configure.py --minimized-build
#                      --enable-modules=hss_lms,sha2_32,shake,sha3 --disable-shared-library, "make libs"
#   OpenSSL-master     github.com/openssl/openssl master at 354f1cf64842 (4.2.0-dev), ./Configure enable-lms no-shared
#                      no-tests no-docs no-module (LMS is disabled by default), "make build_libs". OpenSSL has LMS
#                      verification only (no HSS): only vectors with L = 1 and Nspk = 0 are passed, without the
#                      4-byte prefixes
#   pyhsslms-2.0.0     pyhsslms 2.0.0, the wheel from PyPI (sha256 pinned below)
#   pyhsslms-2.0.1     pyhsslms 2.0.1, the wheel from PyPI (sha256 pinned below)
#
# Adapters in adapters/ (one line per vector in, "<id> <status>" out); adapters/cross_lms.py runs them and prints the
# tables. hash-sigs takes SHA-256 from the system libcrypto (libssl-dev).
#
# Needs: Linux x86_64, git, curl, make, gcc, g++ (C++20), perl, python3 (3.8 or later), a JDK (javac, java),
# libssl-dev. Everything is downloaded and built under $WORK/lms; nothing is installed system-wide and nothing is
# written in the repository.
#
# Usage:  bash run_lms.sh            (WORK=/some/dir to choose the working directory;
#                                     default ${TMPDIR:-/tmp}/pqc-edge-vectors-work)
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1     # no __pycache__ in the repository
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
W="$WORK/lms"; SRC="$W/src"; BIN="$W/bin"; RES="$W/results"
mkdir -p "$SRC" "$BIN" "$RES" "$W/bc" "$W/py" "$W/logs"
AD="$HERE/adapters"
JOBS="$(nproc)"
T0=$SECONDS

HASHSIGS_MASTER=77688282cbfc0070f5355efeae8d2ea2f57b9168
HASHSIGS_192=d711fa7c8a7a00e234dc4d58af05abd71f7181a5
BOTAN=3a5a820fa54e259bb5f7656cbe9604fad8fa4bbd
OPENSSL=354f1cf64842dc03f30a97a3a4fd8a7b48e40807
BC_VERSION=1.87
BC_SHA256=12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
PYHSSLMS_200=pyhsslms-2.0.0-py2.py3-none-any.whl
PYHSSLMS_200_SHA256=1d9718213b2e7b91649bc81ee0ec5c23c9c30d7a4494c0223935ca1fd275c083
PYHSSLMS_201=pyhsslms-2.0.1-py3-none-any.whl
PYHSSLMS_201_SHA256=78e596b09f7c034788d99951595ff8f5c2f88e5a76a5904af7b837ef71f56219

die() { echo "## $*"; exit 1; }
rel() { echo "${1#"$WORK"/}"; }     # paths are printed relative to $WORK

# fetch_commit <url> <dir> <full commit>: shallow fetch of a single commit.
fetch_commit() {
    if [ -d "$2/.git" ]; then
        [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || die "$(rel "$2") is at another commit; remove it"
        return 0
    fi
    mkdir -p "$2" && git -C "$2" init -q && git -C "$2" remote add origin "$1" \
        && git -C "$2" fetch -q --depth 1 origin "$3" && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD \
        || die "could not fetch $1 at $3"
}

echo "# E9 (LMS/HSS verification) against hash-sigs, Bouncy Castle, Botan, OpenSSL and pyhsslms"
echo "# Machine: $(uname -sm), $JOBS cores; $(gcc --version | head -1); $(java -version 2>&1 | head -1); $(python3 --version)"
echo "# Vectors: vectors/e9, sha256 of the 21 files (sorted): $(cd "$ROOT/vectors/e9" && sha256sum *_verify_test.json | sha256sum | cut -c1-16)"

# ---- sources and builds (build output in $WORK/lms/logs) -------------------------------------------------------------
echo "== sources"
fetch_commit https://github.com/cisco/hash-sigs.git "$SRC/hash-sigs" "$HASHSIGS_MASTER"
fetch_commit https://github.com/cisco/hash-sigs.git "$SRC/hash-sigs-192" "$HASHSIGS_192"
fetch_commit https://github.com/randombit/botan.git "$SRC/botan" "$BOTAN"
fetch_commit https://github.com/openssl/openssl.git "$SRC/openssl" "$OPENSSL"
echo "   hash-sigs master $(git -C "$SRC/hash-sigs" rev-parse --short=12 HEAD), hash-sigs 192 $(git -C "$SRC/hash-sigs-192" rev-parse --short=12 HEAD)," \
     "Botan $(git -C "$SRC/botan" rev-parse --short=12 HEAD), OpenSSL $(git -C "$SRC/openssl" rev-parse --short=12 HEAD)"

echo "== builds"
t=$SECONDS
for d in hash-sigs hash-sigs-192; do
    [ -f "$SRC/$d/hss_verify.a" ] || make -s -C "$SRC/$d" hss_verify.a >"$W/logs/make-$d.log" 2>&1 || die "$d does not build (logs/make-$d.log)"
done
if [ ! -f "$SRC/botan/libbotan-3.a" ]; then
    ( cd "$SRC/botan" && python3 configure.py --minimized-build --enable-modules=hss_lms,sha2_32,shake,sha3 \
          --disable-shared-library --without-documentation >"$W/logs/botan-configure.log" 2>&1 \
      && make -j"$JOBS" libs >"$W/logs/botan-make.log" 2>&1 ) || die "Botan does not build (logs/botan-*.log)"
fi
grep -m1 "Configuring to build Botan" "$W/logs/botan-configure.log" 2>/dev/null | sed 's/.*INFO: /   Botan: /'
if [ ! -f "$SRC/openssl/libcrypto.a" ]; then
    ( cd "$SRC/openssl" && ./Configure enable-lms no-shared no-tests no-docs no-module >"$W/logs/openssl-configure.log" 2>&1 \
      && make -j"$JOBS" build_libs >"$W/logs/openssl-make.log" 2>&1 ) || die "OpenSSL does not build (logs/openssl-*.log)"
fi
echo "   OpenSSL $(grep -m1 -o 'OPENSSL_FULL_VERSION_STR "[^"]*"' "$SRC/openssl/include/openssl/opensslv.h" | cut -d'"' -f2)," \
     "configured with: $(awk '/"perlargv" => \[/{f=1; next} f && /\]/{exit} f' "$SRC/openssl/configdata.pm" | tr -d ' ",' | tr '\n' ' ')"
echo "   libraries built or found in $((SECONDS - t)) s"

echo "== downloads"
J="$W/bc/bcprov-jdk18on-$BC_VERSION.jar"; U="https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/$BC_VERSION"
[ -f "$J" ] || curl -sSfL -o "$J" "$U/$(basename "$J")" || die "could not download $(basename "$J")"
[ "$(sha256sum "$J" | cut -c1-64)" = "$BC_SHA256" ] || die "$(basename "$J"): sha256 is not the pinned one"
echo "   $(basename "$J") from Maven Central: sha256 $BC_SHA256 (pinned);" \
     "sha1 $([ "$(sha1sum "$J" | cut -c1-40)" = "$(curl -sSfL "$U/$(basename "$J").sha1" | cut -c1-40)" ] && echo matches || echo 'DOES NOT MATCH') the published .sha1"
for x in "2.0.0 $PYHSSLMS_200 $PYHSSLMS_200_SHA256 py2.py3" "2.0.1 $PYHSSLMS_201 $PYHSSLMS_201_SHA256 py3"; do
    set -- $x
    F="$W/py/$2"; D="$W/py/pyhsslms-$1"
    [ -f "$F" ] || curl -sSfL -o "$F" "https://files.pythonhosted.org/packages/$4/p/pyhsslms/$2" || die "could not download $2"
    [ "$(sha256sum "$F" | cut -c1-64)" = "$3" ] || die "$2: sha256 is not the pinned one"
    rm -rf "$D"; python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$F" "$D" || die "could not unpack $2"
    echo "   $2 from PyPI: sha256 $3 (pinned)"
done

# ---- adapters --------------------------------------------------------------------------------------------------------
echo "== adapters"
cc_or_die() { "$@" 2>"$W/logs/adapter.log" || { cat "$W/logs/adapter.log"; die "an adapter does not build"; }; }
cc_or_die gcc -O2 -DONLY_RFC8554 -I"$SRC/hash-sigs" -I"$AD" "$AD/lms_hashsigs.c" "$SRC/hash-sigs/hss_verify.a" -lcrypto -o "$BIN/lms_hashsigs"
cc_or_die gcc -O2 -I"$SRC/hash-sigs-192" -I"$AD" "$AD/lms_hashsigs.c" "$SRC/hash-sigs-192/hss_verify.a" -lcrypto -o "$BIN/lms_hashsigs192"
cc_or_die g++ -std=c++20 -O2 -I"$SRC/botan/build/include/public" -I"$AD" "$AD/lms_botan.cpp" "$SRC/botan/libbotan-3.a" -lpthread -o "$BIN/lms_botan"
cc_or_die gcc -O2 -I"$SRC/openssl/include" -I"$AD" "$AD/lms_openssl.c" "$SRC/openssl/libcrypto.a" -lpthread -ldl -o "$BIN/lms_openssl"
rm -rf "$BIN/java-bc-$BC_VERSION"; mkdir -p "$BIN/java-bc-$BC_VERSION"
cc_or_die javac -cp "$J" -d "$BIN/java-bc-$BC_VERSION" "$AD/LmsBc.java"
echo "   built: lms_hashsigs (master, -DONLY_RFC8554), lms_hashsigs192, lms_botan, lms_openssl, LmsBc"

# ---- the cross-check -------------------------------------------------------------------------------------------------
echo "== cross-check"
echo "versions: hash-sigs master ${HASHSIGS_MASTER:0:12}, hash-sigs 192 ${HASHSIGS_192:0:12}, botan ${BOTAN:0:12}," \
     "openssl ${OPENSSL:0:12}, bcprov $BC_VERSION, pyhsslms 2.0.0 and 2.0.1 (PyPI wheels)"
cd "$WORK" || die "no work directory"
python3 -u "$AD/cross_lms.py" "$ROOT/vectors/e9" "lms/results" \
  "hash-sigs-master=$BIN/lms_hashsigs {txt}" \
  "hash-sigs-192=$BIN/lms_hashsigs192 {txt}" \
  "BouncyCastle-$BC_VERSION=java -cp $BIN/java-bc-$BC_VERSION:$J LmsBc {txt}" \
  "Botan=$BIN/lms_botan {txt}" \
  "OpenSSL-master=$BIN/lms_openssl {txt}" \
  "pyhsslms-2.0.0=python3 $AD/lms_pyhsslms.py $W/py/pyhsslms-2.0.0 {txt} 2.0.0" \
  "pyhsslms-2.0.1=python3 $AD/lms_pyhsslms.py $W/py/pyhsslms-2.0.1 {txt} 2.0.1"
echo
echo "# per-vector results: \$WORK/lms/results/res_<implementation>.txt; total time $((SECONDS - T0)) s"
