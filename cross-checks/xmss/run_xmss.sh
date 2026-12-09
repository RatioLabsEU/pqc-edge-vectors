#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# E15 (XMSS and XMSS^MT verification) against independent implementations:
#   botan        Botan, commit 3a5a820fa54e, configure.py --minimized-build with the xmss module (XMSS only)
#   wolfssl      wolfSSL v5.9.4-stable and its main branch at commit e124e612296c, --enable-xmss (its own code)
#   liboqs       liboqs 0.15.0, 0.16.0 and 0.17.0-rc1, with OQS_ENABLE_SIG_STFL_XMSS
#   reference    the reference implementation of the authors of RFC 8391 (github.com/XMSS/xmss-reference) at commit
#                171ccbd26f09, on the valid vectors and the index-alias vectors only
#   bc           Bouncy Castle 1.87: bcprov-jdk18on-1.87.jar from Maven Central, checked against its .sha1
#   bc-main      Bouncy Castle main branch at commit 156bb51 (not released), the sources of its "core" module compiled
#                with javac; it has the fix of the padding of the 192-bit sets that 1.87 lacks
#   liboqs-asan  a control with a defect that liboqs fixed in 0.16.0: liboqs 0.15.0 and 0.16.0 built with
#                AddressSanitizer, each key and signature in a buffer of its exact length.
#
# Usage:  bash run_xmss.sh [botan] [wolfssl] [liboqs] [reference] [bc] [bc-main] [liboqs-asan]      (no arguments: all seven)
# Needs: git, curl, python3, gcc and g++ (C++20; AddressSanitizer for liboqs-asan), make, cmake, autoconf, automake,
# libtool, a JDK (javac and java). Everything is downloaded and built under $WORK/xmss (WORK defaults to
# ${TMPDIR:-/tmp}/pqc-edge-vectors-work).
# Output: standard output, and a copy in $WORK/xmss/run_xmss.log. Paths are printed relative to $WORK.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
BOTAN_URL=https://github.com/randombit/botan
BOTAN_COMMIT=3a5a820fa54e259bb5f7656cbe9604fad8fa4bbd
WOLFSSL_URL=https://github.com/wolfSSL/wolfssl.git
declare -A WOLFSSL_COMMIT=( [v5.9.4-stable]=3c5eead44904df64e6a5a1f4ebdce377d35a849a
                            [master]=e124e612296c16155627ec13fb0c67a1821d1126 )
WOLFSSL_REFS="v5.9.4-stable master"
LIBOQS_URL=https://github.com/open-quantum-safe/liboqs.git
declare -A LIBOQS_COMMIT=( [0.15.0]=97f6b86b1b6d109cfd43cf276ae39c2e776aed80
                           [0.16.0]=5a1a854b0dc9f2141bdc771c555ee60c37950183
                           [0.17.0-rc1]=7a3ace82dff5e2f70a70da49fa382eef4106c086 )
LIBOQS_TAGS="0.15.0 0.16.0 0.17.0-rc1"
LIBOQS_ASAN_TAGS="0.15.0 0.16.0"
XMSSREF_URL=https://github.com/XMSS/xmss-reference.git
XMSSREF_COMMIT=171ccbd26f098542a67eb5d2b128281c80bd71a6
BC_JAR_URL=https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar
BC_URL=https://github.com/bcgit/bc-java.git
BC_COMMIT=156bb51e412b7a2d087282b0fd53c2122a2653ef
M=$WORK/xmss; E=$ROOT/vectors/e15; R=$M/results; A=$M/adapters; T=$M/vectors_xmss.txt
mkdir -p "$R" "$A"
clean() { sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

# fetch <url> <directory> <full commit>: clone without history of the pinned commit.
fetch() {
  if [ "$(git -C "$2" rev-parse HEAD 2>/dev/null)" != "$3" ]; then
    rm -rf "$2"
    { git init -q "$2" && git -C "$2" remote add origin "$1" && git -C "$2" fetch -q --depth 1 origin "$3" \
      && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD; } || { echo "could not clone $1 at $3"; return 1; }
  fi
}

# liboqs_build <tag> <directory> [C flags]: static build with the stateful signatures (XMSS and LMS) enabled.
liboqs_build() {
  local S=$2 B=$2/_build EXTRA=()
  [ -n "${3:-}" ] && EXTRA=(-DCMAKE_C_FLAGS="$3")
  fetch "$LIBOQS_URL" "$S" "${LIBOQS_COMMIT[$1]}" || return 1
  [ -f "$B/lib/liboqs.a" ] && return 0
  { cmake -S "$S" -B "$B" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON \
      -DOQS_ENABLE_SIG_STFL_XMSS=ON -DOQS_ENABLE_SIG_STFL_LMS=ON "${EXTRA[@]}" >"$S/_cmake.log" 2>&1 \
    && cmake --build "$B" -j"$(nproc)" >"$S/_make.log" 2>&1; } || { echo "== liboqs $1: does not build: $(tail -3 "$S/_make.log" | tr '\n' ' ' | cut -c1-300)"; return 1; }
}

run_botan() {
  local S=$M/botan
  fetch "$BOTAN_URL" "$S" "$BOTAN_COMMIT" || return 1
  if [ ! -f "$S/libbotan-3.a" ]; then
    ( cd "$S" && python3 configure.py --minimized-build --enable-modules=xmss,sha2_32,sha2_64,shake,sha3,trunc_hash --disable-shared-library >"$M/botan_configure.log" 2>&1 \
      && make -j"$(nproc)" libs >"$M/botan_make.log" 2>&1 ) || { echo "== Botan: does not build: $(tail -2 "$M/botan_make.log" "$M/botan_configure.log" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"; return 1; }
  fi
  g++ -std=c++20 -O2 -I"$S/build/include/public" -I"$A" "$A/xmss_botan.cpp" "$S/libbotan-3.a" -lpthread -o "$M/xmss_botan" 2>"$R/botan.cc.log" \
    || { echo "== Botan: the adapter does not build: $(grep -m2 error "$R/botan.cc.log" | cut -c1-200)"; return 1; }
  "$M/xmss_botan" "$T" > "$R/botan.txt" 2>&1
  python3 -I "$HERE/compare.py" "$T" "$R/botan.txt" "Botan $(git -C "$S" rev-parse --short=12 HEAD)" "$E"
}

run_wolfssl() {
  local REF S I
  for REF in $WOLFSSL_REFS; do
    S=$M/wolfssl-$REF; I=$S/_inst
    fetch "$WOLFSSL_URL" "$S" "${WOLFSSL_COMMIT[$REF]}" || continue
    if [ ! -f "$I/lib/libwolfssl.a" ]; then
      ( cd "$S" && ./autogen.sh >_autogen.log 2>&1 && ./configure --prefix="$I" --enable-static --disable-shared --enable-xmss --disable-examples --disable-crypttests >_configure.log 2>&1 \
        && make -j"$(nproc)" >_make.log 2>&1 && make install >_install.log 2>&1 ) \
        || { echo "== wolfSSL $REF: does not build: $(grep -m2 -i error "$S/_configure.log" "$S/_make.log" | cut -c1-200 | tr '\n' ' ')"; continue; }
    fi
    gcc -O2 -w -I"$I/include" -I"$A" "$A/xmss_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$M/xmss_wolfssl_$REF" 2>"$R/wolfssl.cc.log" \
      || { echo "== wolfSSL $REF: the adapter does not build: $(grep -m2 error "$R/wolfssl.cc.log" | cut -c1-200)"; continue; }
    "$M/xmss_wolfssl_$REF" "$T" > "$R/wolfssl_$REF.txt" 2>&1
    python3 -I "$HERE/compare.py" "$T" "$R/wolfssl_$REF.txt" "wolfSSL $REF ($(git -C "$S" rev-parse --short=12 HEAD))" "$E"
  done
}

run_liboqs() {
  local TAG S B
  for TAG in $LIBOQS_TAGS; do
    S=$M/liboqs-$TAG; B=$S/_build
    liboqs_build "$TAG" "$S" || continue
    gcc -O2 -w -I"$B/include" -I"$A" "$A/xmss_liboqs.c" "$B/lib/liboqs.a" -lm -lpthread -o "$M/xmss_liboqs_$TAG" 2>"$R/liboqs.cc.log" \
      || { echo "== liboqs $TAG: the adapter does not build: $(grep -m2 error "$R/liboqs.cc.log" | cut -c1-200)"; continue; }
    "$M/xmss_liboqs_$TAG" "$T" > "$R/liboqs_$TAG.txt" 2>&1
    python3 -I "$HERE/compare.py" "$T" "$R/liboqs_$TAG.txt" "liboqs $TAG ($(git -C "$S" log -1 --format=%h); $(grep -c 'OQS_ENABLE_SIG_STFL_xmss[a-z0-9_]* 1' "$B/include/oqs/oqsconfig.h") XMSS and XMSS^MT parameter sets enabled)" "$E"
  done
}

run_bc() {
  local J=$M/bc/bcprov-jdk18on-1.87.jar SUM
  mkdir -p "$M/bc"
  if [ ! -f "$J" ]; then
    curl -sSfL -o "$J.part" "$BC_JAR_URL" && curl -sSfL -o "$J.sha1" "$BC_JAR_URL.sha1" || { echo "== Bouncy Castle 1.87: could not download"; rm -f "$J.part"; return 1; }
    SUM=$(sha1sum "$J.part" | cut -c1-40)
    [ "$SUM" = "$(cut -c1-40 "$J.sha1")" ] || { echo "== Bouncy Castle 1.87: SHA-1 $SUM does not match $BC_JAR_URL.sha1"; rm -f "$J.part"; return 1; }
    mv "$J.part" "$J"
  fi
  echo "# bcprov-jdk18on-1.87.jar from Maven Central, SHA-1 $(sha1sum "$J" | cut -c1-40) (the same as its .sha1 file)"
  mkdir -p "$M/bc/classes"
  javac -cp "$J" -d "$M/bc/classes" "$A/XmssBc.java" 2>"$R/bc.cc.log" || { echo "== Bouncy Castle: the adapter does not build: $(head -3 "$R/bc.cc.log" | cut -c1-200)"; return 1; }
  java -cp "$M/bc/classes:$J" XmssBc "$T" > "$R/bc.txt" 2>&1
  python3 -I "$HERE/compare.py" "$T" "$R/bc.txt" "Bouncy Castle 1.87 ($(java -version 2>&1 | head -1))" "$E"
}

run_bc_main() {
  # Its build system needs several Java versions, so it is not used: the sources of the "core" module
  # (core/src/main/java), where XMSSSigner, XMSSMTSigner and their parameters are, are compiled with javac. The adapter
  # uses nothing else.
  local S=$M/bc-java O=$M/bc-main-classes
  fetch "$BC_URL" "$S" "$BC_COMMIT" || return 1
  echo "# Bouncy Castle, main branch · commit $(git -C "$S" log -1 --format='%h of %cs') · $(javac -version 2>&1)"
  grep -n "toByte(i, 24)\|prefixSize" "$S/core/src/main/java/org/bouncycastle/crypto/signers/xmss/KeyedHashFunctions.java" | head -3 | cut -c1-160
  if [ ! -f "$O/org/bouncycastle/crypto/signers/XMSSSigner.class" ]; then
    rm -rf "$O"; mkdir -p "$O"; find "$S/core/src/main/java" -name '*.java' > "$M/bc_sources.txt"
    echo "core sources: $(wc -l < "$M/bc_sources.txt")"
    javac -nowarn -encoding UTF-8 -d "$O" @"$M/bc_sources.txt" > "$R/bc_main_javac.log" 2>&1 || { echo "does not build: $(grep -m3 'error' "$R/bc_main_javac.log" | cut -c1-200)"; return 1; }
  fi
  mkdir -p "$M/bc-main-adapter"
  javac -cp "$O" -d "$M/bc-main-adapter" "$A/XmssBc.java" 2>"$R/bc_main.cc.log" || { echo "the adapter does not build: $(head -3 "$R/bc_main.cc.log" | cut -c1-200)"; return 1; }
  java -cp "$M/bc-main-adapter:$O" XmssBc "$T" > "$R/bc_main.txt" 2>&1
  python3 -I "$HERE/compare.py" "$T" "$R/bc_main.txt" "Bouncy Castle, main branch $(git -C "$S" log -1 --format=%h) (core classes compiled with javac)" "$E"
}

run_liboqs_asan() {
  # A control with a defect that liboqs fixed in 0.16.0. The adapter passes each key and each signature in a buffer of
  # its exact length. The run does not stop at the first report (-fsanitize-recover): every vector with a report is
  # listed.
  local SAN="-fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer -g" TAG S B
  echo "# E15 against liboqs with AddressSanitizer · $(gcc --version | head -1)"
  for TAG in $LIBOQS_ASAN_TAGS; do
    S=$M/liboqs-asan-$TAG; B=$S/_build
    liboqs_build "$TAG" "$S" "$SAN" || continue
    echo; echo "########## liboqs $TAG ($(git -C "$S" log -1 --format='%h %cs'); $(grep -c 'OQS_ENABLE_SIG_STFL_xmss[a-z0-9_]* 1' "$B/include/oqs/oqsconfig.h") XMSS and XMSS^MT parameter sets enabled)"
    gcc -O1 -w $SAN -I"$B/include" -I"$A" "$A/xmss_liboqs.c" "$B/lib/liboqs.a" -lm -lpthread -o "$M/xmss_liboqs_asan_$TAG" 2>"$R/liboqs_asan.cc.log" \
      || { echo "the adapter does not build: $(grep -m2 error "$R/liboqs_asan.cc.log" | cut -c1-200)"; continue; }
    XMSS_TRACE=1 ASAN_OPTIONS=halt_on_error=0:detect_leaks=0:suppress_equal_pcs=0 "$M/xmss_liboqs_asan_$TAG" "$T" > "$R/liboqs_asan_$TAG.txt" 2> "$R/liboqs_asan_$TAG.err"
    python3 -I "$HERE/compare.py" "$T" "$R/liboqs_asan_$TAG.txt" "liboqs $TAG with AddressSanitizer" "$E" | cut -c1-260
    python3 -I - "$R/liboqs_asan_$TAG.err" "$E" <<'PY'
import collections, glob, json, os, re, sys
err, E = sys.argv[1:3]
info = {}
for path in glob.glob(os.path.join(E, "*_verify_test.json")):
    short = os.path.basename(path).replace("_verify_test.json", "")
    for g in json.load(open(path, encoding="utf-8"))["testGroups"]:
        for t in g["tests"]:
            info["%s#%d" % (short, t["tcId"])] = (t["flags"][-1], t["comment"])
cur, hits, first, access = None, collections.OrderedDict(), {}, {}
for l in open(err, encoding="utf-8", errors="replace"):
    if l.startswith("VEC "):
        cur = l.split()[1]
    elif "ERROR: AddressSanitizer" in l and cur:
        hits.setdefault(cur, re.sub(r" on address.*", "", l.split("AddressSanitizer: ")[1].strip()))
    elif cur in hits and cur not in access and re.match(r"(READ|WRITE) of size \d+", l):
        access[cur] = " ".join(l.split()[:4])
    elif cur in hits and cur not in first and re.match(r"\s+#\d+ .* in (xmss|OQS)", l):
        first[cur] = re.sub(r".* in ", "", l.strip()).split(" /")[0]
print("   memory-checker reports: %d vectors" % len(hits))
by = collections.Counter((info[v][0], hits[v] + ", " + access.get(v, "access not printed"), first.get(v, "")) for v in hits)
for (flag, kind, fn), n in sorted(by.items()):
    print("   %3d  %-18s %s  %s" % (n, flag, kind, fn))
for v in hits:
    print("      %s  %s" % (v, info[v][1][:110]))
PY
  done
}
# The reference implementation of the authors of RFC 8391, on the valid vectors and the index-alias vectors only:
# the ones that bear on what an out-of-range index does. It is not given malformed keys or signatures.
run_reference() {
  local S=$M/xmss-reference
  fetch "$XMSSREF_URL" "$S" "$XMSSREF_COMMIT" || return 1
  python3 -I - "$T" "$E" > "$M/vectors_xmss_reference.txt" <<'PY'
import glob, json, os, sys
keep = set()
for path in glob.glob(os.path.join(sys.argv[2], "*_verify_test.json")):
    short = os.path.basename(path).replace("_verify_test.json", "")
    for g in json.load(open(path, encoding="utf-8"))["testGroups"]:
        for t in g["tests"]:
            if t["result"] == "valid" or "LeafIndexAlias" in t["flags"]:
                keep.add("%s#%d" % (short, t["tcId"]))
for l in open(sys.argv[1]):
    if l.split()[0] in keep:
        sys.stdout.write(l)
PY
  gcc -O2 -w -I"$S" -I"$A" "$A/xmss_reference.c" "$S"/params.c "$S"/hash.c "$S"/fips202.c "$S"/hash_address.c "$S"/randombytes.c       "$S"/wots.c "$S"/xmss.c "$S"/xmss_core.c "$S"/xmss_commons.c "$S"/utils.c -lcrypto -o "$M/xmss_reference" 2>"$R/reference.cc.log"     || { echo "== xmss-reference: does not build: $(grep -m2 error "$R/reference.cc.log" | cut -c1-200)"; return 1; }
  "$M/xmss_reference" "$M/vectors_xmss_reference.txt" > "$R/reference.txt" 2>&1
  python3 -I "$HERE/compare.py" "$M/vectors_xmss_reference.txt" "$R/reference.txt" "xmss-reference $(git -C "$S" rev-parse --short=12 HEAD), $(wc -l < "$M/vectors_xmss_reference.txt") vectors: the valid ones and the index-alias ones" "$E"
}

main() {
  cp "$HERE"/xmss_lines.h "$HERE"/xmss_reference.c "$HERE"/xmss_botan.cpp "$HERE"/xmss_wolfssl.c "$HERE"/xmss_liboqs.c "$HERE"/XmssBc.java "$A/"
  python3 -I -B "$HERE/to_text.py" "$E" "$T" >/dev/null
  echo "# E15 · $(date -u '+%d-%m-%Y %H:%M') UTC · $(wc -l < "$T") vectors"
  [ $# -eq 0 ] && set -- botan wolfssl liboqs reference bc bc-main liboqs-asan
  for X in "$@"; do
    case $X in
      botan) run_botan ;;
      wolfssl) run_wolfssl ;;
      liboqs) run_liboqs ;;
      reference) run_reference ;;
      bc) run_bc ;;
      bc-main) echo; run_bc_main ;;
      liboqs-asan) echo; run_liboqs_asan ;;
      *) echo "unknown: $X" ;;
    esac
  done
  echo "END $(date -u +%H:%M) UTC"
}

main "$@" 2>&1 | clean | tee "$M/run_xmss.log"
