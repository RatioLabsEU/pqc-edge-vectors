#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# E5 (ML-KEM and ML-DSA private keys in PKCS #8) against independent implementations: each key is imported and,
# when it loads, used (ML-KEM: encapsulate to each candidate public key and decapsulate with the loaded key;
# ML-DSA: sign a fixed message and verify under each candidate public key).
#   openssl      OpenSSL 4.1.1 and 3.5.10, built here                                   adapters/imp_openssl.c
#   awslc        AWS-LC v5.19.0, built here                                             adapters/imp_cbs.c
#   boringssl    BoringSSL at the commit below, built here                              adapters/imp_cbs.c
#   wolfssl      wolfSSL v5.9.6-stable, built here                                      adapters/imp_wolfssl.c
#   botan        Botan 3.14.1, built here (ml_kem and ml_dsa modules only)              adapters/imp_botan.cpp
#   bouncycastle Bouncy Castle 1.87 (bcprov-jdk18on from Maven Central, sha256 below)   adapters/ImpBouncyCastle.java
#   go           the Go on the PATH, crypto/x509                                        adapters/imp_go.go
#   rustcrypto   RustCrypto ml-kem 0.3.8 and ml-dsa 0.1.3 (crates.io, Cargo.lock)       adapters/rust/
#
# Usage:  bash run_pkcs8.sh [openssl] [awslc] [boringssl] [wolfssl] [botan] [bouncycastle] [go] [rustcrypto]
#         (no arguments: all of them)
# Needs: git, curl, python3, gcc and g++ (C++20), make, perl, cmake, ninja, autoconf, automake and libtool,
# Go 1.27 or later, a Java runtime and compiler 21 or later (javax.crypto.KEM), Rust with cargo.
# Everything is downloaded and built under $WORK/pkcs8-private-keys (WORK defaults to
# ${TMPDIR:-/tmp}/pqc-edge-vectors-work). Output: standard output, and a copy in
# $WORK/pkcs8-private-keys/run_pkcs8.log. Paths are printed relative to $WORK.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; A="$HERE/adapters"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
J="${JOBS:-$(nproc)}"
OPENSSL_URL=https://github.com/openssl/openssl.git
OPENSSL41_COMMIT=e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39     # tag openssl-4.1.1
OPENSSL35_COMMIT=938b2b47eb2a7c2d12fd0f23aa14b560249883ca     # tag openssl-3.5.10
AWSLC_URL=https://github.com/aws/aws-lc.git
AWSLC_COMMIT=99ba05918ab9a80159d7404f8aefc2c21fb668ed         # tag v5.19.0
BORINGSSL_URL=https://github.com/google/boringssl.git
BORINGSSL_COMMIT=887a56d68bdec6e6b5c7e50d8039aa0a6b958a68     # main on 22 December 2026
WOLFSSL_URL=https://github.com/wolfSSL/wolfssl.git
WOLFSSL_COMMIT=e45c9bb894c69176b7c1b8c45aa04fbe258a3370       # tag v5.9.6-stable
BOTAN_URL=https://github.com/randombit/botan.git
BOTAN_COMMIT=01af88c039fcfaedc418b1af4d6d3a139674e591         # tag 3.14.1
BC_VERSION=1.87
BC_URL=https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/$BC_VERSION/bcprov-jdk18on-$BC_VERSION.jar
BC_SHA256=12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
M=$WORK/pkcs8-private-keys; E=$ROOT/vectors/e5; O=$M/out; T=$M/vectors_pkcs8.txt
mkdir -p "$O"
# The caches of Go and cargo go under $WORK too, not in the home directory.
export GOPATH="$M/gopath" GOCACHE="$M/gocache" GOMODCACHE="$M/gomodcache" GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off
export CARGO_HOME="$M/cargo-home" PATH="$HOME/.cargo/bin:$PATH"
CFLAGS=(-O2 -Wall -Wno-unused-function -I"$A")
ARGS=()
clean() { sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

# fetch <url> <directory> <full commit>: clone without history of the pinned commit.
fetch() {
  if [ "$(git -C "$2" rev-parse HEAD 2>/dev/null)" != "$3" ]; then
    rm -rf "$2"
    { git init -q "$2" && git -C "$2" remote add origin "$1" && git -C "$2" fetch -q --depth 1 origin "$3" \
      && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD; } || { echo "could not clone $1 at $3"; return 1; }
  fi
}
short() { git -C "$1" rev-parse --short=12 HEAD; }
# run <label> <output name> <command...>: runs an adapter on the vectors and queues its output for compare.py
run() {
  local label="$1" n="$2"; shift 2
  if "$@" "$T" >"$O/$n.out" 2>"$O/$n.err"; then ARGS+=("$label=$O/$n.out"); else echo "== $label: the adapter failed"; tail -n 5 "$O/$n.err"; fi
}
failed() { echo "== $1: does not build: $(grep -m2 -i 'error' "$2" | cut -c1-200)"; }

openssl_one() {   # openssl_one <name> <commit>
  local S=$M/src/$1 B=$M/build/$1
  fetch "$OPENSSL_URL" "$S" "$2" || return
  if [ ! -f "$B/libcrypto.a" ]; then
    mkdir -p "$B"
    ( cd "$B" && "$S/Configure" linux-x86_64 no-shared no-tests no-docs "--prefix=$B/_inst" "--openssldir=$B/_inst/ssl" \
      && make -j"$J" build_libs ) >"$B.log" 2>&1 || { failed "OpenSSL $1" "$B.log"; return; }
  fi
  gcc "${CFLAGS[@]}" -I"$B/include" -I"$S/include" "$A/imp_openssl.c" "$B/libcrypto.a" -ldl -lpthread -o "$O/$1" \
    2>"$O/$1.cc.log" || { failed "OpenSSL $1 adapter" "$O/$1.cc.log"; return; }
  run "OpenSSL $1 ($(short "$S"))" "openssl-$1" "$O/$1"
}

main() {
  python3 -I "$A/to_text.py" "$E" "$T" >/dev/null
  echo "# E5 · $(date -u '+%d-%m-%Y %H:%M') UTC · $(wc -l < "$T") vectors from $(ls "$E"/*_private_key_pkcs8_test.json | wc -l) files"
  echo "# Host: $(uname -srm); $(gcc --version | head -n1); $(g++ --version | head -n1)"
  [ $# -eq 0 ] && set -- openssl awslc boringssl wolfssl botan bouncycastle go rustcrypto
  for X in "$@"; do case $X in
  openssl)
    openssl_one 4.1.1 "$OPENSSL41_COMMIT"; openssl_one 3.5.10 "$OPENSSL35_COMMIT" ;;
  awslc)
    S=$M/src/aws-lc; B=$M/build/aws-lc
    fetch "$AWSLC_URL" "$S" "$AWSLC_COMMIT" || continue
    if [ ! -f "$B/crypto/libcrypto.a" ]; then
      { cmake -S "$S" -B "$B" -GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DBUILD_LIBSSL=OFF \
        && ninja -C "$B" -j"$J" crypto; } >"$B.log" 2>&1 || { failed AWS-LC "$B.log"; continue; }
    fi
    gcc "${CFLAGS[@]}" -I"$S/include" "$A/imp_cbs.c" "$B/crypto/libcrypto.a" -lpthread -ldl -o "$O/awslc" \
      2>"$O/awslc.cc.log" || { failed "AWS-LC adapter" "$O/awslc.cc.log"; continue; }
    run "AWS-LC v5.19.0 ($(short "$S"))" awslc "$O/awslc" ;;
  boringssl)
    S=$M/src/boringssl; B=$M/build/boringssl
    fetch "$BORINGSSL_URL" "$S" "$BORINGSSL_COMMIT" || continue
    if [ ! -f "$B/libcrypto.a" ]; then
      { cmake -S "$S" -B "$B" -GNinja -DCMAKE_BUILD_TYPE=Release && ninja -C "$B" -j"$J" crypto; } >"$B.log" 2>&1 \
        || { failed BoringSSL "$B.log"; continue; }
    fi
    g++ "${CFLAGS[@]}" -std=c++17 -x c++ -I"$S/include" "$A/imp_cbs.c" -x none "$B/libcrypto.a" -lpthread \
      -o "$O/boringssl" 2>"$O/boringssl.cc.log" || { failed "BoringSSL adapter" "$O/boringssl.cc.log"; continue; }
    run "BoringSSL main ($(short "$S"))" boringssl "$O/boringssl" ;;
  wolfssl)
    S=$M/src/wolfssl; B=$M/build/wolfssl
    fetch "$WOLFSSL_URL" "$S" "$WOLFSSL_COMMIT" || continue
    if [ ! -f "$B/_inst/lib/libwolfssl.a" ]; then
      mkdir -p "$B"
      { ( cd "$S" && { [ -x configure ] || ./autogen.sh; } ) \
        && ( cd "$B" && "$S/configure" "--prefix=$B/_inst" --enable-static --disable-shared --enable-mldsa --enable-mlkem \
             --disable-examples --disable-crypttests && make -j"$J" && make install ); } >"$B.log" 2>&1 \
        || { failed wolfSSL "$B.log"; continue; }
    fi
    gcc "${CFLAGS[@]}" -I"$B/_inst/include" "$A/imp_wolfssl.c" "$B/_inst/lib/libwolfssl.a" -lm -lpthread -o "$O/wolfssl" \
      2>"$O/wolfssl.cc.log" || { failed "wolfSSL adapter" "$O/wolfssl.cc.log"; continue; }
    run "wolfSSL v5.9.6-stable ($(short "$S"))" wolfssl "$O/wolfssl" ;;
  botan)
    S=$M/src/botan; B=$M/build/botan
    fetch "$BOTAN_URL" "$S" "$BOTAN_COMMIT" || continue
    if [ ! -f "$B/libbotan-3.a" ]; then
      mkdir -p "$B"
      ( cd "$B" && python3 "$S/configure.py" --minimized-build --enable-modules=ml_kem,ml_dsa,pubkey,system_rng \
          --disable-shared-library --build-targets=static --without-documentation "--prefix=$B/_inst" \
        && make -j"$J" libs ) >"$B.log" 2>&1 || { failed Botan "$B.log"; continue; }
    fi
    g++ "${CFLAGS[@]}" -std=c++20 -I"$B/build/include/public" "$A/imp_botan.cpp" "$B/libbotan-3.a" -lpthread \
      -o "$O/botan" 2>"$O/botan.cc.log" || { failed "Botan adapter" "$O/botan.cc.log"; continue; }
    run "Botan 3.14.1 ($(short "$S"))" botan "$O/botan" ;;
  bouncycastle)
    JAR=$M/dl/bcprov-jdk18on-$BC_VERSION.jar; mkdir -p "$M/dl" "$O/java"
    [ -f "$JAR" ] || curl -fsSL -o "$JAR" "$BC_URL" || { echo "== Bouncy Castle: could not download"; continue; }
    [ "$(sha256sum "$JAR" | cut -d' ' -f1)" = "$BC_SHA256" ] || { echo "== Bouncy Castle: sha256 of the jar differs"; continue; }
    javac -cp "$JAR" -d "$O/java" "$A/ImpBouncyCastle.java" 2>"$O/java.cc.log" \
      || { failed "Bouncy Castle adapter" "$O/java.cc.log"; continue; }
    run "Bouncy Castle $BC_VERSION (bcprov-jdk18on, on Java $(java -version 2>&1 | head -n1 | cut -d'"' -f2))" bouncycastle \
      java -cp "$JAR:$O/java" ImpBouncyCastle ;;
  go)
    rm -rf "$O/go"; mkdir -p "$O/go"; cp "$A/imp_go.go" "$O/go/main.go"
    ( cd "$O/go" && go mod init pkcs8adapter >/dev/null 2>&1 && go build -o "$O/goadapter" . ) 2>"$O/go.cc.log" \
      || { failed "Go adapter" "$O/go.cc.log"; continue; }
    run "Go $(go env GOVERSION) crypto/x509" go "$O/goadapter" ;;
  rustcrypto)
    mkdir -p "$M/rust/src"
    cp "$A/rust/Cargo.toml" "$A/rust/Cargo.lock" "$M/rust/"; cp "$A/rust/src/main.rs" "$M/rust/src/"
    ( cd "$M/rust" && CARGO_TARGET_DIR="$M/target-rust" cargo build --release --locked --quiet ) 2>"$O/rust.cc.log" \
      || { failed "RustCrypto adapter" "$O/rust.cc.log"; continue; }
    RV="$(grep -A1 -E '^name = "ml-(kem|dsa)"$' "$M/rust/Cargo.lock" | grep version | tr -d '"' | awk '{print $3}' | paste -sd/)"
    run "RustCrypto ml-dsa/ml-kem $RV" rustcrypto "$M/target-rust/release/pkcs8-rustcrypto" ;;
  *) echo "unknown: $X" ;;
  esac; done
  python3 -I "$A/compare.py" "$T" "${ARGS[@]}"
  echo "END $(date -u +%H:%M) UTC"
}

main "$@" 2>&1 | clean | tee "$M/run_pkcs8.log"
