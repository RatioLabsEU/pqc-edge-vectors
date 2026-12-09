#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# E14 (X-Wing) against independent implementations:
#   go          CIRCL v1.6.5 (Go module github.com/cloudflare/circl, kem/xwing)              adapter go-circl/
#   noble       @noble/post-quantum 0.7.1 (npm, hybrid.js, ml_kem768_x25519)                 adapter js-noble/
#   boringssl   BoringSSL commit 12cb59022ae9 (openssl/xwing.h), built here                  adapter xwing_boringssl.c
#   rustcrypto  RustCrypto x-wing 0.1.1 (crates.io), twice: with DecapsulationKey ("accept") and with
#               DecapsulationKeyRejectNonContrib ("reject")                                  adapter rust-rustcrypto/
# The X-Wing of libsodium is run by ../libsodium/run_libsodium.sh.
#
# Usage:  bash run_xwing.sh [go] [noble] [boringssl] [rustcrypto]        (no arguments: all four)
# Needs: python3, Go 1.27.4 or later, Node 20.19 or later with npm, cmake, gcc and g++, Rust with cargo (edition 2024).
# Everything is downloaded and built under $WORK/xwing (WORK defaults to ${TMPDIR:-/tmp}/pqc-edge-vectors-work).
# Output: standard output, and a copy in $WORK/xwing/run_xwing.log. Paths are printed relative to $WORK.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
BORINGSSL_URL=https://github.com/google/boringssl.git
BORINGSSL_COMMIT=12cb59022ae9cc34561113903cdee28ff3bdce17
M=$WORK/xwing; E=$ROOT/vectors/e14; R=$M/results; T=$M/vectors_xwing.txt
mkdir -p "$R"
# The caches of Go, cargo and npm go under $WORK too, not in the home directory.
export GOPATH="$M/gopath" GOCACHE="$M/gocache" GOMODCACHE="$M/gomodcache" GOFLAGS=-modcacherw GOTOOLCHAIN=local
export CARGO_HOME="$M/cargo-home" PATH="$HOME/.cargo/bin:$PATH" npm_config_cache="$M/npm-cache"
clean() { sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

# fetch <url> <directory> <full commit>: clone without history of the pinned commit.
fetch() {
  if [ "$(git -C "$2" rev-parse HEAD 2>/dev/null)" != "$3" ]; then
    rm -rf "$2"
    { git init -q "$2" && git -C "$2" remote add origin "$1" && git -C "$2" fetch -q --depth 1 origin "$3" \
      && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD; } || { echo "could not clone $1 at $3"; return 1; }
  fi
}

main() {
  python3 -I "$HERE/to_text.py" "$E" "$T"
  echo "# E14 · $(date -u '+%d-%m-%Y %H:%M') UTC · $(wc -l < "$T") vectors"
  [ $# -eq 0 ] && set -- go noble boringssl rustcrypto
  for X in "$@"; do case $X in
  go)
    mkdir -p "$M/go"; cp "$HERE/go-circl/main.go" "$HERE/go-circl/go.mod" "$M/go/"
    ( cd "$M/go" && GOFLAGS="-mod=mod -modcacherw" go build -o xw . 2>&1 | head -5 )
    "$M/go/xw" "$T" > "$R/circl.txt" 2>"$R/circl.err"
    python3 -I "$HERE/compare.py" "$T" "$R/circl.txt" \
      "CIRCL $(cd "$M/go" && go list -m github.com/cloudflare/circl | awk '{print $2}') (Go $(go env GOVERSION))" "$E" ;;
  noble)
    mkdir -p "$M/js"; cp "$HERE/js-noble/package.json" "$HERE/js-noble/xwing_noble.mjs" "$M/js/"
    ( cd "$M/js" && npm install --silent --no-audit --no-fund 2>&1 | tail -3 )
    ( cd "$M/js" && node xwing_noble.mjs "$T" > "$R/noble.txt" 2>"$R/noble.err" ); head -c 300 "$R/noble.err"
    python3 -I "$HERE/compare.py" "$T" "$R/noble.txt" \
      "@noble/post-quantum $(cd "$M/js" && node -e "console.log(require('./node_modules/@noble/post-quantum/package.json').version)") (node $(node --version))" "$E" ;;
  boringssl)
    # Same build as tests/major-libraries of RatioLabsEU/pqc-field-notes: Release, static, with assembly.
    B=$M/boringssl
    fetch "$BORINGSSL_URL" "$B" "$BORINGSSL_COMMIT" || continue
    if [ ! -f "$B/_build/libcrypto.a" ]; then
      { cmake -S "$B" -B "$B/_build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF >"$B/_cmake.log" 2>&1 \
        && cmake --build "$B/_build" -j"$(nproc)" --target crypto >"$B/_make.log" 2>&1; } \
        || { echo "== BoringSSL: does not build: $(grep -m2 -i error "$B/_cmake.log" "$B/_make.log" | cut -c1-200)"; continue; }
    fi
    # The adapter is C: it is compiled with gcc and linked with g++ (BoringSSL's libcrypto.a needs libstdc++).
    rm -f "$M/xw_boring"
    { gcc -O2 -w -I"$B/include" -c "$HERE/xwing_boringssl.c" -o "$M/xwing_boringssl.o" && \
      g++ "$M/xwing_boringssl.o" "$B/_build/libcrypto.a" -lpthread -o "$M/xw_boring"; } 2>&1 | head -c 20000 > "$R/boring.cc.log"
    [ -x "$M/xw_boring" ] || { echo "== BoringSSL: the adapter does not build"; head -5 "$R/boring.cc.log"; continue; }
    "$M/xw_boring" "$T" > "$R/boringssl.txt" 2>&1
    python3 -I "$HERE/compare.py" "$T" "$R/boringssl.txt" "BoringSSL $(git -C "$B" rev-parse --short=12 HEAD)" "$E" ;;
  rustcrypto)
    mkdir -p "$M/rc/src"
    cp "$HERE/rust-rustcrypto/Cargo.toml" "$HERE/rust-rustcrypto/Cargo.lock" "$M/rc/"; cp "$HERE/rust-rustcrypto/src/main.rs" "$M/rc/src/"
    ( cd "$M/rc" && CARGO_TARGET_DIR="$M/target-rc" cargo build --release --locked 2>&1 | grep -E "^error" -A9 | head -40 )
    [ -x "$M/target-rc/release/xwing_rustcrypto" ] || { echo "== RustCrypto x-wing: does not build"; continue; }
    for m in accept reject; do
      "$M/target-rc/release/xwing_rustcrypto" "$T" $m > "$R/rustcrypto_$m.txt" 2>&1
      python3 -I "$HERE/compare.py" "$T" "$R/rustcrypto_$m.txt" "RustCrypto x-wing $(grep -A1 '^name = "x-wing"$' "$M/rc/Cargo.lock" | grep '^version' | grep -o '[0-9][^"]*') ($m)" "$E"
    done ;;
  *) echo "unknown: $X" ;;
  esac; done
  echo "END $(date -u +%H:%M) UTC"
}

main "$@" 2>&1 | clean | tee "$M/run_xwing.log"
