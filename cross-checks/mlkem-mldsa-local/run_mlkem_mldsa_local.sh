#!/usr/bin/env bash
# Small cross-checks of the ML-KEM and ML-DSA families against Go, CIRCL, RustCrypto, libcrux, @noble/post-quantum and
# the npm package "mlkem", outside the published harnesses' own run scripts. The test programs are those published in
# RatioLabsEU/pqc-field-notes (commit 5b0fb83a779f), cloned and unchanged except for the versions noted below:
#   tests/major-libraries/go-mlkem, go-mldsa       Go crypto/mlkem and crypto/mldsa (the go on the PATH) and CIRCL
#                                                  31be93db4772
#   tests/major-libraries/rust-mlkem, rust-mldsa   RustCrypto ml-kem b26db85a9b44 and ml-dsa c361a24d2360, libcrux
#                                                  1d6a3ddd667d (these two revisions are set in a copy of Cargo.toml:
#                                                  they are the ones of our run; the published Cargo.toml pins others)
#   tests/noble-mlkem-modulus-check/noble.mjs      @noble/post-quantum 0.7.1 (with @noble/hashes 2.4.0)
#   tests/mlkem-npm-dk-hash-check/mlkem_npm.mjs    mlkem 3.0.0 (npm)
#
# Parts (arguments; no argument: all):
#   e11       E11 (ML-KEM decapsulation, the rounding boundaries; 27 vectors per file) against all of the above. The
#             vectors are written as "valid" (the key passes FIPS 203, Section 7.3, and the result is the K of the
#             encapsulation): any other result is counted as a failure, and so is a refusal of the key, which the file
#             allows (26 of the 27 are "acceptable"); here no implementation refuses
#   e12       E12 (ML-KEM decapsulation, every value of w; 15 vectors per file), written and counted as E11
#   e3-e2c    E3 (ML-KEM encapsulation) and E2c (ML-KEM decapsulation, the hash check) against all of the above
#   e10       E10 (pure ML-DSA verification: domain separation and context) against Go, CIRCL, RustCrypto and libcrux
#   node      a quick first pass: E3 through node:crypto (the OpenSSL inside Node.js) and noble
#             (adapters/node_mlkem_encaps.mjs), E2c the same way (adapters/node_mlkem_decaps.mjs). The adapters know only
#             "valid" and "invalid" (anything else must be rejected), so they are not run on E11, whose vectors 2
#             to 27 are "acceptable"
# HashML-DSA with noble is in ../slhdsa/run_hashmldsa.sh.
#
# Needs: Linux x86_64, git, curl, python3, Go 1.27 (crypto/mlkem and crypto/mldsa), rustup and cargo, Node.js and npm.
# Everything goes under $WORK/mlkem-mldsa-local (Go and cargo caches and node_modules included); nothing is installed
# system-wide and nothing is written in the repository.
#
# Usage:  bash run_mlkem_mldsa_local.sh [e11] [e12] [e3-e2c] [e10] [node]
#         WORK=/some/dir to choose the working directory; default ${TMPDIR:-/tmp}/pqc-edge-vectors-work
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1     # no __pycache__ in the repository
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
W="$WORK/mlkem-mldsa-local"; AD="$HERE/adapters"; B="$W/build"
mkdir -p "$W/logs" "$B"
T0=$SECONDS

FIELD_NOTES_COMMIT=5b0fb83a779f121722ebe9dc080b349239b4b0ff
CIRCL_COMMIT=31be93db4772d9482a06c44eb2ed134fdacd2a2b
LIBCRUX_REV=1d6a3ddd667d23fba8980c86a3eef177aa01e929
MLDSA_REV=c361a24d2360fc07ba6b5107fbf5aa94c5251442
NPM_PINS="@noble/post-quantum@0.7.1 @noble/hashes@2.4.0 mlkem300@npm:mlkem@3.0.0"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_HOME="$W/cargo-home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export GOTOOLCHAIN=local GOFLAGS=-mod=mod GOPATH="$W/gopath" GOMODCACHE="$W/gopath/pkg/mod" GOCACHE="$W/gocache"
export npm_config_cache="$W/npm-cache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false

die() { echo "## $*"; exit 1; }
fetch_commit() {
    if [ -d "$2/.git" ]; then [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || die "$2 is at another commit; remove it"; return 0; fi
    mkdir -p "$2" && git -C "$2" init -q && git -C "$2" remote add origin "$1" \
        && git -C "$2" fetch -q --depth 1 origin "$3" && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD \
        || die "could not fetch $1 at $3"
}

[ $# -gt 0 ] || set -- e11 e12 e3-e2c e10 node
echo "# ML-KEM and ML-DSA families, small cross-checks: $*"
echo "# Machine: $(uname -sm), $(nproc) cores; $(grep -m1 '^flags' /proc/cpuinfo | grep -ow 'avx2\|avx512f' | sort -u | tr '\n' ' ')"
fetch_commit https://github.com/RatioLabsEU/pqc-field-notes.git "$W/pqc-field-notes" "$FIELD_NOTES_COMMIT"
T="$W/pqc-field-notes/tests"
echo "# Test programs: RatioLabsEU/pqc-field-notes $(git -C "$W/pqc-field-notes" rev-parse --short=12 HEAD)"

# ---- builds, once ----------------------------------------------------------------------------------------------------
go_build() { # go_build mlkem|mldsa
    local D="$B/go-$1"
    [ -x "$D/prog" ] && return 0
    rm -rf "$D"; mkdir -p "$D"; cp "$T/major-libraries/go-$1/main.go" "$D/"
    ( cd "$D" && go mod init wycheproof/$1 && go get "github.com/cloudflare/circl@$CIRCL_COMMIT" && go mod tidy && go build -o prog . ) \
        >"$W/logs/go-$1.log" 2>&1 || { echo "## go-$1 does not build:"; tail -5 "$W/logs/go-$1.log"; return 1; }
}
rust_build() { # rust_build mlkem|mldsa
    local D="$B/rust-$1"
    [ -x "$D/target/release/wycheproof-$1" ] && return 0
    mkdir -p "$D"; rm -rf "$D/src"; cp -r "$T/major-libraries/rust-$1/." "$D/"
    sed -i -E "s|(github.com/cryspen/libcrux\", rev = \")[0-9a-f]+|\1$LIBCRUX_REV|; s|(github.com/RustCrypto/signatures\", rev = \")[0-9a-f]+|\1$MLDSA_REV|" "$D/Cargo.toml"
    ( cd "$D" && RUSTFLAGS="-C target-cpu=native" cargo build --release ) >"$W/logs/rust-$1.log" 2>&1 \
        || { echo "## rust-$1 does not build:"; grep -E '^error' -A6 "$W/logs/rust-$1.log" | head -20; return 1; }
}
js_install() {
    [ -d "$W/js/node_modules/mlkem300" ] && [ -d "$W/js/node_modules/@noble/post-quantum" ] && return 0
    mkdir -p "$W/js" && ( cd "$W/js" && { [ -f package.json ] || npm init -y; } && npm install --ignore-scripts --no-audit --no-fund $NPM_PINS ) \
        >"$W/logs/npm.log" 2>&1 || { echo "## npm install failed"; tail -5 "$W/logs/npm.log"; return 1; }
}
versions_mlkem() {
    echo "   $(go version); CIRCL $(grep cloudflare/circl "$B/go-mlkem/go.mod" 2>/dev/null | awk '{print $NF}')"
    echo "   $(rustc --version), RUSTFLAGS=\"-C target-cpu=native\"; $(grep -E 'name = "(ml-kem|libcrux-ml-kem)"' -A2 "$B/rust-mlkem/Cargo.lock" 2>/dev/null | grep -E 'source' | sed 's/.*source = "//; s/"$//' | tr '\n' ' ')"
    echo "   node $(node --version); $(cd "$W/js" && node -e 'for (const p of ["@noble/post-quantum","@noble/hashes","mlkem300"]) process.stdout.write(p+" "+require("./node_modules/"+p+"/package.json").version+"  ")')"
}

# run_mlkem <vector directory>: every ML-KEM program on the files mlkem_<512|768|1024>.txt of the directory
run_mlkem() {
    local V="$1"
    echo "== Go and CIRCL"
    go_build mlkem && ( cd "$B/go-mlkem" && ./prog "$V" )
    echo "== RustCrypto ml-kem and libcrux"
    rust_build mlkem && "$B/rust-mlkem/target/release/wycheproof-mlkem" "$V"
    echo "== JavaScript"
    js_install && ( cd "$W/js" && cp "$T/noble-mlkem-modulus-check/noble.mjs" "$T/mlkem-npm-dk-hash-check/mlkem_npm.mjs" . \
        && node noble.mjs @noble/post-quantum "$V" && node mlkem_npm.mjs mlkem300 "$V" )
    versions_mlkem
}

part_e11() {
    local V="$W/vectors-e11"
    echo; echo "################ E11: ML-KEM decapsulation, the rounding boundaries (all vectors valid: K must be returned)"
    python3 "$AD/to_text_mlkem.py" e11 "$ROOT/vectors" "$V" | tr '\n' ' '; echo "($(cat "$V"/mlkem_*.txt | sha256sum | cut -c1-16))"
    run_mlkem "$V" 2>&1 | sed "s|$WORK|\$WORK|g"
}

part_e12() {
    local V="$W/vectors-e12"
    echo; echo "################ E12: ML-KEM decapsulation, every value of w (all vectors valid: K must be returned)"
    python3 "$AD/to_text_mlkem.py" e12 "$ROOT/vectors" "$V" | tr '\n' ' '; echo "($(cat "$V"/mlkem_*.txt | sha256sum | cut -c1-16))"
    run_mlkem "$V" 2>&1 | sed "s|$WORK|\$WORK|g"
}

part_e3_e2c() {
    local V="$W/vectors-e3-e2c"
    echo; echo "################ E3 (ML-KEM encapsulation) and E2c (ML-KEM decapsulation, the hash check)"
    python3 "$AD/to_text_mlkem.py" e3-e2c "$ROOT/vectors" "$V" | tr '\n' ' '; echo "($(cat "$V"/mlkem_*.txt | sha256sum | cut -c1-16))"
    run_mlkem "$V" 2>&1 | sed "s|$WORK|\$WORK|g"
}

part_e10() {
    local V="$W/vectors-e10" P
    echo; echo "################ E10: pure ML-DSA verification, domain separation and context"
    mkdir -p "$V"
    for P in 44 65 87; do python3 "$T/major-libraries/wycheproof_to_text.py" "$ROOT/vectors/e10/mldsa_${P}_verify_domain_test.json" >"$V/mldsa_$P.txt"; done
    echo "mldsa_44/65/87.txt: $(cat "$V"/mldsa_*.txt | wc -l) lines ($(cat "$V"/mldsa_*.txt | sha256sum | cut -c1-16))"
    {
        echo "== Go and CIRCL"
        go_build mldsa && ( cd "$B/go-mldsa" && ./prog "$V" )
        echo "   $(go version); CIRCL $(grep cloudflare/circl "$B/go-mldsa/go.mod" 2>/dev/null | awk '{print $NF}')"
        echo "== RustCrypto ml-dsa and libcrux"
        rust_build mldsa && "$B/rust-mldsa/target/release/wycheproof-mldsa" "$V"
        echo "   $(rustc --version), RUSTFLAGS=\"-C target-cpu=native\"; $(grep -E 'name = "(ml-dsa|libcrux-ml-dsa)"' -A2 "$B/rust-mldsa/Cargo.lock" 2>/dev/null | grep -E 'source' | sed 's/.*source = "//; s/"$//' | tr '\n' ' ')"
    } 2>&1 | sed "s|$WORK|\$WORK|g"
}

part_node() {
    local N="$W/js/node_modules/@noble/post-quantum/ml-kem.js" f
    echo; echo "################ node:crypto (the OpenSSL inside Node.js) and noble, a quick first pass"
    js_install || return
    echo "# node $(node --version), OpenSSL $(node -p process.versions.openssl), @noble/post-quantum $(node -p "require('$W/js/node_modules/@noble/post-quantum/package.json').version")"
    for f in "$ROOT"/vectors/e3/*.json; do node "$AD/node_mlkem_encaps.mjs" "$f" "$N" 2>&1; done
    for f in "$ROOT"/vectors/e2c/*.json; do node "$AD/node_mlkem_decaps.mjs" "$f" "$N" 2>&1; done
}

for a in "$@"; do
    t=$SECONDS
    case "$a" in
        e11) part_e11 ;;
        e12) part_e12 ;;
        e3-e2c) part_e3_e2c ;;
        e10) part_e10 ;;
        node) part_node ;;
        *) echo "## unknown part: $a"; continue ;;
    esac
    echo "# part $a: $((SECONDS - t)) s"
done
echo
echo "# total time $((SECONDS - T0)) s"
