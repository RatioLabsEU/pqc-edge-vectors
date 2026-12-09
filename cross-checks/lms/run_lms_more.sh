#!/usr/bin/env bash
# E9 (LMS and HSS verification): the 1,356 vectors of vectors/e9 against four more implementations. Prints the
# figures of the table "Other implementations" of vectors/e9/README.md.
#
#   wolfSSL            its own LMS/HSS (wc_lms.c), 5.9.4 (tag v5.9.4-stable, 3c5eead44904) and the main branch at
#                      31b69197430f; ./configure --enable-static --disable-shared --enable-lms=yes,sha256-192,shake256
#                      --disable-examples --disable-crypttests
#   lms-signature      RustCrypto lms-signature 0.1.0-rc.2 (crates.io): LMS only, SHA-256 with n = 32, H5 and H10
#   lms-go             github.com/trailofbits/lms-go at d2f2806cebf9 (proxy.golang.org): LMS only, no SHAKE256
#   hbs-lms            hbs-lms 0.1.1 and 0.2.0-alpha.1 (Fraunhofer AISEC, crates.io): HSS and LMS
#
# The LMS-only implementations get a vector only when the HSS key says L = 1 and the HSS signature starts with
# Nspk = 0 (the 4-byte prefixes are removed); the other vectors are "not applicable". lms-go has no SHAKE256: its
# counts over the files without SHAKE256 are printed apart. hbs-lms uses other typecodes for the SHA-256/192 and
# SHAKE256 sets, so for it the counts over the five RFC 8554 files (SHA-256, m = 32) are the comparable ones; they are
# printed apart. Statuses with a detail ("invalid:panic", "invalid:-229", ...) are counted as rejections and listed.
#
# Needs: Linux x86_64, git, curl, make, gcc, autoconf, automake, libtool, python3 (3.8 or later), Go 1.22 or later,
# Rust with cargo (edition 2024: Rust 1.85 or later). Everything is downloaded and built under $WORK/lms (Go and
# cargo caches included); nothing is installed system-wide and nothing is written in the repository.
#
# Usage:  bash run_lms_more.sh [wolfssl] [rustcrypto] [lms-go] [hbs-lms]     (no arguments: all of them)
#         WORK=/some/dir to choose the working directory; default ${TMPDIR:-/tmp}/pqc-edge-vectors-work
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1     # no __pycache__ in the repository
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
W="$WORK/lms"; AD="$HERE/adapters"; SRC="$W/src"; BLD="$W/build"; BIN="$W/bin"; R="$W/results-more"
mkdir -p "$SRC" "$BLD" "$BIN" "$R" "$W/logs"
JOBS="$(nproc)"
T0=$SECONDS
E9="$ROOT/vectors/e9"

WOLFSSL_REFS="v5.9.4-stable:3c5eead44904df64e6a5a1f4ebdce377d35a849a master:31b69197430f1d4ff1d210d54d3164d4535129d9"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_HOME="$W/cargo-home" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export GOPATH="$W/gopath" GOCACHE="$W/gocache" GOMODCACHE="$W/gomodcache" GOFLAGS="-mod=mod -modcacherw" GOTOOLCHAIN=local

die() { echo "## $*"; exit 1; }
fetch_commit() {
    if [ -d "$2/.git" ]; then [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || die "$2 is at another commit; remove it"; return 0; fi
    mkdir -p "$2" && git -C "$2" init -q && git -C "$2" remote add origin "$1" \
        && git -C "$2" fetch -q --depth 1 origin "$3" && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
summary() { python3 "$AD/summarize_lms.py" "$T" "$1" "$2" "$E9" "${@:3}"; }

[ $# -gt 0 ] || set -- wolfssl rustcrypto lms-go hbs-lms
echo "# E9 (LMS/HSS verification) against: $*"
echo "# Machine: $(uname -sm), $JOBS cores; $(gcc --version | head -1)"
cd "$WORK" || die "no work directory"
python3 "$AD/to_text_lms.py" "$E9" "lms/results-more/vectors_lms.txt" || die "could not convert the vectors"
T="$R/vectors_lms.txt"

do_wolfssl() {
    local x ref commit S I
    for x in $WOLFSSL_REFS; do
        ref="${x%%:*}"; commit="${x#*:}"; S="$SRC/wolfssl-$ref"; I="$W/inst/wolfssl-$ref"
        echo; echo "########## wolfSSL $ref"
        if [ ! -f "$I/lib/libwolfssl.a" ]; then
            fetch_commit https://github.com/wolfSSL/wolfssl.git "$S" "$commit" || { echo "## could not fetch wolfSSL $commit"; continue; }
            ( cd "$S" && ./autogen.sh >"$W/logs/wolfssl-$ref-autogen.log" 2>&1 \
              && ./configure --prefix="$I" --enable-static --disable-shared --enable-lms=yes,sha256-192,shake256 \
                   --disable-examples --disable-crypttests >"$W/logs/wolfssl-$ref-configure.log" 2>&1 \
              && make -j"$JOBS" >"$W/logs/wolfssl-$ref-make.log" 2>&1 && make install >>"$W/logs/wolfssl-$ref-make.log" 2>&1 ) \
                || { echo "## wolfSSL $ref does not build (logs/wolfssl-$ref-*.log)"; continue; }
        fi
        echo "   commit $(git -C "$S" rev-parse --short=12 HEAD) | $(grep -o 'enable-lms[^ ]*' "$S/config.log" | head -1 | tr -d "'")"
        gcc -O2 -w -I"$I/include" -I"$AD" "$AD/lms_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$BIN/lms_wolfssl_$ref" \
            2>"$W/logs/wolfssl-$ref-adapter.log" || { echo "## the adapter does not build:"; head -5 "$W/logs/wolfssl-$ref-adapter.log"; continue; }
        "$BIN/lms_wolfssl_$ref" "$T" >"$R/res_wolfssl-$ref.txt" 2>"$W/logs/wolfssl-$ref-run.log"
        echo "   exit code $? ($(wc -l < "$R/res_wolfssl-$ref.txt") lines)"
        summary "$R/res_wolfssl-$ref.txt" "wolfSSL $ref"
    done
}

# cargo_build <name> <dir with Cargo.toml, Cargo.lock and src/>: release build, with the pinned Cargo.lock
cargo_build() {
    ( cd "$2" && CARGO_TARGET_DIR="$W/target-$1" cargo build --release --locked ) >"$W/logs/cargo-$1.log" 2>&1 \
        || { echo "## $1 does not build:"; grep -E '^error' -A6 "$W/logs/cargo-$1.log" | head -20; return 1; }
    awk '/^name = "(hbs-lms|lms-signature|signature|sha2|sha3|digest)"$/{n=$3; getline v; getline s; getline c; gsub(/"/,"",n); print "   crates.io", n, v, c}' "$2/Cargo.lock"
}

do_rustcrypto() {
    local D="$BLD/rust-rustcrypto"
    echo; echo "########## RustCrypto lms-signature"
    echo "   $(rustc --version)"
    rm -rf "$D"; mkdir -p "$D" && cp -r "$AD/rust-rustcrypto/." "$D/"
    cargo_build rustcrypto "$D" || return
    "$W/target-rustcrypto/release/lms_rustcrypto" "$T" >"$R/res_rust-rustcrypto.txt" 2>"$W/logs/rustcrypto-run.log"
    echo "   exit code $?"
    summary "$R/res_rust-rustcrypto.txt" "lms-signature 0.1.0-rc.2"
}

do_lms_go() {
    local D="$BLD/go-lmsgo"
    echo; echo "########## lms-go (Trail of Bits)"
    echo "   $(go version)"
    rm -rf "$D"; mkdir -p "$D" && cp -r "$AD/go-lmsgo/." "$D/"
    ( cd "$D" && go build -o "$BIN/lms_go" . ) >"$W/logs/go-build.log" 2>&1 || { echo "## lms-go does not build:"; head -10 "$W/logs/go-build.log"; return; }
    grep 'trailofbits/lms-go v[^ /]* h1' "$D/go.sum" | sed 's/^/   go.sum: /'
    "$BIN/lms_go" "$T" >"$R/res_lms-go.txt" 2>"$W/logs/go-run.log"
    echo "   exit code $?"
    summary "$R/res_lms-go.txt" "lms-go d2f2806cebf9" --sha256-files
}

do_hbs_lms() {
    local v D
    for v in 0.1.1 0.2.0-alpha.1; do
        D="$BLD/rust-hbs-$v"
        echo; echo "########## hbs-lms $v"
        echo "   $(rustc --version)"
        rm -rf "$D"; mkdir -p "$D/src"
        cp "$AD/rust-hbs/src/main.rs" "$D/src/"
        sed "s/^hbs-lms = \"=0.1.1\"/hbs-lms = \"=$v\"/" "$AD/rust-hbs/Cargo.toml" >"$D/Cargo.toml"
        if [ "$v" = 0.1.1 ]; then cp "$AD/rust-hbs/Cargo.lock" "$D/"; else cp "$AD/rust-hbs/Cargo-hbs-lms-$v.lock" "$D/Cargo.lock"; fi
        cargo_build "hbs-$v" "$D" || continue
        "$W/target-hbs-$v/release/lms_hbs" "$T" >"$R/res_rust-hbs-$v.txt" 2>"$W/logs/hbs-$v-run.log"
        echo "   exit code $?"
        summary "$R/res_rust-hbs-$v.txt" "hbs-lms $v" --rfc8554-files
    done
}

for a in "$@"; do
    case "$a" in
        wolfssl) do_wolfssl ;;
        rustcrypto) do_rustcrypto ;;
        lms-go) do_lms_go ;;
        hbs-lms) do_hbs_lms ;;
        *) echo "## unknown argument: $a" ;;
    esac
done
echo
echo "# per-vector results: \$WORK/lms/results-more/res_<implementation>.txt; total time $((SECONDS - T0)) s"
