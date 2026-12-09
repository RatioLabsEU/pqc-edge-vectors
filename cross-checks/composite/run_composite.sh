#!/usr/bin/env bash
# E8 (composite ML-DSA signatures, verification): the 923 vectors of vectors/e8 against three implementations, and
# the table "Cross-checks" of vectors/e8/README.md.
#
#   reference         the working group's reference in Python, github.com/lamps-wg/draft-composite-sigs at
#                     7b2bf64dc4a7 (src/generate_test_vectors.py), with dilithium-py 1.5.1 (ML-DSA) and cryptography
#                     51.0.0 (the traditional half), pyasn1 0.6.5, pyasn1-alt-modules 0.4.10, in a virtual environment
#   bouncycastle      Bouncy Castle bcprov-jdk18on 1.87 (Maven Central), JCA interface (adapters/CompBC.java)
#   openssl-provider  the composite provider github.com/CompositeCrypto/composite-provider at 746f205e951a, on
#                     OpenSSL 3.6.0 (tag openssl-3.6.0) built here as a shared library (the provider did not build
#                     against OpenSSL 4.x when we tried); adapters/comp_openssl.c
#
# adapters/to_text.py writes one line per vector; each adapter prints algorithm|tcId|V (verifies), F (does not),
# K (the public key does not load) or N (algorithm not supported); adapters/compare.py compares with the expected
# result. A key that does not load counts as a rejection.
#
# Needs: Linux x86_64, git, curl, python3 with venv, a JDK (javac, java), gcc, make, perl, cmake. Everything goes under
# $WORK/composite; nothing is installed system-wide and nothing is written in the repository.
#
# Usage:  bash run_composite.sh [reference] [bouncycastle] [openssl-provider]      (no arguments: all three)
#         WORK=/some/dir to choose the working directory; default ${TMPDIR:-/tmp}/pqc-edge-vectors-work
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1     # no __pycache__ in the repository
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
W="$WORK/composite"; AD="$HERE/adapters"
mkdir -p "$W/logs" "$W/out"
T0=$SECONDS

LAMPS_COMMIT=7b2bf64dc4a7df710c19ca330adc15a4163100bb
PY_PINS="cryptography==51.0.0 dilithium-py==1.5.1 pyasn1==0.6.5 pyasn1-alt-modules==0.4.10"
BC_VERSION=1.87
BC_SHA256=12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
OPENSSL_COMMIT=7b371d80d959ec9ab4139d09d78e83c090de9779      # tag openssl-3.6.0
PROVIDER_COMMIT=746f205e951abe4e41893477127977726ea3e480

die() { echo "## $*"; exit 1; }
fetch_commit() {
    if [ -d "$2/.git" ]; then [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || die "$2 is at another commit; remove it"; return 0; fi
    mkdir -p "$2" && git -C "$2" init -q && git -C "$2" remote add origin "$1" \
        && git -C "$2" fetch -q --depth 1 origin "$3" && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD \
        || die "could not fetch $1 at $3"
}

[ $# -gt 0 ] || set -- reference bouncycastle openssl-provider
echo "# E8 (composite ML-DSA signatures): $*"
echo "# Machine: $(uname -sm), $(nproc) cores"
python3 "$AD/to_text.py" "$ROOT/vectors/e8" "$W/e8.txt" || die "could not convert the vectors"
echo "# Vectors: $(wc -l <"$W/e8.txt"); sha256 of the text $(sha256sum "$W/e8.txt" | cut -c1-16)"
COMPARE=()

do_reference() {
    local R="$W/lamps"
    echo; echo "== reference (lamps-wg/draft-composite-sigs)"
    fetch_commit https://github.com/lamps-wg/draft-composite-sigs.git "$R" "$LAMPS_COMMIT"
    [ -x "$W/venv/bin/python" ] || python3 -m venv "$W/venv" || die "python3 -m venv failed"
    "$W/venv/bin/pip" install -q --disable-pip-version-check $PY_PINS >"$W/logs/pip.log" 2>&1 || { echo "## pip failed"; tail -5 "$W/logs/pip.log"; return; }
    echo "   commit $(git -C "$R" rev-parse --short=12 HEAD); $("$W/venv/bin/python" --version);" \
         "$("$W/venv/bin/pip" list 2>/dev/null | grep -i -E '^(cryptography|dilithium-py|pyasn1|pyasn1_alt_modules) ' | tr -s ' ' | paste -sd, -)"
    ( cd "$R/src" && "$W/venv/bin/python" "$AD/ref_lamps.py" "$R/src" "$W/e8.txt" >"$W/out/reference.out" 2>"$W/logs/reference.err" ) \
        || { echo "## the reference stopped:"; tail -5 "$W/logs/reference.err"; }
    echo "   $(wc -l <"$W/out/reference.out") results"
    COMPARE+=("Working-group reference in Python (lamps-wg ${LAMPS_COMMIT:0:10})=$W/out/reference.out")
}

do_bouncycastle() {
    local J="$W/bcprov-jdk18on-$BC_VERSION.jar" U="https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/$BC_VERSION"
    echo; echo "== Bouncy Castle"
    [ -f "$J" ] || curl -sSfL -o "$J" "$U/$(basename "$J")" || die "could not download $(basename "$J")"
    [ "$(sha256sum "$J" | cut -c1-64)" = "$BC_SHA256" ] || die "$(basename "$J"): sha256 is not the pinned one"
    echo "   $(basename "$J") from Maven Central: sha256 $BC_SHA256 (pinned);" \
         "sha1 $([ "$(sha1sum "$J" | cut -c1-40)" = "$(curl -sSfL "$U/$(basename "$J").sha1" | cut -c1-40)" ] && echo matches || echo 'DOES NOT MATCH') the published .sha1;" \
         "$(java -version 2>&1 | head -1)"
    rm -rf "$W/classes"; mkdir -p "$W/classes"
    javac -cp "$J" -d "$W/classes" "$AD/CompBC.java" 2>"$W/logs/javac.log" || { echo "## javac fails:"; head -5 "$W/logs/javac.log"; return; }
    java -cp "$J:$W/classes" CompBC "$W/e8.txt" >"$W/out/bc.out" 2>"$W/logs/bc.err"
    echo "   exit code $?, $(wc -l <"$W/out/bc.out") results"
    COMPARE+=("Bouncy Castle bcprov-jdk18on-$BC_VERSION.jar=$W/out/bc.out")
}

do_openssl_provider() {
    local B="$W/openssl-provider" S="$W/openssl-provider/openssl" I="$W/openssl-provider/inst" P="$W/openssl-provider/prov"
    echo; echo "== OpenSSL composite provider"
    if [ ! -f "$I/bin/openssl" ]; then
        fetch_commit https://github.com/openssl/openssl.git "$S" "$OPENSSL_COMMIT"
        ( cd "$S" && ./Configure --prefix="$I" --libdir=lib no-tests no-docs >"$W/logs/openssl-configure.log" 2>&1 \
          && make -j"$(nproc)" >"$W/logs/openssl-make.log" 2>&1 && make install_sw >"$W/logs/openssl-install.log" 2>&1 ) \
            || { echo "## OpenSSL does not build"; tail -5 "$W/logs/openssl-make.log"; return; }
    fi
    export LD_LIBRARY_PATH="$I/lib"
    if [ ! -f "$P/build/composite.so" ]; then
        fetch_commit https://github.com/CompositeCrypto/composite-provider.git "$P" "$PROVIDER_COMMIT"
        ( mkdir -p "$P/build" && cd "$P/build" && cmake -DOPENSSL_ROOT_DIR="$I" -DCMAKE_BUILD_TYPE=Release .. >"$W/logs/provider-cmake.log" 2>&1 \
          && make -j"$(nproc)" composite >"$W/logs/provider-make.log" 2>&1 ) \
            || { echo "## the provider does not build"; grep -m5 error "$W/logs/provider-make.log"; return; }
    fi
    gcc -O2 -w -I"$I/include" "$AD/comp_openssl.c" -L"$I/lib" -lcrypto -o "$W/comp_openssl" 2>"$W/logs/adapter.log" \
        || { echo "## the adapter does not build"; head -5 "$W/logs/adapter.log"; return; }
    echo "   $("$I/bin/openssl" version), commit $(git -C "$S" rev-parse --short=12 HEAD); composite-provider $(git -C "$P" rev-parse --short=12 HEAD)"
    OPENSSL_MODULES="$P/build" "$W/comp_openssl" "$W/e8.txt" >"$W/out/openssl-provider.out" 2>"$W/logs/openssl-provider.err"
    echo "   exit code $?, $(wc -l <"$W/out/openssl-provider.out") results"
    COMPARE+=("OpenSSL composite provider (CompositeCrypto ${PROVIDER_COMMIT:0:7}) on OpenSSL 3.6.0=$W/out/openssl-provider.out")
}

for a in "$@"; do
    case "$a" in
        reference) do_reference ;;
        bouncycastle) do_bouncycastle ;;
        openssl-provider) do_openssl_provider ;;
        *) echo "## unknown argument: $a" ;;
    esac
done
echo
[ ${#COMPARE[@]} -gt 0 ] && python3 "$AD/compare.py" "$W/e8.txt" "${COMPARE[@]}"
echo
echo "# total time $((SECONDS - T0)) s"
