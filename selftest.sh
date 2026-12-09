#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# Runs the self-test of each reference implementation in generators/ against public material: the test vectors in
# the text of the RFCs and of the X-Wing draft, the public Wycheproof vectors, the XMSS test data of Botan and, for
# SLH-DSA, the `openssl` command.
#
# Usage:  bash selftest.sh [composite] [lms] [mlkem] [mldsa] [slhdsa] [xmss] [xwing]      (no arguments: all seven)
# Needs: bash, git, curl, python3 (3.10 or later); for slhdsa, an `openssl` command of version 3.5 or later on the
# PATH (the part is skipped, and says so, if there is none). Everything is downloaded under $WORK/selftest (WORK
# defaults to ${TMPDIR:-/tmp}/pqc-edge-vectors-work).
# Output: standard output, and a copy in $WORK/selftest/selftest.log. Paths are printed relative to $WORK.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
M=$WORK/selftest; D=$M/data; G=$ROOT/generators
mkdir -p "$D"
WYCHEPROOF_URL=https://github.com/C2SP/wycheproof.git
WYCHEPROOF_COMMIT=c0cfeee0654850a5f407628a00381e6e685227cd
BOTAN_RAW=https://raw.githubusercontent.com/randombit/botan/3a5a820fa54e259bb5f7656cbe9604fad8fa4bbd/src/tests/data/pubkey
RFC_URL=https://www.rfc-editor.org/rfc
XWING_DRAFT_URL=https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt
clean() { sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

get() { # get <url> <file>: download once
  [ -s "$D/$2" ] || curl -fsSL --retry 3 -o "$D/$2" "$1" || { echo "   could not download $1"; rm -f "$D/$2"; return 1; }
  echo "   $2  sha256 $(sha256sum "$D/$2" | cut -c1-64)"
}
wycheproof() {
  if [ ! -d "$D/wycheproof/.git" ]; then
    rm -rf "$D/wycheproof"; git init -q "$D/wycheproof" && git -C "$D/wycheproof" remote add origin "$WYCHEPROOF_URL" \
      && git -C "$D/wycheproof" fetch -q --depth 1 origin "$WYCHEPROOF_COMMIT" && git -C "$D/wycheproof" checkout -q FETCH_HEAD \
      || { echo "   could not fetch Wycheproof"; return 1; }
  fi
  echo "   Wycheproof $(git -C "$D/wycheproof" rev-parse --short=12 HEAD)"
}
run() { # run <label> <command ...>: prints the output and the exit status
  local label="$1" t0=$SECONDS; shift
  "$@" 2>&1 | sed 's/^/   /'
  local rc=${PIPESTATUS[0]}
  echo "   -> $label: exit status $rc ($((SECONDS - t0)) s)"
  [ "$rc" -eq 0 ] || FAILED="$FAILED $label"
}

main() {
  [ $# -eq 0 ] && set -- composite lms mlkem mldsa slhdsa xmss xwing
  FAILED=""
  echo "# Self-tests of the reference implementations · $(date -u '+%d-%m-%Y %H:%M') UTC · $(python3 --version)"
  for X in "$@"; do
    echo; echo "== $X"
    case "$X" in
      composite) get "$RFC_URL/rfc10073.txt" rfc10073.txt && get "$RFC_URL/rfc8032.txt" rfc8032.txt \
                   && run composite python3 -B "$G/selftest_composite.py" "$D/rfc10073.txt" "$D/rfc8032.txt" ;;
      lms)       get "$RFC_URL/rfc8554.txt" rfc8554.txt && get "$RFC_URL/rfc9858.txt" rfc9858.txt \
                   && run lms bash -c "cd '$D' && python3 -B '$G/selftest_lms.py' rfc8554.txt rfc9858.txt" ;;
      mlkem)     wycheproof && run mlkem python3 -B "$G/selftest_mlkem.py" "$D/wycheproof/testvectors_v1" ;;
      mldsa)     wycheproof && run mldsa python3 -B "$G/selftest_mldsa.py" "$D/wycheproof/testvectors_v1" ;;
      slhdsa)    if openssl list -signature-algorithms 2>/dev/null | grep -qi 'SLH-DSA'; then
                   echo "   $(openssl version)"; run slhdsa python3 -B "$G/selftest_slhdsa.py"
                 else echo "   skipped: the openssl command on the PATH ($(openssl version 2>/dev/null | cut -d' ' -f1-2)) has no SLH-DSA"; fi ;;
      xmss)      get "$BOTAN_RAW/xmss_verify.vec" xmss_verify.vec && get "$BOTAN_RAW/xmss_invalid.vec" xmss_invalid.vec \
                   && run xmss python3 -B "$G/selftest_xmss.py" "$D" ;;
      xwing)     get "$XWING_DRAFT_URL" draft-connolly-cfrg-xwing-kem-11.txt \
                   && run xwing python3 -B "$G/selftest_xwing.py" "$D/draft-connolly-cfrg-xwing-kem-11.txt" ;;
      *) echo "   unknown: $X" ;;
    esac
  done
  echo; echo "FAILED:${FAILED:- none}"
  echo "END $(date -u +%H:%M) UTC"
}

main "$@" 2>&1 | clean | tee "$M/selftest.log"
