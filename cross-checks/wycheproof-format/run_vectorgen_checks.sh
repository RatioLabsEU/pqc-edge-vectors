#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# Checks that every vector file of this repository is in the canonical format of Wycheproof and valid against its
# schema, with Wycheproof's own tool: `vectorgen fmt --check` and `vectorgen lint` (C2SP/wycheproof, doc/vectorgen.md).
# The files are copied into testvectors_v1/ of a clone of Wycheproof at the commit below, and the schemas of
# ../../schemas into its schemas/ directory.
#
# Usage:  bash run_vectorgen_checks.sh
# Needs: git, Go 1.27 or later. Everything is cloned under $WORK/wycheproof-format (WORK defaults to
# ${TMPDIR:-/tmp}/pqc-edge-vectors-work).
# Output: standard output, and a copy in $WORK/wycheproof-format/run_vectorgen_checks.log.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
WYCHEPROOF_URL=https://github.com/C2SP/wycheproof.git
WYCHEPROOF_COMMIT=c0cfeee0654850a5f407628a00381e6e685227cd
M=$WORK/wycheproof-format; W=$M/wycheproof
mkdir -p "$M"

main() {
  if [ "$(git -C "$W" rev-parse HEAD 2>/dev/null)" != "$WYCHEPROOF_COMMIT" ]; then
    rm -rf "$W"
    { git init -q "$W" && git -C "$W" remote add origin "$WYCHEPROOF_URL" && git -C "$W" fetch -q --depth 1 origin "$WYCHEPROOF_COMMIT" \
      && git -C "$W" -c advice.detachedHead=false checkout -q FETCH_HEAD; } || { echo "could not fetch Wycheproof"; return 1; }
  fi
  git -C "$W" checkout -q -- . && git -C "$W" clean -qfd
  echo "# vectorgen of C2SP/wycheproof $(git -C "$W" rev-parse --short=12 HEAD) · $(date -u '+%d-%m-%Y %H:%M') UTC · $(go version | cut -d' ' -f3)"
  echo "# Wycheproof has $(ls "$W/testvectors_v1" | wc -l) vector files and $(ls "$W/schemas" | wc -l) schemas"
  local n=0 f b ours=()
  for f in "$ROOT"/vectors/*/*.json; do
    b=$(basename "$f")
    [ -e "$W/testvectors_v1/$b" ] && { echo "NAME COLLISION with a Wycheproof file: $b"; return 1; }
    cp "$f" "$W/testvectors_v1/$b"; ours+=("testvectors_v1/$b"); n=$((n + 1))
  done
  local s=0
  for f in "$ROOT"/schemas/*.json; do
    b=$(basename "$f")
    [ -e "$W/schemas/$b" ] && { echo "SCHEMA NAME COLLISION: $b"; return 1; }
    cp "$f" "$W/schemas/$b"; s=$((s + 1))
  done
  echo "# copied: $n vector files of this repository and $s schemas"
  echo; echo "== vectorgen fmt --check, on the $n files of this repository"
  ( cd "$W" && go run ./tools/vectorgen fmt --check "${ours[@]}" 2>&1 | tail -12 ); echo "exit status ${PIPESTATUS[0]}"
  echo; echo "== vectorgen lint, on every file (Wycheproof's and ours)"
  ( cd "$W" && go run ./tools/vectorgen lint 2>&1 | sed -E 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //' | grep -v '^✅' | tail -12 )
  echo "END $(date -u +%H:%M) UTC"
}

main 2>&1 | sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g" | tee "$M/run_vectorgen_checks.log"
