#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# Runs the ML-KEM families (E2c, E3, E11, E12) and the ML-DSA families (E4, E10, E13) of this repository through one
# of the test programs published in RatioLabsEU/pqc-field-notes, directory tests/, without changing them.
#
# Those programs read Wycheproof's vectors from $WORK/wycheproof/testvectors_v1 and do not clone Wycheproof if that
# directory is already a git repository. This script puts there a directory written by overlay.py: our files, under
# the names the programs expect. The line "Wycheproof 65ca494727a5" that most programs print is the commit pinned in
# their code; the files they read are ours.
#
# Usage:  bash run_harness.sh <harness> [arguments of its run.sh]
#         e.g.  bash run_harness.sh python        bash run_harness.sh openjdk 24 25 26 27
# Environment:
#   WORK               working directory (default ${TMPDIR:-/tmp}/pqc-edge-vectors-work)
#   REBUILD_VECTORS=1  write the vectors again (after a change in vectors/) without rebuilding the libraries
# Output: $WORK/harnesses/logs/<harness>.log, which ends with END_<harness>. Paths are printed relative to $WORK.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
FIELD_NOTES_URL=https://github.com/RatioLabsEU/pqc-field-notes
FIELD_NOTES_COMMIT=5b0fb83a779f121722ebe9dc080b349239b4b0ff

[ $# -ge 1 ] || { sed -n '4,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
A=$1; shift
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
FN=$WORK/pqc-field-notes; T=$WORK/harnesses/tests; W=$WORK/harnesses/work-$A; L=$WORK/harnesses/logs
mkdir -p "$T" "$W" "$L"
# Paths in the output: relative to $WORK, the repository and the home directory.
clean() { sed -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

# 1. The published test programs, at the pinned commit.
if [ "$(git -C "$FN" rev-parse HEAD 2>/dev/null)" != "$FIELD_NOTES_COMMIT" ]; then
  rm -rf "$FN"
  { git clone -q "$FIELD_NOTES_URL" "$FN" && git -C "$FN" -c advice.detachedHead=false checkout -q "$FIELD_NOTES_COMMIT"; } \
    || { echo "could not clone $FIELD_NOTES_URL at $FIELD_NOTES_COMMIT"; exit 2; }
fi
[ -f "$FN/tests/$A/run.sh" ] || { echo "pqc-field-notes has no test program tests/$A"; exit 2; }
# A copy of the one that runs, so that the clone stays as published (its results/ directory is not needed).
if [ ! -d "$T/$A" ]; then
  ( cd "$FN/tests" && tar cf - --exclude=results "$A" ) | ( cd "$T" && tar xf - )
fi

# 2. Our vectors, in place of Wycheproof's.
if [ "${REBUILD_VECTORS:-0}" = 1 ]; then
  rm -rf "$W/wycheproof" "$W/vectors"
  find "$W" -maxdepth 3 -name ready -delete 2>/dev/null
fi
if [ ! -d "$W/wycheproof/.git" ]; then
  mkdir -p "$W/wycheproof/testvectors_v1"
  python3 -I "$HERE/overlay.py" "$ROOT/vectors" "$W/wycheproof/testvectors_v1" >"$W/overlay.txt" || { echo "overlay.py failed"; exit 2; }
  ( cd "$W/wycheproof" && git init -q && git add -A \
    && GIT_AUTHOR_DATE=2000-01-01T00:00:00Z GIT_COMMITTER_DATE=2000-01-01T00:00:00Z \
       git -c user.name=overlay -c user.email=overlay@localhost commit -q -m "pqc-edge-vectors overlay" )
fi

# 3. The run. Some programs (arm32) leave one log per implementation in $WORK/logs: they are appended.
# XDG_CACHE_HOME keeps caches that a program does not place itself (pip, for example) under $WORK too.
{
  echo "# pqc-edge-vectors through tests/$A of pqc-field-notes $(echo $FIELD_NOTES_COMMIT | cut -c1-12) · $(date -u '+%d-%m-%Y %H:%M') UTC · $(uname -srm) · $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
  cat "$W/overlay.txt"
  ( cd "$T/$A" && WY="$W/wycheproof" WORK="$W" XDG_CACHE_HOME="$W/cache" bash run.sh "$@" )
  if [ -d "$W/logs" ]; then for f in "$W"/logs/*.log; do echo "#### $f"; cat "$f"; done; fi
  echo "END_$A $(date -u '+%d-%m-%Y %H:%M') UTC"
} 2>&1 | clean > "$L/$A.log"
tail -3 "$L/$A.log"
