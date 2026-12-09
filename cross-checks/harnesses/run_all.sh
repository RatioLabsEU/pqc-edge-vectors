#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# Runs run_harness.sh for several test programs, one after another.
# Usage:  bash run_all.sh [<harness> ...]
#   A harness with arguments is written with colons:  openjdk:24:25:26:27
#   Without arguments: the eleven test programs that read ML-KEM or ML-DSA vectors (list below).
# Each one leaves $WORK/harnesses/logs/<harness>.log. Then summarize.sh gives the lines that matter.
HERE="$(cd "$(dirname "$0")" && pwd)"
[ $# -eq 0 ] && set -- python zig-std c-libraries rust-go small-packages mldsa-avx2-verifier major-libraries \
  processor-paths openjdk:24:25:26:27 arm32 other-architectures
for X in "$@"; do
  IFS=: read -r -a P <<< "$X"
  echo "== ${P[*]} $(date -u +%H:%M) UTC"
  bash "$HERE/run_harness.sh" "${P[@]}"
done
echo "END_ALL $(date -u +%H:%M) UTC"
