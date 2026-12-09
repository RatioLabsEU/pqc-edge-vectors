#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# libsodium against the families of this repository that it implements, in three builds:
#   1.0.22-RELEASE        the 1.0.22 release (commit 77e1ce5d6dee), the first with ML-KEM
#   stable                its stable branch at commit 1da488cd0f92, which has the fix of poly_tomsg
#   master                its main branch at commit 49110d93e038, which has the fix and adds ML-DSA-44 and
#                         SLH-DSA-SHA2-128s (not in a release yet)
# What runs:
#   ML-KEM-768 (E3, E2c, E11, E12)   the three builds; adapter tests/c-libraries/mlkem_libsodium.c of pqc-field-notes
#   X-Wing (E14)                     the three builds; adapter xwing_libsodium.c, compared with ../xwing/compare.py
#   ML-DSA-44 (E4, E10, E13)         main branch only; adapter mldsa_libsodium.c with tests/c-libraries/mldsa_harness.h
#   SLH-DSA-SHA2-128s (E1)           main branch only; adapter slhdsa_libsodium.c with tests/slh-dsa/c/slhdsa_harness.h
# Before ours, ML-DSA-44 and SLH-DSA-SHA2-128s run the public vectors (Wycheproof commit c0cfeee06548; NIST ACVP,
# ACVP-Server commit 975de31eb83d): a failure on our vectors would not count if the library failed the public ones.
# The ML-KEM lines of E2c are left out of the output (libsodium does not check the hash of an expanded key; see
# vectors/e2c/README.md), but they are in the totals.
#
# Usage:  bash run_libsodium.sh
# Needs: git, gcc, make, autoconf, automake, libtool (for the branches without a configure script), python3.
# Everything is downloaded and built under $WORK/libsodium (WORK defaults to ${TMPDIR:-/tmp}/pqc-edge-vectors-work).
# Output: standard output, and a copy in $WORK/libsodium/run_libsodium.log. Paths are printed relative to $WORK.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
SODIUM_URL=https://github.com/jedisct1/libsodium
declare -A SODIUM_COMMIT=( [1.0.22-RELEASE]=77e1ce5d6dee871c49ef211222ba18ef0c486bda
                           [stable]=1da488cd0f9234830ffa0a744ef2e0f60abe3c10
                           [master]=49110d93e0389587dbd3ab9f4438cb9df316c268 )
FIELD_NOTES_URL=https://github.com/RatioLabsEU/pqc-field-notes
FIELD_NOTES_COMMIT=5b0fb83a779f121722ebe9dc080b349239b4b0ff
WYCHEPROOF_URL=https://github.com/C2SP/wycheproof.git
WYCHEPROOF_COMMIT=c0cfeee0654850a5f407628a00381e6e685227cd
ACVP_URL=https://github.com/usnistgov/ACVP-Server.git
ACVP_COMMIT=975de31eb83d87039ec88934fdc47d8c312b892d
X=$WORK/libsodium; FN=$WORK/pqc-field-notes; V=$X/vectors; O=$X/adapters
mkdir -p "$X" "$V" "$O"
clean() { sed -u -e "s|$WORK|\$WORK|g" -e "s|$ROOT|<repository>|g" -e "s|$HOME|~|g"; }

# fetch <url> <directory> <full commit>: clone without history of the pinned commit.
fetch() {
  if [ "$(git -C "$2" rev-parse HEAD 2>/dev/null)" != "$3" ]; then
    rm -rf "$2"
    { git init -q "$2" && git -C "$2" remote add origin "$1" && git -C "$2" fetch -q --depth 1 origin "$3" \
      && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD; } || { echo "could not clone $1 at $3"; return 1; }
  fi
}

prepare() {
  # The test programs of pqc-field-notes (adapters, harness headers and converters).
  if [ "$(git -C "$FN" rev-parse HEAD 2>/dev/null)" != "$FIELD_NOTES_COMMIT" ]; then
    rm -rf "$FN"
    { git clone -q "$FIELD_NOTES_URL" "$FN" && git -C "$FN" -c advice.detachedHead=false checkout -q "$FIELD_NOTES_COMMIT"; } \
      || { echo "could not clone $FIELD_NOTES_URL at $FIELD_NOTES_COMMIT"; exit 2; }
  fi
  C=$FN/tests/c-libraries
  cp "$HERE"/mldsa_libsodium.c "$HERE"/slhdsa_libsodium.c "$HERE"/xwing_libsodium.c "$C/mldsa_harness.h" "$O/"
  cp "$FN/tests/slh-dsa/c/slhdsa_harness.h" "$O/"
  # Our vectors as text. ML-KEM and ML-DSA: the directory of ../harnesses/overlay.py and the converters of
  # tests/c-libraries, as that test program does. SLH-DSA: e1_to_text.py. X-Wing: ../xwing/to_text.py.
  rm -rf "$V/overlay"; mkdir -p "$V/overlay"
  python3 -I "$HERE/../harnesses/overlay.py" "$ROOT/vectors" "$V/overlay" >/dev/null
  python3 -I "$C/mlkem_to_text.py" "$V/overlay" 768 > "$V/mlkem_768.txt"
  python3 -I "$C/wycheproof_to_text.py" "$V/overlay/mldsa_44_verify_test.json" > "$V/mldsa_44.txt"
  python3 -I "$HERE/e1_to_text.py" "$ROOT/vectors" "$V/e1" >/dev/null
  python3 -I "$HERE/../xwing/to_text.py" "$ROOT/vectors/e14" "$V/xwing.txt"
  # The public vectors: Wycheproof (ML-DSA-44) and NIST ACVP (SLH-DSA, sparse checkout of the three directories).
  fetch "$WYCHEPROOF_URL" "$X/wycheproof" "$WYCHEPROOF_COMMIT" || exit 2
  python3 -I "$C/wycheproof_to_text.py" "$X/wycheproof/testvectors_v1/mldsa_44_verify_test.json" > "$V/wycheproof_mldsa_44.txt"
  if [ "$(git -C "$X/acvp" rev-parse HEAD 2>/dev/null)" != "$ACVP_COMMIT" ]; then
    rm -rf "$X/acvp"
    { git clone -q --filter=blob:none --no-checkout "$ACVP_URL" "$X/acvp" && git -C "$X/acvp" sparse-checkout init --cone \
      && git -C "$X/acvp" sparse-checkout set gen-val/json-files/SLH-DSA-keyGen-FIPS205 \
           gen-val/json-files/SLH-DSA-sigGen-FIPS205 gen-val/json-files/SLH-DSA-sigVer-FIPS205 \
      && git -C "$X/acvp" -c advice.detachedHead=false checkout -q "$ACVP_COMMIT"; } || { echo "could not clone $ACVP_URL at $ACVP_COMMIT"; exit 2; }
  fi
  python3 -I "$FN/tests/slh-dsa/c/acvp_to_text.py" "$X/acvp/gen-val/json-files" "$V/acvp" >/dev/null
}

# build <name>: static build of a pinned commit in $X/inst-<name>.
build() {
  local S=$X/src-$1 I=$X/inst-$1
  fetch "$SODIUM_URL" "$S" "${SODIUM_COMMIT[$1]}" || return 1
  if [ ! -f "$I/lib/libsodium.a" ]; then
    ( cd "$S" && { [ -f configure ] || ./autogen.sh -s >/dev/null 2>&1; } && ./configure --prefix="$I" --disable-shared -q >"$X/build-$1.log" 2>&1 \
      && make -s -j"$(nproc)" >>"$X/build-$1.log" 2>&1 && make -s install >>"$X/build-$1.log" 2>&1 ) \
      || { echo "== $1: does not build (see $X/build-$1.log)"; return 1; }
  fi
}

main() {
  prepare
  echo "# libsodium · $(date -u '+%d-%m-%Y %H:%M') UTC · $(gcc --version | head -1)"
  echo "# test programs: RatioLabsEU/pqc-field-notes $(echo $FIELD_NOTES_COMMIT | cut -c1-12)"

  echo; echo "########## ML-KEM-768 (E3, E2c, E11, E12): $(wc -l < "$V/mlkem_768.txt") vectors"
  for REF in master stable 1.0.22-RELEASE; do
    S=$X/src-$REF; I=$X/inst-$REF
    build "$REF" || continue
    echo "== libsodium $REF  commit $(git -C "$S" rev-parse --short=12 HEAD) of $(git -C "$S" log -1 --format=%cd --date=format:%d-%m-%Y)"
    grep -n "<< 1) + MLKEM768_Q" "$S"/src/libsodium/crypto_kem/mlkem768/ref/kem_mlkem768_ref.c 2>/dev/null | sed 's/^/   code: /' || echo "   no ML-KEM"
    gcc -O2 -Wall -I"$I/include" -I"$FN/tests/c-libraries" "$FN/tests/c-libraries/mlkem_libsodium.c" "$I/lib/libsodium.a" -o "$X/_mk_$REF" 2>"$X/cc-$REF.log" \
      || { echo "   the adapter does not build: $(head -2 "$X/cc-$REF.log" | tr '\n' ' ')"; continue; }
    "$X/_mk_$REF" "$V/mlkem_768.txt" 768 2>&1 | grep -v "E2c" | cut -c1-230
  done

  echo; echo "########## X-Wing (E14): $(wc -l < "$V/xwing.txt") vectors"
  for REF in 1.0.22-RELEASE stable master; do
    I=$X/inst-$REF; [ -f "$I/lib/libsodium.a" ] || { echo "== $REF: not built"; continue; }
    gcc -O2 -Wall -I"$I/include" "$O/xwing_libsodium.c" "$I/lib/libsodium.a" -lpthread -o "$O/_xw_$REF" 2>"$O/cc-xw-$REF.log" \
      || { echo "== $REF: the adapter does not build: $(head -2 "$O/cc-xw-$REF.log" | tr '\n' ' ')"; continue; }
    "$O/_xw_$REF" "$V/xwing.txt" > "$O/xwing_$REF.txt" 2>&1
    python3 -I "$HERE/../xwing/compare.py" "$V/xwing.txt" "$O/xwing_$REF.txt" "libsodium $REF ($(git -C "$X/src-$REF" rev-parse --short=12 HEAD))" "$ROOT/vectors/e14"
  done

  I=$X/inst-master; S=$X/src-master
  echo; echo "########## ML-DSA-44, main branch $(git -C "$S" rev-parse --short=12 HEAD)"
  if gcc -O2 -Wall -I"$I/include" -I"$O" "$O/mldsa_libsodium.c" "$I/lib/libsodium.a" -lpthread -o "$O/_md" 2>"$O/cc-md.log"; then
    echo "-- public Wycheproof ($(git -C "$X/wycheproof" rev-parse --short=12 HEAD)), $(wc -l < "$V/wycheproof_mldsa_44.txt") lines"
    LS_NAME=" [Wycheproof]" "$O/_md" "$V/wycheproof_mldsa_44.txt" 44 2>&1 | cut -c1-260
    echo "-- this repository (E4, E10 and E13), $(wc -l < "$V/mldsa_44.txt") lines"
    LS_NAME=" [E4 E10 E13]" "$O/_md" "$V/mldsa_44.txt" 44 2>&1 | cut -c1-260
  else echo "the adapter does not build: $(head -3 "$O/cc-md.log" | tr '\n' ' ')"; fi

  echo; echo "########## SLH-DSA-SHA2-128s, main branch $(git -C "$S" rev-parse --short=12 HEAD)"
  if gcc -O2 -Wall -I"$I/include" -I"$O" "$O/slhdsa_libsodium.c" "$I/lib/libsodium.a" -lpthread -o "$O/_slh" 2>"$O/cc-slh.log"; then
    echo "-- NIST ACVP ($(git -C "$X/acvp" rev-parse --short=12 HEAD)), $(wc -l < "$V/acvp/SLH-DSA-SHA2-128s.txt") lines"
    LS_NAME=" [ACVP]" "$O/_slh" "$V/acvp/SLH-DSA-SHA2-128s.txt" kg,sg,sv 2>&1 | cut -c1-260
    echo "-- this repository (E1), $(wc -l < "$V/e1/SLH-DSA-SHA2-128s.txt") lines"
    LS_NAME=" [E1]" "$O/_slh" "$V/e1/SLH-DSA-SHA2-128s.txt" kg,sg,sv 2>&1 | cut -c1-260
  else echo "the adapter does not build: $(head -3 "$O/cc-slh.log" | tr '\n' ' ')"; fi
  echo "END $(date -u +%H:%M) UTC"
}

main 2>&1 | clean | tee "$X/run_libsodium.log"
