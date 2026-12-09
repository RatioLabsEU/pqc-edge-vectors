#!/usr/bin/env bash
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#
# Applies the three envelopes of this directory to C2SP/wycheproof at a fixed commit with Wycheproof's own tool
# (vectorgen, doc/vectorgen.md, "A New Group in an Existing File"), checks the result with "vectorgen fmt --check",
# "vectorgen lint", "go test ./...", twistcheck and schemagen, prints "git diff --stat" and writes the full diff to hint-padding.diff.
#
# Usage: bash apply.sh
#   WORK  directory to clone Wycheproof into; must not exist (default: ${TMPDIR:-/tmp}/wycheproof-hint-padding)
#   REPO  repository to clone (default: https://github.com/C2SP/wycheproof)
#   OUT   directory for hint-padding.diff (default: the directory of this script)
# Needs git and Go 1.27 or newer (vectorgen uses the JSON v2 packages of the standard library).
set -euo pipefail

COMMIT=c0cfeee0654850a5f407628a00381e6e685227cd
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/wycheproof-hint-padding}"
REPO="${REPO:-https://github.com/C2SP/wycheproof}"
OUT="${OUT:-$HERE}"

if [ -e "$WORK" ]; then
    echo "error: WORK already exists; remove it or set WORK to a new directory" >&2
    exit 1
fi

echo "== clone $REPO, check out $COMMIT"
git clone --quiet "$REPO" "$WORK"
cd "$WORK"
git -c advice.detachedHead=false checkout --quiet "$COMMIT"
git log -1 --format='%H %cd'
go version

for ps in 44 65 87; do
    echo "== vectorgen add: envelope_mldsa_${ps}.json -> testvectors_v1/mldsa_${ps}_verify_test.json"
    go run ./tools/vectorgen add --vectors "testvectors_v1/mldsa_${ps}_verify_test.json" \
        --input "$HERE/envelope_mldsa_${ps}.json"
done

status=0
echo "== vectorgen fmt --check 'testvectors_v1/*.json'"
if go run ./tools/vectorgen fmt --check 'testvectors_v1/*.json'; then echo "fmt --check: OK"; else echo "fmt --check: FAILED"; status=1; fi
echo "== vectorgen lint"
if go run ./tools/vectorgen lint; then echo "lint: OK"; else echo "lint: FAILED"; status=1; fi
# The other checks that the vectorlint workflow of Wycheproof runs on a pull request.
echo "== go test ./..."
if go test ./... 2>&1 | tail -8; [ "${PIPESTATUS[0]}" -eq 0 ]; then echo "go test: OK"; else echo "go test: FAILED"; status=1; fi
echo "== twistcheck"
if go run ./tools/twistcheck 2>&1 | tail -5; [ "${PIPESTATUS[0]}" -eq 0 ]; then echo "twistcheck: OK"; else echo "twistcheck: FAILED"; status=1; fi
echo "== schemagen"
if go run ./tools/schemagen 2>&1 | tail -5; [ "${PIPESTATUS[0]}" -eq 0 ]; then echo "schemagen: OK"; else echo "schemagen: FAILED"; status=1; fi

echo "== git status --short"
git status --short
echo "== git diff --stat"
git diff --stat
git diff > "$OUT/hint-padding.diff"
echo "== full diff written to hint-padding.diff: $(wc -l < "$OUT/hint-padding.diff") lines, $(wc -c < "$OUT/hint-padding.diff") bytes"
exit $status
