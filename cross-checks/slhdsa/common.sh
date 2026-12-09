# Shared definitions for the scripts of this directory (sourced, not run).
#
# The SLH-DSA vectors of E1 and the HashSLH-DSA vectors of E7 are run through the published harness tests/slh-dsa of
# RatioLabsEU/pqc-field-notes, cloned from GitHub at a fixed commit, without changing its code: our vectors are put
# in the place of the harness's own edge cases (c/vectors/own_<set>.txt for the C part, languages/vectors/own/ for
# the other languages). The harness does not regenerate those files when they exist.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
HERE="$(cd "$(dirname "$0")" && pwd)"
export PYTHONDONTWRITEBYTECODE=1     # no __pycache__ in the repository (to_text.py imports generators/)
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
W="$WORK/slhdsa"; AD="$HERE/adapters"
mkdir -p "$W/logs"
FIELD_NOTES_COMMIT=5b0fb83a779f121722ebe9dc080b349239b4b0ff     # RatioLabsEU/pqc-field-notes, main branch
H="$W/pqc-field-notes/tests/slh-dsa"                            # the published harness
ALL_SETS="SLH-DSA-SHA2-128s SLH-DSA-SHAKE-128s SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f SLH-DSA-SHA2-192s SLH-DSA-SHAKE-192s SLH-DSA-SHA2-192f SLH-DSA-SHAKE-192f SLH-DSA-SHA2-256s SLH-DSA-SHAKE-256s SLH-DSA-SHA2-256f SLH-DSA-SHAKE-256f"

die() { echo "## $*"; exit 1; }
# Paths under $WORK are printed as "$WORK/..." (the harness prints absolute paths).
clean() { sed -u "s|$WORK|\$WORK|g"; }
fetch_commit() { # url dir full-commit: shallow fetch of a single commit
    if [ -d "$2/.git" ]; then [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || die "$2 is at another commit; remove it"; return 0; fi
    mkdir -p "$2" && git -C "$2" init -q && git -C "$2" remote add origin "$1" \
        && git -C "$2" fetch -q --depth 1 origin "$3" && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD \
        || die "could not fetch $1 at $3"
}
# The harness, and the vectors converted to its text formats ($W/text and $W/text-languages).
prepare() {
    local sum
    # one conversion at a time (several parts may run at once, each with its own harness work directory)
    exec 9>"$W/.prepare.lock"; flock 9
    fetch_commit https://github.com/RatioLabsEU/pqc-field-notes.git "$W/pqc-field-notes" "$FIELD_NOTES_COMMIT"
    echo "# Harness: RatioLabsEU/pqc-field-notes $(git -C "$W/pqc-field-notes" rev-parse --short=12 HEAD), tests/slh-dsa (unchanged)"
    sum=$(cd "$ROOT" && sha256sum vectors/e1/*.json vectors/e7/*.json cross-checks/slhdsa/adapters/to_text*.py | sha256sum | cut -c1-16)
    echo "# Vectors: vectors/e1 and vectors/e7, sha256 of the files and converters (sorted): $sum"
    if [ "$(cat "$W/text/.sum" 2>/dev/null)" != "$sum" ]; then
        rm -rf "$W/text" "$W/text-languages"
        python3 "$AD/to_text.py" "$ROOT/vectors" "$W/text" >"$W/logs/to_text.log" || die "to_text.py failed"
        python3 "$AD/to_text_languages.py" "$ROOT/vectors" "$W/text-languages" >"$W/logs/to_text_languages.log" || die "to_text_languages.py failed"
        echo "$sum" >"$W/text/.sum"
    fi
    flock -u 9
    echo "# Converted: E1 $(cat "$W"/text/SLH-DSA-*.txt | wc -l) lines, HashSLH-DSA $(cat "$W"/text/hash_SLH-DSA-*.txt | wc -l) valid or invalid" \
         "and $(cat "$W"/text/hash_acceptable_SLH-DSA-*.txt | wc -l) acceptable, HashML-DSA $(cat "$W"/text/hashmldsa_*.txt | wc -l)" \
         "($(tr '\n' ' ' <"$W/logs/to_text_languages.log"))"
}
