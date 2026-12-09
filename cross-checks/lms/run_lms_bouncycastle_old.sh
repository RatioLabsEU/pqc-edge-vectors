#!/usr/bin/env bash
# E9 (LMS and HSS verification): the 1,356 vectors of vectors/e9 against Bouncy Castle Java 1.79 to 1.87
# (bcprov-jdk18on from Maven Central), with the same adapter as run_lms.sh, compiled against each version. Prints the
# table "Earlier Bouncy Castle versions" of vectors/e9/README.md.
#
# The adapter adapters/LmsBc.java uses the classes in org.bouncycastle.crypto (HSSPublicKeyParameters, HSSSigner).
# Up to 1.85 those classes are in org.bouncycastle.pqc.crypto.lms; for those versions adapters/LmsBcOld.java, the same
# code with the old imports, is used. 1.86 has both packages (the old one deprecated): it is run with each. 1.87 no
# longer has the old package. Each version is compared with the expected results and with 1.87.
#
# Needs: Linux, curl, python3 (3.8 or later), a JDK (javac, java). Everything is downloaded under $WORK/lms;
# nothing is installed system-wide and nothing is written in the repository.
#
# Usage:  bash run_lms_bouncycastle_old.sh       (WORK=/some/dir to choose the working directory;
#                                                  default ${TMPDIR:-/tmp}/pqc-edge-vectors-work)
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1     # no __pycache__ in the repository
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/pqc-edge-vectors-work}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"
W="$WORK/lms"; AD="$HERE/adapters"; B="$W/bc"; C="$W/bin/bc-old"; R="$W/results-bc-old"
mkdir -p "$B" "$C" "$R" "$W/logs"
T0=$SECONDS
U=https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on
# version and sha256 of bcprov-jdk18on-<version>.jar
JARS="1.79 0d81ecc3124536b539bce9aa3fe9621b7f84c9cee371b635a5b31c78b79ab1da
1.80 e8ad209f8c58d291a37ca9750e9e9fac60596956c983e49dd8282381dd8b3249
1.81 249f396412b0c0ce67f25c8197da757b241b8be3ec4199386c00704a2457459b
1.82 14cde2fdfaa8890480a8e5b67aceef0c90f96682c1e23c133bafdc9e0b3255ce
1.83 82cf3a2af766c3bc874f6d36b9f20a8b99a8f09762dc776e8a227a45d8daaafb
1.84 64d6c5a6121fcd927152dd182cbed39afe0fda641a970d9bcc0c9cb1858b2731
1.85 20af26bf6060bb8005cc2389916812c1e0e998dc48d2ced7131b89461b54cff7
1.86 2af190b300cbb0b35e248ccf5f4a06b6072030aeb3da7a98ec73abe5b4cb371f
1.87 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa"

die() { echo "## $*"; exit 1; }

echo "# E9 (LMS/HSS verification) against Bouncy Castle Java 1.79 to 1.87"
echo "# Machine: $(uname -sm), $(nproc) cores; $(java -version 2>&1 | head -1)"
cd "$WORK" || die "no work directory"
python3 "$AD/to_text_lms.py" "$ROOT/vectors/e9" "lms/results-bc-old/vectors_lms.txt" || die "could not convert the vectors"
T="$R/vectors_lms.txt"

echo "== downloads (Maven Central)"
while read -r v sha; do
    J="$B/bcprov-jdk18on-$v.jar"
    [ -f "$J" ] || curl -sSfL -o "$J" "$U/$v/bcprov-jdk18on-$v.jar" || die "could not download bcprov-jdk18on-$v.jar"
    [ "$(sha256sum "$J" | cut -c1-64)" = "$sha" ] || die "bcprov-jdk18on-$v.jar: sha256 is not the pinned one"
    echo "   bcprov-jdk18on-$v.jar sha256 $sha (pinned);" \
         "sha1 $([ "$(sha1sum "$J" | cut -c1-40)" = "$(curl -sSfL "$U/$v/bcprov-jdk18on-$v.jar.sha1" | cut -c1-40)" ] && echo matches || echo 'DOES NOT MATCH') the published .sha1"
done <<< "$JARS"

# run <label> <version> <adapter class>: compiles the adapter against the jar and runs it; 1 if it does not compile.
run() {
    local label="$1" v="$2" cls="$3" J="$B/bcprov-jdk18on-$2.jar" D="$C/$1"
    rm -rf "$D"; mkdir -p "$D"
    javac -cp "$J" -d "$D" "$AD/$cls.java" 2>"$W/logs/javac-$label.log" || return 1
    java -cp "$D:$J" "$cls" "$T" >"$R/res_bc-$label.txt" 2>"$W/logs/java-$label.log"
    echo "   $label: adapter $cls, exit code $?, $(wc -l < "$R/res_bc-$label.txt") lines"
}

echo "== runs"
for v in 1.79 1.80 1.81 1.82 1.83 1.84 1.85 1.86 1.87; do
    run "$v" "$v" LmsBc || run "$v" "$v" LmsBcOld || die "neither adapter compiles against $v: $(head -1 "$W/logs/javac-$v.log")"
done
for v in 1.86 1.87; do
    run "$v-old-package" "$v" LmsBcOld \
        || echo "   $v-old-package: the package org.bouncycastle.pqc.crypto.lms does not exist ($(grep -m1 -o 'package org.bouncycastle.pqc.crypto.lms does not exist' "$W/logs/javac-$v-old-package.log" || head -1 "$W/logs/javac-$v-old-package.log" | sed 's|.*/||'))"
done

echo
echo "== results (each version against the expected results, and the number of vectors whose status differs from 1.87)"
for f in 1.79 1.80 1.81 1.82 1.83 1.84 1.85 1.86 1.86-old-package 1.87; do
    [ -f "$R/res_bc-$f.txt" ] || continue
    python3 "$AD/summarize_lms.py" "$T" "$R/res_bc-$f.txt" "Bouncy Castle $f" "$ROOT/vectors/e9" --against "$R/res_bc-1.87.txt" 1.87
done
echo
echo "# per-vector results: \$WORK/lms/results-bc-old/res_bc-<version>.txt; total time $((SECONDS - T0)) s"
