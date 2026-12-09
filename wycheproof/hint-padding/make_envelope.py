# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""Builds the vectorgen "add" envelopes of the hint-padding contribution to C2SP/wycheproof.

For each ML-DSA parameter set it reads our E10 file (vectors/e10/mldsa_NN_verify_domain_test.json) and the
Wycheproof file the vectors go into (testvectors_v1/mldsa_NN_verify_test.json), and writes envelope_mldsa_NN.json
in the shape that doc/vectorgen.md gives for "A New Group in an Existing File":

  groupTemplate  our test group without its tests (keys in the order of the Wycheproof groups)
  tests          the chosen tests, without tcId, keys in the order the Wycheproof file uses
  notes          the entry of every flag of those tests that the Wycheproof file does not define (omitted if none)

The chosen test is tcId 17 of each E10 file: a valid signature (that of tcId 1) with the last padding byte of the
hint section, position omega - 1, set to 1. The script checks that this is the only difference between the two.
Flags of ours that Wycheproof already defines under another name are renamed (FLAG_MAP).

Usage: make_envelope.py <our vectors/e10 directory> <Wycheproof testvectors_v1 directory> [output directory]
The output directory defaults to the directory of this script. Standard library only.
"""
import json
import os
import sys

#              k  omega  (FIPS 204, Table 1)
PARAMS = {"44": (4, 80), "65": (6, 55), "87": (8, 75)}

CHOSEN = [17]                       # tcIds of our E10 files that go into the envelope
BASE = 1                            # tcId of the valid signature they were made from
EXPECTED_COMMENT = "valid signature with the last padding byte of the hint section (position omega - 1) set to 1"

# Our flag -> the Wycheproof flag with the same meaning. Wycheproof's own vector with non-zero hint padding
# ("signature with non-zero padding in hints") carries InvalidHintsEncoding.
FLAG_MAP = {"HintPadding": "InvalidHintsEncoding"}
# The comment follows the style of the hint cases of the Wycheproof files ("signature with non-zero padding in hints").
NEW_COMMENT = "signature with a non-zero last padding byte in hints"
# A source name of our own for this group, as doc/vectorgen.md asks ("Choosing a Source Name"): repository and topic,
# so that it can be regenerated later without touching other groups of the same repository.
SOURCE = {"name": "github/RatioLabsEU/pqc-edge-vectors/hint-padding", "version": "0.1"}


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def their_test_order(theirs, keys):
    """Key order of the first Wycheproof test that has exactly these keys (plus tcId)."""
    for g in theirs["testGroups"]:
        for t in g["tests"]:
            order = [k for k in t if k != "tcId"]
            if set(order) == set(keys):
                return order
    raise SystemExit("no Wycheproof test has the keys %s" % sorted(keys))


def their_group_order(theirs):
    orders = {tuple(k for k in g if k != "tests") for g in theirs["testGroups"]}
    if len(orders) != 1:
        raise SystemExit("Wycheproof groups have more than one key order: %s" % sorted(orders))
    return list(orders.pop())


def check_padding_byte(ps, base, test):
    """The chosen test must be the base signature with only hint byte omega - 1 changed from 0 to 1."""
    k, omega = PARAMS[ps]
    a, b = bytes.fromhex(base["sig"]), bytes.fromhex(test["sig"])
    pos = len(a) - k - 1                 # the hint section is the last omega + k bytes; this is its byte omega - 1
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    if len(a) != len(b) or diff != [pos] or a[pos] != 0 or b[pos] != 1:
        raise SystemExit("ML-DSA-%s tcId %d is not tcId %d with hint byte omega - 1 set to 1" % (ps, test["tcId"], base["tcId"]))
    for key in ("msg", "ctx"):
        if base.get(key) != test.get(key):
            raise SystemExit("ML-DSA-%s tcId %d: %s differs from tcId %d" % (ps, test["tcId"], key, base["tcId"]))
    used = a[len(a) - 1]                 # last cumulative count = number of hint indices in use
    return pos, used, omega


def envelope(ps, ours, theirs):
    if len(ours["testGroups"]) != 1:
        raise SystemExit("ML-DSA-%s: expected one group in our file" % ps)
    group = ours["testGroups"][0]
    by_id = {t["tcId"]: t for t in group["tests"]}

    group_order = their_group_order(theirs)
    if set(group_order) != set(k for k in group if k != "tests"):
        raise SystemExit("ML-DSA-%s: our group keys differ from Wycheproof's: %s" % (ps, group_order))
    template = {k: group[k] for k in group_order}
    template["source"] = dict(SOURCE)
    # publicKeyDer must be the same SubjectPublicKeyInfo wrapping as in the Wycheproof file, around our publicKey.
    g0 = theirs["testGroups"][0]
    prefix = g0["publicKeyDer"][:-len(g0["publicKey"])]
    if not (g0["publicKeyDer"].endswith(g0["publicKey"]) and group["publicKeyDer"] == prefix + group["publicKey"]):
        raise SystemExit("ML-DSA-%s: our publicKeyDer is not the Wycheproof SPKI prefix + publicKey" % ps)

    tests, flags_used, report = [], [], []
    for tc in CHOSEN:
        t = by_id[tc]
        if t["comment"] != EXPECTED_COMMENT or t["result"] != "invalid":
            raise SystemExit("ML-DSA-%s tcId %d is not the expected vector: %r" % (ps, tc, t["comment"]))
        pos, used, omega = check_padding_byte(ps, by_id[BASE], t)
        # An empty context is left out, as in all but one of the tests of the Wycheproof files.
        keys = [k for k in t if k != "tcId" and not (k == "ctx" and t[k] == "")]
        order = their_test_order(theirs, keys)
        new = {k: t[k] for k in order}
        new["comment"] = NEW_COMMENT
        new["flags"] = [FLAG_MAP.get(f, f) for f in t["flags"]]
        for f in t["flags"]:
            if f in FLAG_MAP and FLAG_MAP[f] not in theirs["notes"]:
                raise SystemExit("Wycheproof does not define %s" % FLAG_MAP[f])
        flags_used += [f for f in new["flags"] if f not in flags_used]
        tests.append(new)
        report.append("our tcId %d: differs from tcId %d only in signature byte %d = hint index byte omega - 1 = %d "
                      "(%d of the %d index bytes in use), 0 -> 1; flags %s -> %s"
                      % (tc, BASE, pos, omega - 1, used, omega, t["flags"], new["flags"]))

    notes = {}
    for f in flags_used:
        if f not in theirs["notes"]:
            if f not in ours["notes"]:
                raise SystemExit("flag %s is defined neither by Wycheproof nor by us" % f)
            notes[f] = ours["notes"][f]

    env = {"groupTemplate": template, "tests": tests}
    if notes:
        env["notes"] = notes
    return env, report, notes


def main(e10, wyche, out):
    for ps in ("44", "65", "87"):
        ours = load(os.path.join(e10, "mldsa_%s_verify_domain_test.json" % ps))
        theirs = load(os.path.join(wyche, "mldsa_%s_verify_test.json" % ps))
        env, report, notes = envelope(ps, ours, theirs)
        name = "envelope_mldsa_%s.json" % ps
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(env, indent=2, ensure_ascii=False) + "\n")
        print("%s: %d test(s); source %s %s" % (name, len(env["tests"]), env["groupTemplate"]["source"]["name"],
                                              env["groupTemplate"]["source"]["version"]))
        for line in report:
            print("  " + line)
        print("  publicKeyDer: SPKI prefix %s (the same as the first group of the Wycheproof file) + publicKey"
              % env["groupTemplate"]["publicKeyDer"][:-len(env["groupTemplate"]["publicKey"])])
        print("  test keys: %s" % list(env["tests"][0]))
        print("  notes: %s" % (sorted(notes) if notes else "none (every flag is already defined by Wycheproof)"))
    return 0


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else os.path.dirname(os.path.abspath(__file__))))
