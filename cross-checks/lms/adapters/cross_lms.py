"""Cross-check of the E9 vectors (LMS/HSS verification) against independent implementations.

Usage: cross_lms.py <e9 directory> <work directory> <name>=<command> [<name>=<command> ...]

Each command must contain {txt}, which is replaced by the path of the vector file written by to_text_lms.py; the
adapter prints one line "<id> <status>" per vector (valid | invalid[:detail] | keyreject[:detail] | na[:why]).
If an adapter dies or hangs, the next vector is recorded as "crash" (or "hang") and the adapter is restarted after it.

How statuses are read:
  valid                      -> accepts
  invalid, invalid:exc:...   -> rejects (an exception during verification is a rejection; it is listed apart)
  keyreject                  -> rejects, unless the HSS key is well formed (60 bytes, 1 <= L <= 9, RFC 8554
                                typecodes): then the implementation does not support that key ("unsupported")
  na                         -> the vector cannot be expressed through the implementation's interface
"acceptable" vectors are reported apart (accepts / rejects), never as agreement or disagreement.

Writes <work>/res_<name>.txt and prints the tables in Markdown. Standard library only.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import collections
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import to_text_lms  # noqa: E402


def m_of(t):
    """m of an LMS typecode of RFC 8554 (5..9) or RFC 9858 (10..24); 0 if unknown."""
    return 32 if t in range(5, 10) or t in range(15, 20) else 24 if t in range(10, 15) or t in range(20, 25) else 0


def well_formed_key(pk):
    """A key with a defined LMS and LM-OTS typecode, the matching length and 1 <= L <= 9."""
    if len(pk) < 12:
        return False
    L, lt, ot = (int.from_bytes(pk[i:i + 4], "big") for i in (0, 4, 8))
    return 1 <= L <= 9 and m_of(lt) and len(pk) == 28 + m_of(lt) and ot in range(1, 17)


def run_adapter(cmd, txt, ids, work, name):
    got, todo, part = {}, list(ids), 0
    lines = {l.split(" ", 1)[0]: l for l in open(txt, encoding="ascii")}
    while todo:
        part += 1
        path = os.path.join(work, "in_%s_%d.txt" % (name, part))
        with open(path, "w", encoding="ascii", newline="\n") as f:
            f.writelines(lines[i] for i in todo)
        try:
            p = subprocess.run(cmd.replace("{txt}", path), shell=True, capture_output=True, text=True, timeout=900)
            out, dead = p.stdout, p.returncode != 0
        except subprocess.TimeoutExpired as e:
            out, dead = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""), "hang"
        os.remove(path)
        for l in out.splitlines():
            t = l.split()
            if len(t) == 2:
                got[t[0]] = t[1]
        rest = [i for i in todo if i not in got]
        if not rest:
            break
        got[rest[0]] = "hang" if dead == "hang" else "crash"
        if not dead:
            print("warning: %s produced no line for %s" % (name, rest[0]), file=sys.stderr)
        todo = rest[1:]
    with open(os.path.join(work, "res_%s.txt" % name), "w", encoding="ascii", newline="\n") as f:
        for i in ids:
            f.write("%s %s\n" % (i, got[i]))
    return got


def outcome(status, pk):
    if status == "valid":
        return "accept"
    if status.startswith("invalid"):
        return "reject"
    if status.startswith("keyreject"):
        return "unsupported" if well_formed_key(pk) else "reject"
    if status.startswith("na"):
        return "na"
    return status   # crash, hang


def main(e9, work, adapters):
    os.makedirs(work, exist_ok=True)
    txt = os.path.join(work, "vectors_lms.txt")
    to_text_lms.main(e9, txt)
    meta = {}
    for path in sorted(os.listdir(e9)):
        if not path.endswith("_verify_test.json"):
            continue
        d = json.load(open(os.path.join(e9, path), encoding="utf-8"))
        for g in d["testGroups"]:
            for t in g["tests"]:
                meta["%s#%d" % (to_text_lms.short(path), t["tcId"])] = (t["result"], t["flags"], t["comment"],
                                                                         bytes.fromhex(g["publicKey"]))
    ids = list(meta)
    names, res = [], {}
    for a in adapters:
        name, cmd = a.split("=", 1)
        names.append(name)
        res[name] = run_adapter(cmd, txt, ids, work, name)
        print("ran", name, file=sys.stderr)

    # per implementation
    print("## Per implementation\n")
    print("| Implementation | valid: accepts / rejects | invalid: rejects / ACCEPTS | acceptable: accepts / rejects |"
          " not run (na / unsupported) | crash or hang | exceptions on reject |")
    print("|---|---|---|---|---|---|---|")
    disagree = []
    agree_count = collections.Counter()
    for n in names:
        c = collections.Counter()
        for i in ids:
            exp, flags, com, pk = meta[i]
            st = res[n][i]
            o = outcome(st, pk)
            if exp == "acceptable" and o == "unsupported":
                o = "reject"          # refusing the key is one of the two allowed answers
            if o in ("na", "unsupported"):
                c["skip"] += 1
            elif o in ("crash", "hang"):
                c["crash"] += 1
                disagree.append((n, i, st, exp, com))
            elif exp == "acceptable":
                c["acc_" + o] += 1
            elif (exp == "valid") == (o == "accept"):
                c[exp + "_ok"] += 1
                agree_count[i] += 1
                if st.startswith("invalid:exc"):
                    c["exc"] += 1
            else:
                c[exp + "_bad"] += 1
                disagree.append((n, i, st, exp, com))
        print("| %s | %d / %d | %d / %d | %d / %d | %d | %d | %d |" % (
            n, c["valid_ok"], c["valid_bad"], c["invalid_ok"], c["invalid_bad"], c["acc_accept"], c["acc_reject"],
            c["skip"], c["crash"], c["exc"]))

    # per file
    print("\n## Per file; each cell: agree / disagree / not run (valid and invalid vectors)\n")
    files = sorted({i.split("#")[0] for i in ids})
    print("| File | Vectors | " + " | ".join(names) + " |")
    print("|---|---|" + "---|" * len(names))
    for fl in files:
        sel = [i for i in ids if i.split("#")[0] == fl and meta[i][0] != "acceptable"]
        cells = []
        for n in names:
            a = b = s = 0
            for i in sel:
                exp, _, _, pk = meta[i]
                o = outcome(res[n][i], pk)
                if o in ("na", "unsupported"):
                    s += 1
                elif o in ("accept", "reject") and (exp == "valid") == (o == "accept"):
                    a += 1
                else:
                    b += 1
            cells.append("%d / %s / %d" % (a, ("**%d**" % b) if b else "0", s))
        print("| %s | %d | %s |" % (fl, len(sel), " | ".join(cells)))

    # per class (flag)
    print("\n## Per class (flag); each cell: agree / disagree / not run\n")
    flags = sorted({f for i in ids for f in meta[i][1]})
    print("| Flag | Vectors | " + " | ".join(names) + " |")
    print("|---|---|" + "---|" * len(names))
    for fl in flags:
        sel = [i for i in ids if fl in meta[i][1] and meta[i][0] != "acceptable"]
        if not sel:
            continue
        cells = []
        for n in names:
            a = b = s = 0
            for i in sel:
                exp, _, _, pk = meta[i]
                o = outcome(res[n][i], pk)
                if o in ("na", "unsupported"):
                    s += 1
                elif o in ("accept", "reject") and (exp == "valid") == (o == "accept"):
                    a += 1
                else:
                    b += 1
            cells.append("%d / %s / %d" % (a, ("**%d**" % b) if b else "0", s))
        print("| %s | %d | %s |" % (fl, len(sel), " | ".join(cells)))

    print("\n## Acceptable vectors\n")
    print("| Vector | Comment | " + " | ".join(names) + " |")
    print("|---|---|" + "---|" * len(names))
    for i in ids:
        exp, flags, com, pk = meta[i]
        if exp == "acceptable":
            print("| %s | %s | %s |" % (i, com, " | ".join(res[n][i] for n in names)))

    print("\n## Disagreements (valid or invalid vectors), crashes and hangs\n")
    if not disagree:
        print("None.")
    for n, i, st, exp, com in disagree:
        print("- %s, %s (expected %s): got %s. %s" % (n, i, exp, st, com))

    print("\n## Vectors with fewer than three implementations in agreement\n")
    few = [(i, agree_count[i]) for i in ids if meta[i][0] != "acceptable" and agree_count[i] < 3]
    if not few:
        print("None: every valid or invalid vector has at least three.")
    for i, k in few:
        print("- %s: %d (%s)" % (i, k, meta[i][2]))
    hist = collections.Counter(agree_count[i] for i in ids if meta[i][0] != "acceptable")
    print("\nImplementations in agreement per vector: " + ", ".join("%d: %d vectors" % kv for kv in sorted(hist.items())))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
