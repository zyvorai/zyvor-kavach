#!/usr/bin/env python3
"""Turns the results of harness.py into the tables of docs/detection-evaluation.md.

score.py COLUMN=RESULTS.json ...

missed    no finding.
noisy     findings, but none describes what the test did (only WRONG rules), or the one action raised 4 or more
          rules, or a rule written for macOS fired on this Linux host.
detected  anything else.
"""
import json, sys

# Rules that fired on a test without describing what it did (judged by hand).
WRONG = {"T1027-1": {"macos-chmod-exec-in-temp"}, "T1040-12": {"macos-exec-from-temp-dir"},
         "T1059.004-1": {"macos-chmod-exec-in-temp"}, "T1222.002-1": {"macos-chmod-exec-in-temp"}}
# Did not execute (its own shell arithmetic fails on this distribution), so it is not scored.
BROKEN = {"T1003.007-1"}


def status(tid, rules):
    if not rules:
        return "missed"
    if not rules - WRONG.get(tid, set()):
        return "noisy (wrong alert only)"
    if len(rules) >= 4 or any(r.startswith("macos-") for r in rules):
        return "noisy"
    return "detected"


def main():
    cols = []
    for a in sys.argv[1:]:
        name, path = a.split("=", 1)
        with open(path) as f:
            cols.append((name, {r["id"]: r for r in json.load(f)}))
    ids = [i for i in cols[0][1] if i not in BROKEN]
    print("| Configuration | Detected | Noisy | Missed | Right alert at all |")
    print("|---|---:|---:|---:|---:|")
    for name, res in cols:
        st = [status(i, {f["rule"] for f in res[i]["findings"]}) for i in ids]
        noisy, wrong = sum(s.startswith("noisy") for s in st), st.count("noisy (wrong alert only)")
        d, m = st.count("detected"), st.count("missed")
        print("| %s | %d | %d | %d | %d of %d (%d%%) |" % (name, d, noisy, m, d + noisy - wrong, len(ids), round(100 * (d + noisy - wrong) / len(ids))))
    print()
    print("| Test | What it does | %s | Rules (%s) |" % (" | ".join(n for n, _ in cols), cols[-1][0]))
    print("|---|---|" + "---|" * len(cols) + "---|")
    short = {"detected": "D", "noisy": "N", "noisy (wrong alert only)": "W", "missed": "-"}
    for i in cols[0][1]:
        r = cols[0][1][i]
        cells = ["n/a" if i in BROKEN else short[status(i, {f["rule"] for f in res[i]["findings"]})] for _, res in cols]
        rules = ", ".join(sorted({f["rule"] for f in cols[-1][1][i]["findings"]}))
        print("| %s | %s | %s | %s |" % (i, r["name"].replace("|", "/"), " | ".join(cells), rules))


if __name__ == "__main__":
    main()
