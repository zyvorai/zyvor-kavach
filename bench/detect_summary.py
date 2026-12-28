#!/usr/bin/env python3
"""Reports a run of scripts/art/harness.py: every test, what fired, and what was missed.

detect_summary.py RESULTS.json CONFIG OUT.json. Only rule names and exit codes are kept, not test output.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "scripts", "art"))
import common as C  # noqa: E402
import score as S  # noqa: E402
import tests as T  # noqa: E402

WORDS = {"detected": "detected", "noisy": "detected, noisy", "noisy (wrong alert only)": "wrong alert only", "missed": "MISSED"}


def main():
    path, config, out = sys.argv[1:4]
    with open(path) as f:
        results = json.load(f)
    rows, count = [], {}
    for r in results:
        rules = sorted({f["rule"] for f in r["findings"]})
        status = "not scored (broken test)" if r["id"] in S.BROKEN else WORDS[S.status(r["id"], set(rules))]
        count[status] = count.get(status, 0) + 1
        rows.append({"id": r["id"], "name": r["name"], "status": status, "exit": r["exit"], "rules": rules})
    with open(out, "w") as f:
        json.dump({"machine": C.machine(), "config": config, "selected": len(T.SELECTED), "tests": rows}, f, indent=1)
    scored = sum(n for s, n in count.items() if not s.startswith("not scored"))
    right = count.get("detected", 0) + count.get("detected, noisy", 0)
    C.summary("## Atomic Red Team, run live: %s\n\n%s\n" % (config, C.machine()))
    C.summary("%d tests selected, %d run, %d scored. Right alert: **%d**. Wrong alert only: %d. **Missed: %d**.\n" % (
        len(T.SELECTED), len(results), scored, right, count.get("wrong alert only", 0), count.get("MISSED", 0)))
    C.summary("\"Right\" means a rule fired that is not on the hand-made wrong list in `scripts/art/score.py`; a rule fired by the "
              "runner's own activity during a test's window would also count. Check the rules column.\n")
    C.summary("| Test | What it does | Result | Test exit code | Rules |\n|---|---|---|---:|---|")
    for x in rows:
        C.summary("| %s | %s | %s | %s | %s |" % (x["id"], x["name"].replace("|", "/"), x["status"], x["exit"], ", ".join(x["rules"])))
    C.summary("\nA non-zero exit code means the test's command reported a failure, so it may not have done what it describes.")
    if len(results) != len(T.SELECTED):
        sys.exit("the run is incomplete")


if __name__ == "__main__":
    main()
