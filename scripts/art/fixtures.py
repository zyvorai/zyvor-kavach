#!/usr/bin/env python3
"""Cuts the recorded events of an evaluation run into the replay cases of internal/edr/testdata/art_replay.

fixtures.py RUNDIR CONFIG OUTDIR: RUNDIR holds CONFIG.json, workload-CONFIG.json and the server's event ledgers, as
harness.py and workload.py leave them. Names that identify the machine are replaced.
"""
import datetime, json, os, re, sys

# The account the tests ran as, when its name identifies someone (ART_USER, as for harness.py).
USER = re.escape(os.environ.get("ART_USER", "art"))
SCRUB = [(r"lima-kavach-art-\w+", "art-vm"), (r"lima-guestagent", "vm-guestagent"), (USER + r"\.guest", "artuser"),
         (r"\b" + USER + r"\b", "artuser"), (r"ssh-(rsa|ed25519) [A-Za-z0-9+/=]{40,}", r"ssh-\1 REDACTED")]
KEEP = ("process", "file", "network")


def when(s):
    # Go writes 1 to 9 fraction digits; fromisoformat before Python 3.11 takes exactly 6.
    s = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), s.replace("Z", "+00:00"))
    return datetime.datetime.fromisoformat(s).timestamp()


def ledger(path):
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            r.pop("ingested_at", None)
            body = next((r[k] for k in KEEP if k in r), r)
            if r.get("type") in ("process_exit", "sensor_loss"):
                continue
            yield when(body["time"]), body, r


def scrub(text):
    for a, b in SCRUB:
        text = re.sub(a, b, text)
    return text


def case(events, t0, t1):
    out, seen = [], set()
    for t, body, r in events:
        if not t0 <= t <= t1:
            continue
        key = re.sub(r"\d+", "0", json.dumps({k: body.get(k) for k in (
            "executable", "parent_exe", "command", "path", "operation", "destination", "dest_ip")} | {"t": r.get("type") or list(r)[0]}))
        if key in seen:
            continue
        seen.add(key)
        for k in ("id", "guid", "exe_sha256", "process_start"):
            body.pop(k, None)
        out.append(scrub(json.dumps(r, separators=(",", ":"))))
    return out


def main():
    run, config, out = sys.argv[1:4]
    os.makedirs(out, exist_ok=True)
    for prefix, name in (("", config), ("workload-", "workload-" + config)):
        events = []
        for suffix in (".findings.jsonl.events", ".findings.jsonl.events.telemetry"):
            events += list(ledger(os.path.join(run, name + suffix)))
        with open(os.path.join(run, name + ".json")) as f:
            results = json.load(f)
        for r in results:
            label = prefix + config + "-" + r["id"]
            # An attack test with no finding records a miss: there is nothing to hold on to.
            if not prefix and not r["findings"]:
                continue
            lines = case(events, r["t0"], r["t1"])
            if lines:
                with open(os.path.join(out, label + ".jsonl"), "w") as f:
                    f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
