#!/usr/bin/env python3
"""Event load against one agent with kernel sensors: sent, delivered, reported lost, CPU and memory.

load.py KAVACH LOADGEN BPFDIR OUTDIR. Root, throwaway Linux machine. See docs/measured-behaviour.md.
"""
import json, os, re, shutil, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

# (kind, events a second asked for, seconds). rate 0 is an idle baseline.
STEPS = [("idle", 0, 30), ("exec", 100, 30), ("exec", 500, 30), ("exec", 1000, 30), ("exec", 2000, 30),
         ("exec", 4000, 30), ("file", 500, 20), ("file", 2000, 20), ("file", 5000, 20), ("file", 10000, 20)]
DRAIN_CAP = 180  # seconds after the load ends
QUIET = 20       # delivery counts unchanged for this long, with an empty queue, ends the wait
# Not under /tmp: rules about programs run from temporary directories would fire on every event.
HOME = "/opt/kvbench"
TICK = os.sysconf("SC_CLK_TCK")


def usage(pid):
    """(CPU seconds, resident MiB)"""
    with open("/proc/%d/stat" % pid) as f:
        s = f.read().rsplit(")", 1)[1].split()
    with open("/proc/%d/status" % pid) as f:
        rss = next(int(l.split()[1]) for l in f if l.startswith("VmRSS:"))
    return (int(s[11]) + int(s[12])) / TICK, rss / 1024


class Sampler(threading.Thread):
    def __init__(self, pids):
        super().__init__(daemon=True)
        self.pids, self.done = pids, threading.Event()
        self.peak = {n: 0.0 for n in pids}
        self.cpu0 = {n: usage(p)[0] for n, p in pids.items()}

    def run(self):
        while not self.done.wait(0.5):
            for n, p in self.pids.items():
                self.peak[n] = max(self.peak[n], usage(p)[1])

    def cpu(self):
        return {n: usage(p)[0] - self.cpu0[n] for n, p in self.pids.items()}


def delivered(k, kind, marker, binary):
    """Distinct events of this step in the server's ledgers, and the losses the agent reported."""
    process, record, lost = set(), set(), {}
    pat = re.compile(re.escape(marker) + r"-(\d+)")
    if kind == "exec":
        for line in k.lines(k.state + ".events"):
            if marker in line:
                process.update(pat.findall(line))
    for line in k.lines(k.state + ".events.telemetry"):
        if '"sensor_loss"' in line:
            r = json.loads(line)
            key = "%s/%s" % (r.get("key"), r.get("kind"))
            lost[key] = lost.get(key, 0) + r.get("lost", 0)
        elif kind == "file" and marker in line:
            record.update(pat.findall(line))
        elif kind == "exec" and '"kernel_exec"' in line and binary in line:
            record.add(re.search(r'"pid":(\d+)', line).group(1))
    return len(process), len(record), lost


def step(kavach, loadgen, bpf, out, kind, rate, seconds, n):
    marker = "kvb%d%s" % (n, os.urandom(4).hex())
    binary = "%s/kvtrue" % HOME
    k = C.Kavach(kavach, bpf, "%s/work" % HOME)  # fresh, so that one step's backlog cannot spill into the next
    try:
        s = Sampler({"agent": k.agent.pid, "server": k.server.pid})
        s.start()
        t0 = time.time()
        if rate:
            gen = json.loads(subprocess.check_output(
                [loadgen, "-kind", kind, "-rate", str(rate), "-for", "%ds" % seconds, "-marker", marker,
                 "-bin", binary, "-dir", HOME + "/.ssh"]))
        else:
            time.sleep(seconds)
            gen = {"made": 0, "achieved_rate": 0, "failed": 0}
        load_seconds, load_cpu = time.time() - t0, s.cpu()
        load_peak = dict(s.peak)
        last, since, start = None, time.time(), time.time()
        drained = False
        while time.time() - start < DRAIN_CAP:
            time.sleep(5)
            now = (*delivered(k, kind, marker, binary), k.queued_files())
            if now != last:
                last, since = now, time.time()
            elif now[3] == 0 and time.time() - since >= QUIET:
                drained = True
                break
        drain_seconds = since - start
        process, record, lost = delivered(k, kind, marker, binary)
        r = {"kind": kind, "asked_rate": rate, "made": gen["made"], "generator_failed": gen["failed"],
             "achieved_rate": round(gen["achieved_rate"]), "process_events": process, "kernel_records": record,
             "reported_lost": lost, "drained": drained, "drain_seconds": round(drain_seconds),
             "queued_files_left": k.queued_files(), "findings": len(k.findings()), "rules_skipped": k.rules_skipped(),
             "cpu_percent_under_load": {a: round(100 * v / load_seconds, 1) for a, v in load_cpu.items()},
             "cpu_seconds_with_drain": {a: round(v, 1) for a, v in s.cpu().items()},
             "peak_rss_mib_under_load": {a: round(v) for a, v in load_peak.items()},
             "peak_rss_mib_with_drain": {a: round(v) for a, v in s.peak.items()},
             "agent_alive": k.agent.poll() is None, "server_alive": k.server.poll() is None}
        s.done.set()
        return r
    finally:
        k.stop()
        shutil.copy(HOME + "/work/agent.log", "%s/agent-%s-%d.log" % (out, kind, rate))


def pct(got, made):
    return "%d (%.1f%%)" % (got, 100 * got / made) if made else "-"


def main():
    kavach, loadgen, bpf, out = sys.argv[1:5]
    os.makedirs(out, exist_ok=True)
    os.makedirs(HOME + "/.ssh", exist_ok=True)
    shutil.copy("/bin/true", HOME + "/kvtrue")
    results = []
    C.summary("## Load and loss\n\n" + C.machine() + "\n")
    C.summary("| Load | Asked/s | Made/s | Events made | Process events delivered | Kernel records delivered | Losses the agent reported (all processes) "
              "| Drain s | Agent CPU % of one core | Agent peak MiB (load / with drain) | Server CPU % | Server peak MiB (load / with drain) | Events not checked against rules | Findings |\n"
              "|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|")
    for n, (kind, rate, seconds) in enumerate(STEPS):
        r = step(kavach, loadgen, bpf, out, kind, rate, seconds, n)
        results.append(r)
        with open(out + "/load.json", "w") as f:
            json.dump({"machine": C.machine(), "steps": results}, f, indent=1)
        c, m, t = r["cpu_percent_under_load"], r["peak_rss_mib_under_load"], r["peak_rss_mib_with_drain"]
        drain = str(r["drain_seconds"]) if r["drained"] else "not drained in %d (%d queue files left)" % (DRAIN_CAP, r["queued_files_left"])
        if not (r["agent_alive"] and r["server_alive"]):
            drain += "; A PROCESS DIED"
        C.summary("| %s %ds | %d | %d | %d | %s | %s | %s | %s | %s | %d / %d | %s | %d / %d | %d | %d |" % (
            kind, seconds, rate, r["achieved_rate"], r["made"], pct(r["process_events"], r["made"]) if kind == "exec" else "-",
            pct(r["kernel_records"], r["made"]), ", ".join("%s %d" % kv for kv in sorted(r["reported_lost"].items())) or "none",
            drain, c["agent"], m["agent"], t["agent"], c["server"], m["server"], t["server"], r["rules_skipped"], r["findings"]))


if __name__ == "__main__":
    main()
