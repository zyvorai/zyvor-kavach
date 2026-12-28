"""What the benches share: a server and a kernel-sensor agent on this machine, and reading their ledgers.
Linux, as root, on a throwaway machine only."""
import json, os, shutil, subprocess, time, urllib.request

TOKEN = "bench-token-" + os.urandom(16).hex()
URL = "http://127.0.0.1:8099"


class Kavach:
    def __init__(self, binary, bpf, work):
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work + "/outbox", mode=0o700)
        self.work, self.state = work, work + "/findings.jsonl"
        env = dict(os.environ, KAVACH_TOKEN=TOKEN, KAVACH_BPF_OBJ=bpf,
                   # Keep every line: a trimmed ledger would read as lost events.
                   KAVACH_EVENT_LEDGER_MAX_MB="0", KAVACH_TELEMETRY_LEDGER_MAX_MB="0")
        self.logs = {n: open("%s/%s.log" % (work, n), "w") for n in ("server", "agent")}
        self.server = subprocess.Popen([binary, "-mode=server", "-listen", "127.0.0.1:8099", "-state", self.state,
                                        "-credentials", work + "/agents.json"], env=env,
                                       stdout=self.logs["server"], stderr=subprocess.STDOUT)
        time.sleep(2)
        self.agent = subprocess.Popen([binary, "-mode=agent", "-url", URL, "-queue", work + "/outbox",
                                       "-ebpf-exits", "-ebpf-sensors", "all"], env=env,
                                      stdout=self.logs["agent"], stderr=subprocess.STDOUT)
        time.sleep(15)
        log = self.log("agent")
        missing = [s for s in ("exec", "file", "priv", "net") if "kernel sensor %s attached" % s not in log]
        if missing or self.server.poll() is not None or self.agent.poll() is not None:
            self.stop()
            raise SystemExit("not measuring: server or agent down, or sensors %s not attached\n%s" % (missing, log))

    def log(self, name):
        with open("%s/%s.log" % (self.work, name), errors="replace") as f:
            return f.read()

    def lines(self, path):
        try:
            with open(path, errors="replace") as f:
                yield from f
        except FileNotFoundError:
            return

    def queued_files(self):
        try:
            return sum(n.endswith((".json", ".jsonl")) for n in os.listdir(self.work + "/outbox"))
        except FileNotFoundError:
            return 0

    def findings(self):
        req = urllib.request.Request(URL + "/v1/findings", headers={"Authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)

    def rules_skipped(self):
        """Telemetry events the server stored but did not check against the rules, for lack of time."""
        req = urllib.request.Request(URL + "/metrics", headers={"Authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(req, timeout=60) as r:
            return next(int(float(l.split()[1])) for l in r.read().decode().splitlines()
                        if l.startswith("kavach_telemetry_eval_skipped_total "))

    def stop(self):
        for p in (self.agent, self.server):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(30)
                except subprocess.TimeoutExpired:
                    p.kill()


def summary(text):
    print(text, flush=True)
    path = os.environ.get("BENCH_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write(text + "\n")


def machine():
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "unknown CPU")
    mem = int(open("/proc/meminfo").readline().split()[1]) // 1024
    return "%s, %d CPUs, %d MiB, Linux %s %s, commit %s" % (
        cpu, os.cpu_count(), mem, os.uname().release, os.uname().machine, os.environ.get("GITHUB_SHA", "unknown")[:12])
