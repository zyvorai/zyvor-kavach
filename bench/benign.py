#!/usr/bin/env python3
"""Ordinary work watched by an agent with kernel sensors. Every finding raised is counted as a false alarm.

benign.py KAVACH BPFDIR REPO OUTDIR, with sudo from an ordinary account (builds run as that account).
Needs gcc, make, python3-venv, npm, go, docker and an sshd. See docs/measured-behaviour.md.
"""
import json, os, pwd, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

USER = os.environ["SUDO_USER"]
UHOME = pwd.getpwnam(USER).pw_dir
SETTLE = 15
W = UHOME + "/benign-work"
KEY = W + "/id_ed25519"

C_BUILD = r"""
rm -rf c && mkdir c && cd c
for i in $(seq 1 40); do printf 'int f%s(void){return %s;}\n' $i $i > f$i.c; done
echo 'int main(void){return 0;}' > main.c
printf 'OBJS=$(patsubst %%.c,%%.o,$(wildcard *.c))\napp: $(OBJS)\n\t$(CC) -o $@ $(OBJS)\ninstall: app\n\tmkdir -p out && cp app out/ && chmod 755 out/app && strip out/app\nclean:\n\trm -f *.o app\n' > Makefile
make -j4 >/dev/null && make install >/dev/null && ./out/app && make clean >/dev/null && make -j4 >/dev/null
"""

ADMIN = r"""
ls -la; pwd; id; uname -a; uptime; df -h; free -m; ps aux | head -30
journalctl -n 40 --no-pager | grep -i error | tail -5
systemctl status ssh --no-pager | head -5; systemctl list-units --type=service --no-pager | head -10
ss -tlnp | head; ip addr show lo
tail -n 20 /var/log/syslog | cut -c1-80; grep -c . /etc/passwd
apt list --installed 2>/dev/null | wc -l; dpkg -l | head -10
find /var/log -maxdepth 1 -name '*.log' -mtime -1
mkdir -p notes && echo "checked $(date)" >> notes/log.txt && tar czf notes.tar.gz notes && rm notes.tar.gz
"""


def steps(repo):
    ssh = "-i %s -o LogLevel=ERROR -o UserKnownHostsFile=%s/known_hosts" % (KEY, W)
    # (name, run as root, script)
    return [
        ("idle runner (background only)", False, "sleep 60"),
        ("apt-get update", True, "apt-get update -q"),
        ("apt install and remove", True, "export DEBIAN_FRONTEND=noninteractive; apt-get install -y -q sl cowsay tree htop jq && apt-get remove -y -q sl cowsay"),
        ("C project build", False, C_BUILD),
        ("Go build of this repository, empty cache", False, "cd %s && GOCACHE=%s/gocache GOFLAGS=-buildvcs=false GOTOOLCHAIN=local go build ./..." % (repo, W)),
        ("Python venv and pip install", False, "python3 -m venv venv && ./venv/bin/pip install -q --no-cache-dir requests==2.32.3 flask==3.1.0 && ./venv/bin/python -c 'import flask, requests'"),
        ("npm install", False, "mkdir -p js && cd js && npm init -y >/dev/null && npm install --no-audit --no-fund --cache %s/npm express@4.21.2 && node -e 'require(\"express\")'" % W),
        ("git clone, log, archive", False, "git clone -q --no-hardlinks %s clone && git -C clone log --oneline | head -5 && tar czf clone.tar.gz clone && sha256sum clone.tar.gz" % repo),
        ("docker build and run", False, "mkdir -p img && printf 'FROM alpine:3.21\\nRUN apk add --no-cache curl\\n' > img/Dockerfile && docker build -q -t bench-benign img && docker run --rm bench-benign curl --version && docker rmi bench-benign"),
        ("administration over ssh", False, "cat > admin.sh <<'ADMIN'\n" + ADMIN + "\nADMIN\nfor i in 1 2 3; do ssh {o} {u}@127.0.0.1 'bash -s' < admin.sh >/dev/null; done; "
         "echo hi > f && scp -q {o} f {u}@127.0.0.1:{w}/f-copy && rsync -a -e 'ssh {o}' ~/notes/ {u}@127.0.0.1:{w}/notes-mirror/".format(o=ssh, u=USER, w=W)),
        ("daily cron jobs", True, "run-parts /etc/cron.daily"),
    ]


def run(script, root):
    argv = ["bash", "-s"]
    if not root:
        argv = ["runuser", "-u", USER, "--", "env", "HOME=" + UHOME, "USER=" + USER, "PATH=" + os.environ["PATH"]] + argv
    p = subprocess.run(argv, input=script, text=True, capture_output=True, cwd=W, timeout=900)
    if p.returncode:
        print(p.stdout[-2000:], p.stderr[-2000:], file=sys.stderr)
    return p.returncode


def main():
    kavach, bpf, repo, out = sys.argv[1:5]
    os.makedirs(out, exist_ok=True)
    # Set up before the agent starts, so that preparing the workload is not part of it.
    os.makedirs(W, exist_ok=True)
    os.chown(W, *pwd.getpwnam(USER)[2:4])
    if run("mkdir -p ~/.ssh && ssh-keygen -q -N '' -t ed25519 -f {k} && cat {k}.pub >> ~/.ssh/authorized_keys "
           "&& chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && ssh-keyscan 127.0.0.1 > {w}/known_hosts 2>/dev/null"
           .format(k=KEY, w=W), False):
        raise SystemExit("set-up failed")
    k = C.Kavach(kavach, bpf, "/opt/kvbenign")
    results, seen = [], set()
    C.summary("## Benign workload\n\n%s\n\nEvery finding is counted as a false alarm.\n\n| Step | Step exit | Findings | Rules (count, severity) |\n|---|---:|---:|---|" % C.machine())
    try:
        time.sleep(30)
        seen = {f["id"] for f in k.findings()}
        C.summary("| agent start-up (first 45 s) | - | %d | %s |" % (len(seen), rules(k.findings())))
        results.append({"step": "agent start-up", "exit": None, "findings": [brief(f) for f in k.findings()]})
        for name, root, script in steps(repo):
            rc = run(script, root)
            time.sleep(SETTLE)
            found = [f for f in k.findings() if f["id"] not in seen]
            seen.update(f["id"] for f in found)
            results.append({"step": name, "exit": rc, "findings": [brief(f) for f in found]})
            C.summary("| %s | %d | %d | %s |" % (name, rc, len(found), rules(found)))
            with open(out + "/benign.json", "w") as f:
                json.dump({"machine": C.machine(), "steps": results}, f, indent=1)
        total = sum(len(r["findings"]) for r in results)
        C.summary("\nTotal findings: %d. The findings list holds at most 1000." % total)
        lost = sum('"sensor_loss"' in l for l in k.lines(k.state + ".events.telemetry"))
        C.summary("Loss reports from the agent during the workload: %d." % lost)
    finally:
        k.stop()
        for n in ("agent", "server"):
            with open("%s/%s.log" % (out, n), "w") as f:
                f.write(k.log(n))


def rules(found):
    n = {}
    for f in found:
        key = (f["rule"], f["severity"])
        n[key] = n.get(key, 0) + 1
    return ", ".join("%s (%d, %s)" % (r, c, s) for (r, s), c in sorted(n.items())) or "none"


def brief(f):
    cmd = f.get("evidence", {}).get("command") or f.get("evidence", {}).get("Command") or ""
    return {"rule": f["rule"], "severity": f["severity"], "command": cmd[:200]}


if __name__ == "__main__":
    main()
