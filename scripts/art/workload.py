#!/usr/bin/env python3
"""Ordinary activity on the VM, watched by the same agent: every finding raised here is a false alarm.
Run as root: workload.py OUTDIR CONFIG. Needs the debs downloaded beforehand (no network)."""
import json, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H  # noqa: E402

BUILD = r"""
rm -rf ~/proj && mkdir -p ~/proj && cd ~/proj
for i in $(seq 1 40); do printf '#include <stdio.h>\nint f%s(void){return %s;}\n' $i $i > f$i.c; done
printf 'int main(void){return 0;}\n' > main.c
printf 'OBJS=$(patsubst %%.c,%%.o,$(wildcard *.c))\napp: $(OBJS)\n\t$(CC) -o $@ $(OBJS)\ninstall: app\n\tmkdir -p out && cp app out/ && chmod 755 out/app && strip out/app\nclean:\n\trm -f *.o app\n' > Makefile
make -j4 >/dev/null && make install >/dev/null && ./out/app && make clean >/dev/null && make -j4 >/dev/null
python3 -m venv venv && ./venv/bin/python -c 'import compileall,json' && ./venv/bin/python -m compileall -q . >/dev/null
for t in gcc make sh awk sed grep; do command -v $t >/dev/null && echo "checking for $t... yes"; done
printf 'int main(void){return 0;}\n' > conftest.c && cc conftest.c -o conftest && ./conftest && rm -f conftest conftest.c
tar czf ../proj.tar.gz . && sha256sum ../proj.tar.gz
"""

SSH_SESSION = r"""
cd ~; ls -la; pwd; id; uname -a; uptime; df -h; free -m; ps aux | head -30
journalctl -n 40 --no-pager | grep -i error | tail -5
systemctl status ssh --no-pager | head -5; systemctl list-units --type=service --no-pager | head -10
ss -tlnp | head; ip addr show lo
tail -n 20 /var/log/syslog | cut -c1-80; grep -c . /etc/passwd
apt list --installed 2>/dev/null | wc -l; dpkg -l | head -10
find /var/log -maxdepth 1 -name '*.log' -mtime -1
mkdir -p notes && echo "checked $(date)" >> notes/log.txt && tar czf notes.tar.gz notes && rm notes.tar.gz
"""

CRON_SCRIPT = """#!/bin/sh
tar czf /var/tmp/nightly-notes.tar.gz -C /etc hostname hosts
find /var/tmp -name 'nightly-*' -mtime +7 -delete
df -h > /var/tmp/disk-report.txt
curl -s -o /dev/null http://127.0.0.1:8099/healthz
date >> /var/tmp/cron-ran.log
"""


def phase(name, fn, results):
    time.sleep(8)
    seen = {f["id"] for f in H.api("/v1/findings")}
    t0 = time.time()
    rc = fn()
    time.sleep(H.SETTLE)
    found = [f for f in H.api("/v1/findings") if f["id"] not in seen]
    results.append({"id": name, "t0": t0, "t1": time.time(), "exit": rc,
                    "findings": [{k: f.get(k) for k in ("id", "time", "rule", "severity", "pid")} |
                                 {"command": f.get("evidence", {}).get("command")} for f in found]})
    print(name, rc, sorted({f["rule"] for f in found}), flush=True)


def user(script):
    return H.run(script, "bash", False, 600)[0]


def root(script):
    return H.run(script, "bash", True, 600)[0]


def main():
    out, config = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    key = H.UHOME + "/.ssh/wl_key"
    saved = H.backup()
    results = []
    try:
        # Set up before the agent starts, so that installing the job is not part of the workload.
        root("apt-get purge -y -q sl cowsay tree htop jq >/dev/null 2>&1; true")
        user("mkdir -p ~/.ssh; rm -f ~/.ssh/wl_key*; ssh-keygen -q -N '' -t ed25519 -f ~/.ssh/wl_key; cat ~/.ssh/wl_key.pub >> ~/.ssh/authorized_keys; ssh-keyscan 127.0.0.1 >> ~/.ssh/known_hosts 2>/dev/null")
        with open("/usr/local/bin/nightly.sh", "w") as f:
            f.write(CRON_SCRIPT)
        os.chmod("/usr/local/bin/nightly.sh", 0o755)
        with open("/etc/cron.d/nightly", "w") as f:
            f.write("* * * * * root /usr/local/bin/nightly.sh\n")
        H.start(config, out)
        opts = "-i %s -o LogLevel=ERROR" % key
        with open("/tmp/wl-session.sh", "w") as f:
            f.write(SSH_SESSION)
        os.chmod("/tmp/wl-session.sh", 0o644)

        phase("package-install", lambda: root(
            "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-download sl cowsay tree htop jq >/tmp/wl-apt.log 2>&1 && "
            "DEBIAN_FRONTEND=noninteractive apt-get remove -y sl cowsay >>/tmp/wl-apt.log 2>&1"), results)
        phase("build", lambda: user(BUILD), results)
        phase("ssh-session", lambda: user(
            "for i in 1 2 3; do ssh {o} {u}@127.0.0.1 'bash -s' < /tmp/wl-session.sh >/dev/null; done\n"
            "echo hi > /tmp/wl-file && scp -q {o} /tmp/wl-file {u}@127.0.0.1:notes-copy.txt\n"
            "rsync -a -e 'ssh {o}' ~/notes/ {u}@127.0.0.1:notes-mirror/".format(o=opts, u=H.USER)), results)
        phase("cron", lambda: (time.sleep(150), root("run-parts /etc/cron.daily >/tmp/wl-daily.log 2>&1; true"))[1], results)
        state = "/var/lib/art-" + config
        for name in ("findings.jsonl.events", "findings.jsonl.events.telemetry"):
            H.sh("cp %s/%s %s/workload-%s.%s" % (state, name, out, config, name))
        with open("%s/workload-%s.json" % (out, config), "w") as f:
            json.dump(results, f, indent=1)
    finally:
        H.stop()
        os.path.exists("/etc/cron.d/nightly") and os.remove("/etc/cron.d/nightly")
        H.restore(saved)
        H.sh("rm -f %s %s.pub /usr/local/bin/nightly.sh /tmp/wl-*; rm -rf /tmp/wl-notes /var/tmp/nightly-notes.tar.gz" % (key, key))


if __name__ == "__main__":
    main()
