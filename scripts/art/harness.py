#!/usr/bin/env python3
"""Runs the chosen Atomic Red Team tests inside the throwaway VM. Run as root: harness.py OUTDIR CONFIG [ids...]

CONFIG: nosensor (chart/systemd privileges), sensor (+ eBPF), handrun (plain root, gets the proc connector).
Commands are fed to the shell on stdin, so the test text never appears on the shell's own command line: detections
have to come from what the test does. With ART_MODE=argv the text is passed with -c instead.
"""
import json, os, shutil, subprocess, sys, time, urllib.request
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tests as T  # noqa: E402

ATOMICS = "/opt/art/atomics"
TOKEN = "art-eval-token-0123456789abcdef0123456789"
URL = "http://127.0.0.1:8099"
# The unprivileged account that unelevated tests run as. It must exist in the VM and be able to use ssh to itself.
USER = os.environ.get("ART_USER", "art")
UHOME = os.environ.get("ART_HOME") or os.path.expanduser("~" + USER)
SETTLE = 10
MODE = os.environ.get("ART_MODE", "stdin")
RESTORE = ["/etc/sudoers", "/etc/pam.d/su-l", "/etc/profile", "/etc/ld.so.preload", "/etc/rc.local",
           "/root/.bashrc", UHOME + "/.bashrc", UHOME + "/.bash_history", UHOME + "/.ssh/authorized_keys"]


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def api(path):
    req = urllib.request.Request(URL + path, headers={"Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def start(config, out):
    stop()
    state = "/var/lib/art-" + config
    shutil.rmtree(state, ignore_errors=True)
    os.makedirs(state + "/outbox", mode=0o700)
    env = ["--setenv=KAVACH_TOKEN=" + TOKEN, "--setenv=KAVACH_BPF_OBJ=/opt/art/bpfobj", "--setenv=KAVACH_SELF_ENROLL=1"]
    base = ["systemd-run", "--quiet", "--collect"]
    subprocess.run(base + ["--unit=art-server"] + env + ["/opt/art/kavach", "-mode", "server", "-state",
                   state + "/findings.jsonl", "-credentials", state + "/agents.json"], check=True)
    time.sleep(2)
    args = ["/opt/art/kavach", "-mode", "agent", "-url", URL, "-queue", state + "/outbox"]
    props = []
    if config != "handrun":
        caps = "CAP_DAC_READ_SEARCH CAP_SYS_PTRACE"
        if config == "sensor":
            caps += " CAP_BPF CAP_PERFMON"
            args += ["-ebpf-exits", "-ebpf-sensors", "all"]
        props = ["-p", "CapabilityBoundingSet=" + caps, "-p", "NoNewPrivileges=true"]
    subprocess.run(base + ["--unit=art-agent"] + env + props + args, check=True)
    time.sleep(20)  # first inventory pass and file baseline


def stop():
    for u in ("art-agent", "art-server"):
        sh("systemctl stop %s; systemctl reset-failed %s" % (u, u))


def backup():
    saved = {}
    for p in RESTORE:
        try:
            with open(p, "rb") as f:
                st = os.stat(p)
                saved[p] = (f.read(), st.st_mode, st.st_uid, st.st_gid)
        except FileNotFoundError:
            saved[p] = None
    return saved


def restore(saved):
    for p, v in saved.items():
        if v is None:
            if os.path.exists(p):
                os.remove(p)
            continue
        data, mode, uid, gid = v
        try:
            with open(p, "rb") as f:
                if f.read() == data:
                    continue
        except FileNotFoundError:
            pass
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode & 0o7777)
        os.chown(p, uid, gid)


def load(tid):
    tech, n = tid.rsplit("-", 1)
    with open("%s/%s.yaml" % (ATOMICS, tech)) as f:
        d = yaml.safe_load(f)
    return d, d["atomic_tests"][int(n) - 1]


def render(text, tid, t):
    args = {k: str(v.get("default")) for k, v in (t.get("input_arguments") or {}).items()}
    args.update(T.OVERRIDES.get(tid, {}))
    for k, v in args.items():
        text = text.replace("#{%s}" % k, v)
    for a, b in T.REPLACE.get(tid, []):
        text = text.replace(a, b)
    return text.replace("PathToAtomicsFolder", ATOMICS)


def run(script, shell, elevated, timeout):
    if not script.strip():
        return 0, ""
    script = script.rstrip() + "\n"
    shell = "bash" if shell == "bash" else "sh"
    envs = ["PathToAtomicsFolder=" + ATOMICS, "SHELL=/bin/bash", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
    if elevated:
        argv = ["env", "-i", "HOME=/root", "USER=root", "USERNAME=root"] + envs
        cwd = "/root"
    else:
        argv = ["runuser", "-u", USER, "--", "env", "-i", "HOME=" + UHOME, "USER=" + USER, "USERNAME=" + USER] + envs
        cwd = UHOME
    argv += ["timeout", "-k", "2", str(timeout), shell]
    if MODE == "argv":
        argv += ["-c", script]
        script = None
    with open("/tmp/.art-out", "wb") as out:
        p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE, stdout=out, stderr=out, start_new_session=True)
        if script is not None:
            p.stdin.write(script.encode())
        p.stdin.close()
        try:
            rc = p.wait(timeout + 10)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = -9
    with open("/tmp/.art-out", "rb") as f:
        output = f.read(3000).decode("utf-8", "replace")
    return rc, output


def one(tid):
    d, t = load(tid)
    ex = t["executor"]
    elevated = bool(ex.get("elevation_required"))
    saved = backup()
    pre = T.PREREQ.get(tid)
    if pre:
        rc, o = run(pre, "bash", elevated, 120)
        if rc:
            print("  prereq failed", rc, o[-300:], flush=True)
    time.sleep(5)
    seen = {f["id"] for f in api("/v1/findings")}
    t0 = time.time()
    rc, output = run(render(ex["command"], tid, t), ex["name"], elevated, T.TIMEOUTS.get(tid, 60))
    time.sleep(SETTLE)
    t1 = time.time()
    found = [f for f in api("/v1/findings") if f["id"] not in seen]
    if ex.get("cleanup_command"):
        run(render(ex["cleanup_command"], tid, t), ex["name"], elevated, 60)
    if tid in T.CLEANUP:
        run(T.CLEANUP[tid], "bash", elevated, 60)
    restore(saved)
    time.sleep(4)
    return {"id": tid, "technique": d["attack_technique"], "name": t["name"], "elevated": elevated, "t0": t0, "t1": t1,
            "exit": rc, "output": output,
            "findings": [{k: f.get(k) for k in ("id", "time", "rule", "severity", "pid")} |
                         {"command": f.get("evidence", {}).get("Command") or f.get("evidence", {}).get("command")}
                         for f in found]}


def main():
    out, config, ids = sys.argv[1], sys.argv[2], sys.argv[3:] or T.SELECTED
    os.makedirs(out, exist_ok=True)
    web = subprocess.Popen(["systemd-run", "--quiet", "--collect", "--pipe", "--unit=art-web", "python3", "-I", "-m",
                            "http.server", "--bind", "127.0.0.1", "--directory", "/opt/art/www", "8000"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        start(config, out)
        results = []
        for tid in ids:
            r = one(tid)
            results.append(r)
            print(tid, "exit", r["exit"], "findings", sorted({f["rule"] for f in r["findings"]}), flush=True)
            with open("%s/%s.json" % (out, config), "w") as f:
                json.dump(results, f, indent=1)
        state = "/var/lib/art-" + config
        for name in os.listdir(state):
            p = os.path.join(state, name)
            if os.path.isfile(p) and name != "agents.json":
                shutil.copy(p, "%s/%s.%s" % (out, config, name))
        sh("journalctl -u art-agent -u art-server --no-pager > %s/%s.log" % (out, config))
    finally:
        stop()
        sh("systemctl stop art-web")
        web.wait(10)


if __name__ == "__main__":
    main()
