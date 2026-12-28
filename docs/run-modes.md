# Run modes: Kubernetes, systemd, Docker, Podman

Kavach is one binary, `kavach`, with two roles: `-mode server` (API and console, stores findings) and `-mode agent` (polls `/proc`, queues events, sends them to the server). Everything here is observation-only. **Status of this page:** the unit, Quadlet, compose and DaemonSet files below were written for review. None was started on a Linux host; see [What is not verified](#what-is-not-verified).

## Common facts (from `cmd/kavach/main.go`)

| Item | Detail |
|---|---|
| Secret | `KAVACH_TOKEN` (`ZYVOR_EDR_TOKEN` is a legacy alias), at least 8 characters, 32+ random recommended. Server and agents share it. Pass it by environment file, Kubernetes Secret or Podman secret; never bake it into an image or commit it |
| Server flags | `-listen` (default `127.0.0.1:8099`), `-state` (findings file), `-credentials` (agent registry), `-tls-cert`/`-tls-key`, optional `-client-ca` and `-client-auth require\|optional` ([agent-mtls.md](agent-mtls.md)) |
| TLS | A non-loopback `-listen` without `-tls-cert` is refused at start |
| Agent flags | `-url` (HTTPS unless loopback), `-queue` (durable outbox dir), `-ca`, `-agent-cert`/`-agent-key`, `-watch-files`, `-interval`, opt-in `-report-*` |
| Agent platform | Linux (`/proc`). macOS and Windows have a smaller polling source and no service or installer ([platforms.md](platforms.md)) |
| eBPF | Opt-in: `-ebpf-exits`, `-ebpf-sensors`. Needs a build with `-tags kavachbpf`, `kavach_*.o` objects, BTF, and root (or `CAP_BPF` + `CAP_PERFMON`). See [ebpf.md](ebpf.md). The `Dockerfile` builds with the tag and ships the objects in `/usr/local/share/kavach/bpf`; containers use them only when asked (chart value `agent.ebpf.enabled`) |
| Persistent state | Server: findings file and `agents.json`. Agent: the `-queue` directory |

Generate a token and (lab) a self-signed certificate:

```bash
openssl rand -hex 32                       # KAVACH_TOKEN
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout tls.key -subj /CN=edr.internal.example -addext subjectAltName=DNS:edr.internal.example -out tls.crt
```

Give the agent `tls.crt` as `-ca` when the certificate is self-signed.

## systemd

Files: `deploy/systemd/kavach-server.service`, `deploy/systemd/kavach-agent.service`, `deploy/env/*.env.example`, `deploy/systemd/install.sh`. (`deploy/systemd/zyvor-edr-agent.service` is the older prototype name for the agent.)

```bash
sudo deploy/systemd/install.sh install server ./kavach     # creates user kavach, /etc/kavach, the unit
sudoedit /etc/kavach/server.env                            # set KAVACH_TOKEN
# put tls.crt and tls.key in /etc/kavach/tls (group kavach, key mode 0640)
sudo systemctl enable --now kavach-server
sudo deploy/systemd/install.sh uninstall server [--purge]  # --purge also deletes state and the env file
```

The server runs as an unprivileged `kavach` user with no capabilities, `ProtectSystem=strict` and a syscall filter; state lives in `/var/lib/kavach` (the agent unit uses its own `/var/lib/kavach-agent`: with a shared state directory systemd re-owns it to whichever unit started last and the other one failed with `permission denied` when both ran on one host) (`StateDirectory`). The agent unit runs as root so the poll sees every user's processes; it drops its capability set to `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (an unreviewed guess, see below) and keeps `/proc` visible. Edit `ExecStart` for your server URL and CA path. For eBPF add `-ebpf-*` flags, a `kavachbpf` build, and `CAP_BPF CAP_PERFMON` to the bounding set; running as an unprivileged user (`User=kavach`) reduces visibility to what `/proc` exposes to that user.

## Docker

```bash
docker build -t kavach:local .        # no public image is published
cp deploy/env/server.env.example deploy/docker/kavach.env && chmod 600 deploy/docker/kavach.env   # edit the token
mkdir deploy/docker/tls               # tls.crt and tls.key, readable by the container user
docker compose -f deploy/docker/compose.yaml up -d server
docker compose -f deploy/docker/compose.yaml --profile agent up -d agent   # optional
```

The image runs as a non-root user, and the compose file adds a read-only root filesystem, `cap_drop: ALL` and `no-new-privileges`. The agent service uses `pid: host` so `/proc` shows the host. Run the compose command from `deploy/docker/` (the `./` paths are relative to the compose file).

## Podman

Same image (`podman build -t kavach:local .`). Plain run:

```bash
openssl rand -hex 32 | podman secret create kavach-token -
podman run -d --name kavach-server --read-only --cap-drop=ALL --security-opt no-new-privileges \
  --secret kavach-token,type=env,target=KAVACH_TOKEN -p 8099:8099 \
  -v kavach-state:/app/data -v /etc/kavach/tls:/run/tls:ro,Z localhost/kavach:local \
  -mode server -listen 0.0.0.0:8099 -state /app/data/findings.jsonl -credentials /app/data/agents.json \
  -tls-cert /run/tls/tls.crt -tls-key /run/tls/tls.key
```

(The image's default `CMD` is the same server command, so the arguments can be omitted.) For systemd supervision use the Quadlet files in `deploy/podman/` (`*.container`, `*.volume`): copy them to `~/.config/containers/systemd/` (rootless) or `/etc/containers/systemd/` (rootful), then `systemctl [--user] daemon-reload && systemctl [--user] start kavach-server`. The agent needs rootful Podman with `--pid=host`; rootless only sees that user's processes. `podman generate systemd` is deprecated in favour of Quadlet.

## Kubernetes

Already in the repository, and the recommended path: the Helm chart `helm/kavach` (Deployment, Service, PVC, Secret, optional Ingress and Gateway, and the agent DaemonSet with `hostPID`, dropped capabilities and optional mTLS). See the README install section and [deploy-remote.md](deploy-remote.md). Raw manifests: `deploy/kubernetes/controller.yaml` (server, lab only) and, added here, `deploy/kubernetes/agent-daemonset.yaml` (agent, lab only, reuses the `zyvor-edr-admin` token Secret). Create the Secrets yourself (`kubectl create secret generic zyvor-edr-admin --from-literal=token=...` from a shell variable, not typed into history).

## What is not verified

- No unit, Quadlet, compose or DaemonSet file here was run on Linux. The YAML files parse and `install.sh` passes `bash -n` and shellcheck; that is all.
- The agent's `CapabilityBoundingSet` is a reviewed guess; if the poll misses processes under it, widen it or run unrestricted and report back.
- eBPF under these systemd units was not exercised. In a container it is covered by the chart (see [ebpf.md](ebpf.md)).
- `deploy/kubernetes/controller.yaml` still uses the legacy `ZYVOR_EDR_TOKEN` name and a `ghcr.io/zyvorai/kavach:0.1.1` image, while the README says no public image exists.
