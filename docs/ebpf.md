# eBPF observe platform

Kavach ships Falco / Tracee / Tetragon-**observe** class host telemetry.  
**Never** kill, isolate, or drop packets. Network datapath enforce belongs to Netra. The sensors never refuse anything;
the one opt-in LSM program, for AI agent sessions, is described in [agent-tool-blocking.md](agent-tool-blocking.md#kernel-enforcement).

---

## Programs (`bpf/`)

| Object | Hooks | Event types |
|--------|-------|-------------|
| `kavach_exec.o` | `sched_process_exec` | `exec` (+ path, cgroup, lost counter) |
| `kavach_process.o` | fork / exit | `fork`, `exit` |
| `kavach_file.o` | `sys_enter_openat` | `file` (path metadata only) |
| `kavach_priv.o` | setuid, memfd, ptrace, init_module, bpf | `priv`, `memfd`, `ptrace`, `module`, `bpf` |
| `kavach_net.o` | `sys_enter_connect` | `net` (observe connect) |

Shared header: `kavach_common.h`.

---

## Kubernetes (Helm)

The container image is built with `-tags kavachbpf` and carries the objects for its architecture (amd64, arm64) in
`/usr/local/share/kavach/bpf`. Nothing loads them unless you ask. Off by default.

```bash
# Change an existing install (docs/guide.md). --reuse-values keeps its image and other settings.
helm upgrade kavach ./helm/kavach -n kavach-system --reuse-values \
  --set agent.enabled=true --set agent.ebpf.enabled=true                               # exits + the exec sensor
helm upgrade kavach ./helm/kavach -n kavach-system --reuse-values \
  --set agent.enabled=true --set agent.ebpf.enabled=true --set agent.ebpf.sensors=all
```

| Value | Default | Meaning |
|-------|---------|---------|
| `agent.ebpf.enabled` | `false` | Turns the sensors on in the agent DaemonSet |
| `agent.ebpf.exits` | `true` | `-ebpf-exits`: process exits and exit codes, including processes shorter than a poll |
| `agent.ebpf.sensors` | `exec` | `-ebpf-sensors`: `exec`, `file`, `priv`, `net` (comma-separated), `all`, or empty |

**What the agent pod is granted.** Without eBPF: root with `DAC_READ_SEARCH` and `SYS_PTRACE` (for the `/proc` poll),
all other capabilities dropped, AppArmor unconfined, `hostPID`. Enabling eBPF adds:

- `BPF`: create the maps and load the programs;
- `PERFMON`: attach the tracing programs and read kernel memory from them;
- only with `file`, `priv`, `net` or `all`: a read-only `hostPath` mount of `/sys/kernel/tracing` (tracepoint ids).

Not granted: `SYS_ADMIN`, `SYS_RESOURCE`, `NET_ADMIN`, `privileged`. On 6.8 loading fails without either `BPF` or
`PERFMON`. These two capabilities let the pod read kernel memory, so treat the agent image as part of the node's
trusted base.

**Requirements.** Linux 5.11 or newer with `/sys/kernel/btf/vmlinux`. Kernels 5.8 to 5.10 also charge BPF memory to
the locked-memory limit and would need `SYS_RESOURCE` added by hand (not tested); older kernels cannot run the
sensors. `agent.hostPID` must stay `true`.

**When the kernel cannot load them** the agent logs why for each sensor, then
`WARNING: eBPF was asked for but no kernel sensor could be loaded; falling back to polling`, keeps running, and its
heartbeat reports the sensor as `proc-poll`. If only some sensors load, the others run and each failure is logged.

## Build & pin (Linux)

```bash
./scripts/build-bpf.sh
sudo mkdir -p /sys/fs/bpf/kavach
# example — exact bpftool flow depends on your kernel/BTF:
sudo bpftool prog loadall bpf/kavach_exec.o /sys/fs/bpf/kavach/exec
sudo bpftool map pin name events /sys/fs/bpf/kavach/events
```

Env:

| Variable | Meaning |
|----------|---------|
| `KAVACH_BPF_OBJ` | Directory with `*.o` |
| `KAVACH_BPF_PIN` | Exec ringbuf pin (default `/sys/fs/bpf/kavach/events`) |
| `KAVACH_BPF_PIN_ROOT` | Pin root for status/attachments |

Without pins or `CAP_BPF`, the agent falls back to proc connector → `/proc` poll. That is supported and expected on many labs.

Order the agent tries: the pin named by `KAVACH_BPF_PIN`, then `/sys/fs/bpf/kavach/events`, then
`/sys/fs/bpf/kavach_events`; if none opens it uses the proc connector, and finally `/proc` polling.
`scripts/build-bpf.sh` needs Linux and `clang`, writes `bpf/*.o` (or `$KAVACH_BPF_OBJ`) and only prints the
`bpftool` pin commands; it does not load anything. Objects are searched in `KAVACH_BPF_OBJ`, `bpf/` and
`/usr/lib/kavach/bpf`. The honest state of this repository: the programs and the ingest/status API exist and are
unit tested, but loading the objects into a kernel and the ringbuf reader are exercised only on Linux with
`bpftool`; nothing here was verified on a live kernel in this documentation pass. The kernel-side verifier
surface was not security reviewed ([security-review.md](security-review.md)).

---

## Process exits with exit codes (agent, opt-in)

`kavach -mode agent -ebpf-exits` loads `kavach_process.o`, attaches its `sched_process_exit` program (the fork program in the same object is loaded only with `-report-agent-sessions`, and skips new threads) and reads the `events` ring buffer. Each exit becomes a `process_exit` event with `source: ebpf` and either an `exit_code` or the `signal` that ended the process; a process the poller was watching keeps its guid, program and command line, and one that lived and died between two polls is reported with only its pid, user and 15-character command name. It is compiled only with `-tags kavachbpf` (`go build -tags kavachbpf ./cmd/kavach`, which pulls in `github.com/cilium/ebpf`; a default build has no third-party code and answers that the sensor is not available). It needs root or CAP_BPF and CAP_PERFMON, kernel BTF, and the object from `scripts/build-bpf.sh` in `KAVACH_BPF_OBJ`, `bpf/` or `/usr/lib/kavach/bpf`. If anything fails the agent logs why and keeps polling.

State of this: the record decoding, the wait-status decoding, the join with the poller and the struct layout against `bpf/kavach_common.h` are unit tested. The sensor was also run once on a real kernel (Ubuntu 7.0.0-48-generic, x86-64, object built with Ubuntu clang 21.1.8, in a privileged container with no network and a fresh bpffs): `kavach_process.o` verified, attached and was read through the ring buffer, and for four processes it started the sensor reported `exit 3` as code 3, `kill -9` as signal 9 with no code, `true` as code 0, and a Python process with five threads that called `_exit(5)` as five records of which exactly one had `last` set, with code 5. That confirms the assumption that the kernel has already counted an exiting thread out of `signal->live` when `sched_process_exit` fires. The count alone is not enough: threads that exit together on several CPUs can all read zero (seen in CI), so the program also records each ended process in an LRU map and only the first thread to get there sets `last`. CI checks this with 400 processes of 17 threads each on x86-64 and arm64. Not covered by that run: other kernels or architectures (arm64 is built with `__TARGET_ARCH_arm64` but was not run), a main thread that exits while other threads keep running (that is not reported as an exit until the last thread goes), and load on a busy host. `bpf/kavach_process.bpf.c` declares the few kernel fields it reads itself (CO-RE, matched by name), so it builds without a `vmlinux.h`.

**Build state of all five programs.** All five now compile with clang 21 on that host (`kavach_exec` and `kavach_priv` used `pid_t`, `struct linux_binprm` and `struct trace_event_raw_sys_enter` without a definition; the few kernel types the programs read are now declared in `bpf/kavach_common.h`, CO-RE where the kernel owns the layout). All five were then loaded into the same kernel as above (7.0.0-48-generic, x86-64) and **passed the verifier**: `exec` 1 program, `file` 1, `net` 1, `priv` 5, `process` 2 (the test `TestEveryBPFObjectPassesTheVerifier`, root and `-tags kavachbpf`, which loads each object and closes it without attaching). For `exec`, `file`, `priv` and `net` that is all that was checked on a kernel: they have never been attached or read on one. Go loaders now exist for them (next section) but were only compiled and vetted, not run. `kavach_exec.bpf.c` also read the program path from the address of the `filename` pointer instead of the string it points to; that is fixed in the source but was never observed working. The per-CPU attach limit for `syscalls:sys_enter_*` hooks found in Shukra applies to `file`, `priv` and `net`; the loaders handle it as described below.

---

## Exec, file, privilege and connect sensors (agent, opt-in, run once on a live kernel)

`kavach -mode agent -ebpf-sensors exec,file,priv,net` (or `all`; default none, an unknown name is a startup error) loads the named objects and attaches **every** program in each. It is compiled only with `-tags kavachbpf` (default builds answer that the sensors are not available) and needs root or CAP_BPF and CAP_PERFMON, kernel BTF, and the objects from `scripts/build-bpf.sh` in `KAVACH_BPF_OBJ`, `bpf/` or `/usr/lib/kavach/bpf`. A sensor that cannot start is logged and the others run; a program that fails to attach while its siblings attach is logged and the rest keep running. The loader refuses an object holding a program or section it does not know, rather than attaching something unreviewed. Attach is read-only observation: the programs read arguments and write one record into a ring buffer; nothing is signalled, blocked, denied or modified.

| Sensor | Object | Programs and hooks attached | Records |
|--------|--------|-----------------------------|---------|
| `exec` | `kavach_exec.o` | `kavach_sched_process_exec` on `tp_btf/sched_process_exec` | `exec`: pid, ppid, uid, gid, cgroup, comm, program path |
| `file` | `kavach_file.o` | `kavach_openat` on `syscalls:sys_enter_openat` | `file`: pid, uid, cgroup, comm, the path argument (no content) |
| `priv` | `kavach_priv.o` | five programs on `syscalls:sys_enter_setuid`, `memfd_create`, `ptrace`, `init_module`, `bpf` | `priv` (target uid), `memfd`, `ptrace` (request, target pid), `module`, `bpf` (command) |
| `net` | `kavach_net.o` | `kavach_connect` on `syscalls:sys_enter_connect` | `net`: pid, uid, cgroup, comm, protocol label 6 |

**What the agent does with the events.** Each record becomes a telemetry event, sent with the other signals each
polling tick to `POST /v1/events/{type}` with the host's credential ([telemetry-types.md](telemetry-types.md)):
`kernel_exec`, `kernel_file`, `kernel_priv`, `kernel_net`. The server stores them, evaluates content rules of those
types, makes them queryable in sequence hunts and shows them on **Browse → eBPF**. A server older than the agent
refuses the unknown type; the agent keeps the events in memory and retries. What is sent is filtered in the agent:

- the agent's own process is left out;
- `file`: only sensitive paths (the list is `kernelSensitivePaths` in `internal/edr/ebpf_forward.go`: account and
  sudo files, ssh, PAM, cron, systemd units, `ld.so.preload`, `/root/`, `.ssh/`, common credential files, mounted
  secrets). `openat` still fires for every open on the host, so the sensor is not cheap;
- `priv`: a `setuid` to the caller's own uid is left out;
- `net`: only IPv4 destinations (Unix sockets, IPv6 and failed reads are left out);
- the same thing by the same process is sent at most once a minute.

The paths and command names this sends can name sensitive files and what users do. It is metadata, not content.

**Lost records.** Two kinds are counted, and filtered records are not among them. `ringbuf`: a program could not
reserve space in its ring buffer (the per-CPU `lost_events` map in every object, read every 5 seconds). `agent_queue`:
more than 5000 events of one type were waiting in the agent. Process events made from
`exec` records are counted under `exec_process`; events the agent could neither write to its queue nor hold (more
than 10000 waiting while the queue is full or the disk refuses) under `process`. Both are sent as `sensor_loss` and added to
`lost_events` on `/v1/ebpf/drops`, `/v1/ebpf/status` and the console. The queue and the counts are in memory only:
they do not survive an agent restart.

**Every CPU.** A `syscalls:sys_enter_*` tracepoint runs its programs only on CPUs that have a perf event open for it, and the library's tracepoint link opens one, on CPU 0. This was found in Shukra, where the VMM tripwire saw only one CPU in four on a 4-CPU runner (Shukra commit `e7c58bc`, "run the syscall tracepoint hooks on every CPU, not only CPU 0"). The Kavach loader does the same thing as Shukra: after attaching a `syscalls` tracepoint it opens one more perf event (`perf_event_open`, tracepoint type, all processes) on every other online CPU from `/sys/devices/system/cpu/online`, with no program attached to them (the programs on a tracepoint are shared by all its events), and closes them with the link. A CPU that goes offline during the open is skipped; any other error detaches that hook and is logged. The agent reads the list again every 10 seconds, opens an event on a CPU that came online and drops the one of a CPU that went away, so a newly online CPU can go unobserved for up to 10 seconds, and a CPU taken offline and back within one interval can keep a dead event until it next changes. `tp_btf` hooks (`exec`) do not have this limit and are attached as one link. The cost is `perf_event_open` calls (one per online CPU per syscall hook: `priv` opens five times the CPU count, minus one each), so a host with a low perf-event or file-descriptor limit can fail to attach and will say so.

**What is and is not verified.** Run on one real kernel (Ubuntu, Linux 7.0.0-48 x86-64, 12 CPUs, objects built by the host's clang 21) in a privileged container with no network, a fresh bpffs and the uplink-visible abort: every root-only test below passed. `exec` attached and the event path ended in `/true`, so the `bprm->filename` read now returns the program that ran, with a comm, the test process as parent and a cgroup id. `file` attached on `sys_enter_openat` and a thread pinned to each of the 12 CPUs had its open seen, which is the check of the every-CPU spreading (it fails if any CPU is missed). `priv` attached all five programs and harmless `setuid` (to the current uid), `memfd_create`, `ptrace` (nonexistent pid), `init_module` (null image) and `bpf` (invalid command) calls produced events. `net` attached and saw a refused connect to `127.0.0.1:1`, and its decoded destination was `127.0.0.1:1` (the test requires it; the program reads the IPv4 `sockaddr` with `bpf_probe_read_user`, and the verifier accepts it). IPv6 and Unix-socket connects are not decoded and were not tested. All four together, one missing object, and unknown sections refused also passed, and the verifier test and the exit-sensor test still pass. Also checked without a kernel: that the code compiles and vets for linux/amd64 and linux/arm64 with the tag and for the default build, the catalogue of programs and hooks against the `SEC()` lines and event types in the `.bpf.c` sources, hook-section parsing, option parsing, the CPU-list parser, record decoding and the counters. **Not verified:** other kernels and architectures (no arm64 run), the flag inside a full `kavach -mode agent` run (the tests drive the loaders directly), event loss under load, CPU hot-plug on a live kernel, and the cost on a busy host (`file` fires on every open). Run the root-only tests with `KAVACH_BPF_TEST_OBJ=<dir with the objects> go test -tags kavachbpf -run 'TestKernel(Exec|File|Priv|Net)Sensor|TestKernelSensorsTogether' ./internal/edr` as root (`TestKernelExecSensorOnALiveKernel`, `TestKernelFileSensorSeesEveryCPUOnALiveKernel`, `TestKernelPrivSensorOnALiveKernel`, `TestKernelNetSensorOnALiveKernel`, `TestKernelSensorsTogetherAndOneMissing`).

## Arguments, open mode and rules on kernel events

- The `exec` record also carries the new program's argv (NULs shown as spaces, cut at 2047 bytes). The agent turns
  each exec into an ordinary `process` event, so the process rules see commands too short for the `/proc` poll; the
  poller and the sensor report one process once.
- A `file` record says whether the open was for `read` or `write`. The watched paths include shell start-up and
  history files, `rc.local`, `init.d` and user systemd units.
- `internal/edr/content/kernel.json` holds rules on `kernel_file` events. What they catch and miss was measured in
  [detection-evaluation.md](detection-evaluation.md).

## Architectures

The objects are built per architecture (`__TARGET_ARCH_x86` or `__TARGET_ARCH_arm64`); `scripts/build-bpf.sh` uses
this machine's, or `KAVACH_BPF_ARCH=x86|arm64`. CI (job `ebpf`) builds them, then loads and runs the sensor tests
as root on the kernel of a GitHub x86-64 runner and of a GitHub arm64 runner. Those are two kernels; others can
differ.

## The per-CPU perf event pattern

For anyone adding a `tracepoint/syscalls/...` program: the link the library returns runs it on one CPU only.
Attach, then open a `PERF_TYPE_TRACEPOINT` event with the same tracepoint id on every other online CPU
(`spreadOverCPUs`), keep the set in step with `/sys/devices/system/cpu/online`, and close the events with the link.
Test it by pinning a thread to each CPU and requiring each thread's call to be seen
(`TestKernelFileSensorSeesEveryCPUOnALiveKernel`). Count failed reservations in a per-CPU array
(`KAVACH_LOST_MAP` and `kavach_reserve` in `bpf/kavach_common.h`).

## HTTP API

```text
GET  /v1/ebpf/status
GET  /v1/ebpf/health
GET  /v1/ebpf/coverage
GET  /v1/ebpf/capabilities
GET  /v1/ebpf/attachments
GET  /v1/ebpf/maps
GET  /v1/ebpf/census
GET  /v1/ebpf/summary
GET  /v1/ebpf/drops              # ringbuf lost samples — not packet drops
GET  /v1/ebpf/events?type=exec
POST /v1/ebpf/events             # { "events": [...], "lost": N }
GET  /v1/ebpf/processes
GET  /v1/ebpf/features
POST /v1/ebpf/features/{id}      # { "mode": "auto"|"on"|"off" } — load gate only
GET  /v1/ebpf/netra/status|drops|flows|attachments
```

All status payloads include `"enforce": false` (or equivalent note). All routes need the bearer token or a
console session. `POST /v1/ebpf/events` is capped at 4 MiB and `POST /v1/ebpf/features/{id}` at 4 KiB
(`bad json` on a malformed body). Feature ids: `exec`, `fork`, `exit`, `file`, `priv`, `memfd`, `ptrace`,
`module`, `bpf`, `net`, `netra-mirror`.

### Worked example (output from a macOS lab: the console and API only, since the macOS agent has no `/proc` and observes no processes)

```bash
export KAVACH_URL=http://127.0.0.1:8099 KAVACH_TOKEN="$(cat ~/.kavach/api-key)"
H="Authorization: Bearer $KAVACH_TOKEN"

curl -s -H "$H" $KAVACH_URL/v1/ebpf/health
# {"backend":"proc-poll","level":"critical","lost_events":0,"missing":10,"score":15,
#  "summary":"critical · observation-only eBPF platform"}

# gate a sensor (a load gate only, never enforcement)
curl -s -X POST -H "$H" $KAVACH_URL/v1/ebpf/features/net -d '{"mode":"off"}'
# {"enforce":false,"id":"net","mode":"off","note":"Observation sensor gate only — never packet/process enforce"}

# push a decoded ringbuf batch plus the lost-sample counter
curl -s -X POST -H "$H" $KAVACH_URL/v1/ebpf/events \
  -d '{"events":[{"type":"exec","host":"web-01","pid":4242,"comm":"curl","path":"/usr/bin/curl"}],"lost":3}'
# {"ingested":1,"lost":3}

curl -s -H "$H" "$KAVACH_URL/v1/ebpf/events?type=exec"
curl -s -H "$H" $KAVACH_URL/v1/ebpf/drops
# {"kind":"ringbuf_lost","lost_events":3, ... "note":"Userspace/ringbuf sample loss — not packet drops. ..."}
```

A `critical` health level with `backend: proc-poll` is the expected result on hosts without a pinned eBPF
sensor (every feature reports `userspace-fallback`); it means "no kernel sensor", not a malfunction. Events
with `source: derived` (the `ebpf-seed-*` rows) are demo seed rows created by the platform so the console is never
empty; they are included in `event_count`. Rows with `source: ebpf` were ingested.

---

## CLI

```bash
kavachctl ebpf status
kavachctl ebpf health
kavachctl ebpf events --type memfd
kavachctl ebpf attachments
kavachctl ebpf features
kavachctl ebpf features set net off
kavachctl ebpf netra status
```

---

MCP (read-only): `kavach_ebpf_census`, `kavach_ebpf_coverage`, `kavach_ebpf_drops`, `kavach_ebpf_processes`,
`kavach_ebpf_summary`, `kavach_ebpf_netra_attachments`, `kavach_ebpf_netra_drops`, `kavach_ebpf_netra_flows`
(plus the earlier status and events tools). See [cli-reference.md](cli-reference.md).

## Troubleshooting

| Symptom | Cause and check |
|---|---|
| Health `critical`, backend `proc-poll` | No pin and no `CAP_BPF`; the supported fallback. Check `bpffs` and `btf` in `GET /v1/ebpf/status` |
| `attachments_ok: 0` after pinning | Status looks for pins under `KAVACH_BPF_PIN_ROOT` (default `/sys/fs/bpf/kavach`); set it if you pinned elsewhere |
| `lost_events` rising | Sample loss reported by the sensor (`sensor_loss` events, or `lost` on `POST /v1/ebpf/events`); it is a counter of lost samples, not packet drops. Disable noisy features with `POST /v1/ebpf/features/{id}` |
| `/v1/ebpf/netra/*` empty | The Netra poller is not configured (`KAVACH_NETRA_POLLER_ENABLED`, `KAVACH_NETRA_URL`); status shows `configured: false`. If it is configured but `last_error` is set, read that message first (a 401 is the wrong `KAVACH_NETRA_API_KEY`); `ingested`, `skipped` and `unattributed` show what the poller did |
| Pins invisible inside a container | Not covered here: the chart's agent DaemonSet does not mount `/sys/fs/bpf` (not found in `daemonset-agent.yaml`), so a containerised agent will fall back to polling unless you add the mount yourself (untested) |

## Console

**Browse → eBPF** — health band, feature table, recent events.

---

## Netra boundary

| Kavach | Netra |
|--------|-------|
| Host process/file/priv/connect observe | TCX/XDP/cgroup datapath |
| `/v1/ebpf/netra/*` mirror | Canonical `/api/v1/ebpf/*` |
| Never writes Netra maps | May enforce under lease |

---

## See also

- [`bpf/README.md`](https://github.com/zyvorai/zyvor-kavach/blob/main/bpf/README.md)
- [Architecture](architecture.md)
- [Tutorial §7](tutorial.md)
- [Use case: eBPF host telemetry](use-cases.md)
