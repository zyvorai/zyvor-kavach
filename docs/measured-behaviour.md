# Measured behaviour

The `Measure` workflow (`.github/workflows/measure.yml`) runs Kavach on GitHub-hosted Linux runners and reports what
happened. It runs weekly, on demand, and on pull requests that change the bench files. Each run puts its tables in the
job summary and keeps them as artifacts.

It describes one build on small shared virtual machines. It is not a capacity rating, a coverage figure, a
false-positive rate or a comparison with any other product.

## Results, 2026-12-28

From runs [52279637944](https://github.com/zyvorai/zyvor-kavach/actions/runs/52279637944) (run 1) and
[52289423118](https://github.com/zyvorai/zyvor-kavach/actions/runs/52289423118) (run 2), both on 4-CPU, 16 GB x86-64
Ubuntu 24.04 runners (kernel 7.0). The agent and server code is that of `main` at `3e452e1`. Read the conditions below
before quoting any of these.

### Event load

Share of the events made that reached the server. Run 1 / run 2.

| Asked per second | Made per second | Process events | `kernel_exec` / `kernel_file` records | Agent CPU, % of one core |
|---:|---:|---:|---:|---:|
| idle | 0 | - | - | 2 / 2 |
| 100 process starts | 100 | 100% / 100% | 100% / 100% | 13 / 11 |
| 500 process starts | 500 | 100% / 100% | 100% / 100% | 49 / 36 |
| 1,000 process starts | 1,000 | 100% / 100% | 100% / 100% | 81 / 64 |
| 2,000 process starts | 2,000 | **68%** / 100% | **84% / 84%** | 88 / 88 |
| 4,000 process starts | 2,115 / 2,667 | **57% / 57%** | **82% / 66%** | 84 / 85 |
| 500 file opens | 500 | - | 100% / 100% | 4 / 3 |
| 2,000 file opens | 2,000 | - | **85% / 85%** | 6 / 5 |
| 5,000 file opens | 5,000 | - | **38% / 38%** | 8 / 6 |
| 10,000 file opens | 10,000 | - | **20% / 20%** | 9 / 7 |

- **Events are lost above about 1,000 process starts a second, and above about 1,700 distinct sensitive-file opens a
  second.** At 2,000 starts a second the two runs disagree about process events, so treat that rate as the edge.
- The file limit is not CPU. The agent holds at most 5,000 records of one type between sends, and sends every 3 s
  (`kernelQueueMax`, `-interval`). Raising or draining that queue more often is the obvious thing to try. Not tried.
- The agent reported the losses as `sensor_loss`, all of kind `agent_queue`: none in the kernel ring buffers. For
  `kernel_exec` and `kernel_file` the reported count equalled the number missing. For process events it did not match
  (at 2,000 a second in run 1, 24,277 reported and 19,218 missing), so do not use that count as the exact loss.
- Agent resident memory was 183 to 225 MiB, the server's 116 to 176 MiB, over at most 80,000 events a step.
- Every queue drained within seconds of the load ending. No process died.

### Benign workload

10 findings in each run, the same ones. All are counted as false alarms.

| Step | Findings |
|---|---|
| Agent start-up | `lx-deleted-executable-running` (high) and `macos-exec-from-temp-dir` (medium), both for the runner's own `provjobd` |
| `apt-get` install and remove | 4 x `gap-any-vm-sandbox-fingerprint` (low): `systemd-detect-virt` run by package hooks |
| `docker build` and run | 4 x `knl-shell-startup-write` (medium): `dockerd` unpacking an Alpine image's `/etc/profile` and `profile.d` files, not the host's |
| Idle, `apt-get update`, C build, Go build, `pip`, `npm`, `git`, ssh administration, daily cron | none |

In run 1 the ssh step's `rsync` was given the wrong source folder and failed (exit 23); it was fixed for run 2, which
raised the same findings.

### Atomic Red Team, live

78 scored tests (one of the 79 does not run on this distribution). Run 2.

| Configuration | Right alert | of which noisy | Wrong alert only | Missed |
|---|---:|---:|---:|---:|
| With kernel sensors | **49 (63%)** | 11 | 4 | **25** |
| Without (the default) | **41 (53%)** | 11 | 4 | **33** |

- **Missed with the sensors (25):** T1003.008-3, T1016-3, T1018-12, T1027.001-1, T1027.004-3, T1033-2, T1046-1,
  T1056.001-3, T1057-1, T1059.004-2, T1059.004-9, T1059.004-12, T1070.004-1, T1082-3, T1082-25, T1087.001-1,
  T1105-27, T1496-1, T1546.005-1, T1546.005-5, T1546.018-3, T1560.001-7, T1571-2, T1574.006-2, T1690-1. These are
  mostly discovery commands, download-and-run pipelines, shell traps and `LD_PRELOAD`.
- **Missed only without the sensors (8):** T1003.008-1 and -5, T1053.003-4, T1070.003-7, T1098.004-1, T1546.004-2 and
  -4, T1552.003-1.
- **Wrong alert only:** T1027-1, T1040-12, T1059.004-1, T1222.002-1, each a macOS rule firing on Linux.
- Several tests exited non-zero, among them T1046-1, T1059.004-12, T1082-25 and T1496-1 (counted as missed); the
  job summary has each exit code.
- Run 1 had 48 and 26 with the sensors: the test account lacked the ssh key the method requires, so T1098.004-1 had
  no file to change. Without the sensors both runs gave 41 and 33.

The rules added after the [earlier evaluation](detection-evaluation.md) had not been run live until now. Because they
were written for these tests, 63% says they fire as intended, not how much other attacks Kavach would catch.

### Scripted bad agent session and replay

All the lab's checks passed in both runs. With the hook only reporting, every bad step was flagged and the data
arrived at the other address. With the hook blocking, the credential read and upload, both settings writes and the off
switch were refused, and the project's own `.env` file was still sent, which the hook does not refuse (it is flagged).
Kernel enforcement was not on: these runners were not checked for BPF LSM. `TestAttackReplay` and
`TestBadAgentSession` passed.

## What each job does

| Job | What runs | What is counted |
|---|---|---|
| `load` | `bench/load.py`: a fresh server and agent (all kernel sensors) for each step; process starts and file opens at fixed rates | events made, events in the server's ledgers, losses the agent reported, CPU and memory |
| `benign` | `bench/benign.py`: idle time, `apt-get`, a C build, a Go build, `pip`, `npm`, `git`, `docker`, ssh administration, daily cron | every finding, each counted as a false alarm |
| `atomic` | `scripts/art/harness.py`: the Linux Atomic Red Team tests of [detection-evaluation.md](detection-evaluation.md), run live, with and without the sensors | per test: which rules fired, or missed |
| `agent-session` | `scripts/agent-lab`: a real Claude Code playing a scripted bad session against a stub model | the lab's own checks, hook reporting only and hook blocking |
| `replay` | `TestAttackReplay` and `TestBadAgentSession` | pass or fail. A regression check on recorded or constructed events, **not** detection |

## Conditions and limits

**Load**

- Server, agent and load generator share one runner, so they compete for CPU. The server is not on its own machine and
  there is no network between it and the agent. The disk is the runner's, not a slow one.
- One run per rate, 20 or 30 seconds each. No soak: growth of memory, ledgers and queues over hours is not measured.
- A process event is one start of a small program. A file event is one attempted open of a distinct, non-existent path
  that the file sensor treats as sensitive. Real hosts repeat paths, and repeats within a minute are sent once.
- "Delivered" counts distinct events found in the server's ledgers once delivery stopped changing, or after 180 s.
  An event made and not delivered is missing whether or not the agent reported it.
- "Losses the agent reported" counts records from every process on the machine, not only the generator's, and cannot
  be subtracted from the events made.
- CPU is the agent's and server's own. The time the kernel programs take is charged to the processes that trigger
  them and is not measured, nor is how much the sensors slow those processes down.
- The agent runs as full root, not with the capabilities of the Helm chart. Kernel enforcement is off. The server
  uses its file store, not PostgreSQL, with its default rate limit.

**Benign workload**

- A few minutes on a fresh CI image. The runner's own services are active and their findings are counted; the idle
  step shows some of that background. It is not a rate per host per day.
- Findings are attributed to the step during which, or within 15 s after which, they appeared.

**Atomic Red Team**

- The tests and their scoring were chosen for the earlier evaluation, and several rules were written after seeing
  them. There is no held-out set, so treat the detected count as an upper bound for techniques like these.
- One run per configuration. Without the sensors, whether a short command is seen is partly luck.
- The wrong-alert list in `scripts/art/score.py` was judged by hand on the earlier run. A newer rule that fires
  without describing the test counts as a right alert until someone adds it there.
- New outbound connections are refused for root and the test account only. x86-64, not the arm64 of the earlier
  evaluation, so the two are not directly comparable.

**Not measured anywhere here:** Windows and macOS, a multi-host fleet, a controller under load, adversaries that try
to evade or disable the agent, detection of anything outside the listed tests, and any other product.

Misses stay in the report. A rule written to close one should be followed by a test it was not written against.
