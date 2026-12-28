# Measured behaviour

The `Measure` workflow (`.github/workflows/measure.yml`) runs Kavach on GitHub-hosted Linux runners and reports what
happened. It runs weekly, on demand, and on pull requests that change the bench files. Each run puts its tables in the
job summary and keeps them as artifacts.

It describes one build on small shared virtual machines. It is not a capacity rating, a coverage figure, a
false-positive rate or a comparison with any other product.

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
