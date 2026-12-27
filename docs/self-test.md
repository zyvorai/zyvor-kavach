# Self-tests

A self-test shows whether a detection works on a given host right now. The host's agent starts a harmless process
whose command line looks like an attack, and Kavach checks that its own sensor, delivery and rules turn it into a
finding. It takes the same path as a real process, so a break anywhere in that path shows up.

The validation lab replays synthetic events through the rules in memory. It does not show that a host's sensor sees
anything. A self-test does, for the one probe it runs.

This is the first stage: one probe, ordered by hand. There is no schedule, no console view and no host group.

## Turning it on

Both sides are off by default.

| Where | Setting | Helm value |
| --- | --- | --- |
| Server | `KAVACH_SELFTEST=1` | `selfTest.enabled=true` |
| Agent, on each host to be tested | `-selftest` | `agent.selfTest=true` (every node the DaemonSet runs on) |

The agent needs `/bin/bash` or `/usr/bin/bash`, in its container if it runs in one. The image built from this
repository's `Dockerfile` includes it from this change on; an older image reports that it cannot run the probe.

```
kavachctl selftest --host web-1          # order, wait, print the result
kavachctl selftest status [--host web-1] # latest results; hosts never tested show as untested
```

The command exits non-zero unless every result shown is `proven`. Ordering needs the administrator's token or
session, and is recorded in the action audit log.

## The probe

| ID | Proves rule | What runs |
| --- | --- | --- |
| `shell-network-redirection` | `shell-network-redirection` | `bash --noprofile --norc -c 'read -r -t 30 _; : "$1"' kavach-selftest '/dev/tcp/192.0.2.1/9 kavach-selftest:<code>'` |

The shell waits on its own standard input for up to 30 seconds, then passes a quoted string to `:`, which does
nothing. It starts no other process, opens no connection, writes no file, has an empty environment and runs with the
agent's own user. `192.0.2.1` is a documentation-only address. Stopping the agent closes the input and the probe
ends; nothing is killed.

## Results

| State | Meaning |
| --- | --- |
| `pending` | ordered, not decided yet |
| `proven` | the expected rule raised a finding; the time and delay are shown |
| `failed` | the probe ran and no finding arrived in time |
| `could_not_run` | the agent did not take the order within 60 seconds, or could not start the probe |
| `stale` | the last proof is more than 24 hours old |
| `untested` | nothing was ever ordered for the host |

`furthest step` names how far the order got: `ordered`, `claimed` (the agent took it), `run`, `delivered` (the
process event reached the server), `detected`. A stopped agent, or one that does not trust the server's certificate,
stops at `ordered` and shows `could_not_run`.

## Safety

- **No remote commands.** The server sends a probe ID and a code of 32 hex digits. The command is compiled into the
  agent; the agent refuses an unknown ID or a malformed code.
- **Matching.** A finding is taken as a probe's only if the command line is exactly the compiled-in one, the code was
  issued and not yet used by another process, the host matches, the parent is the agent process that took the order,
  and it arrives within 2 minutes of that. Otherwise it is an ordinary finding.
- **Alerts.** A second process with a used code raises `selftest-code-reused`; a probe command with a code nobody
  issued raises `selftest-unknown-code`.
- **Labelled, kept apart.** A probe's findings carry the tag `selftest-probe` and a `[Kavach self-test probe]`
  description, and are returned by `GET /v1/selftest` with their order. They are not added to the findings list, so
  they are not in `/v1/findings`, incidents, scores, alerts or SIEM finding export.
- A rule that is excluded, suppressed or in testing does not count as proof.

## Limits

- `proven` means Kavach saw its own look-alike. It does not mean it would catch an attacker who does the same thing
  differently.
- The probe lives up to 30 seconds, so a polling agent passes. It says nothing about short-lived processes.
- The probe's **process event** is stored like any other. It shows in hunts, recent events, provenance, event export
  and what the behaviour models learn from.
- An attacker with root on the host can tamper with the agent. Whoever holds the administrator token can post events
  for any host, self-test or not.
- The probe adds an entry to the host's process logs, and other security tools on the machine may report it.
- If the probe's event is delayed past the window (server down, long queue), the test fails and the event is stored
  as an ordinary finding.
- Orders are kept in `<state>.selftest.json`, the newest 20 per host.
