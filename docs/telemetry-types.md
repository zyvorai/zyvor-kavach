# Telemetry types

Observation-only event types: registry, dns, auth, module, process_exit, ai_agent, agent_tool,
agent_activity ([ai-agent-sessions.md](ai-agent-sessions.md)), and from the eBPF sensors
kernel_exec, kernel_file, kernel_priv, kernel_net and sensor_loss ([ebpf.md](ebpf.md)). Ingest with
`POST /v1/events/{type}` (object or array, max 500, body max 1 MiB; admin token
or per-host credential). Read with `GET /v1/events/{type}?host=&limit=` (limit
1-1000) and `GET /v1/events/summary`. Ring buffer: 5000 events per type,
persisted to `<events ledger>.telemetry`. Metric: `kavach_telemetry_events_total{type}`.

Go API: `RecentTelemetry(type, host, n) []map[string]any` and
`TelemetryMatchView(type, TelemetryEvent) map[string]string`.

Match view fields (all values strings; empty fields omitted; `signed` is
`"true"`/`"false"`; `answers` joined with `,`). Common to all: `type`, `host`,
`time` (RFC3339 UTC), `pid` (if > 0), `user` (if set).

| type | fields |
|------|--------|
| registry | key, value_name, value_data (truncated to 256 chars), operation (set\|create\|delete\|rename) |
| dns | query, qtype, answers, resolver |
| auth | user, source_ip, method (ssh\|sudo\|rdp\|console\|kerberos\|ntlm\|oauth), outcome (success\|failure) |
| module | module_path, hash, signed, signer, kind (dll\|so\|kext\|driver) |
| process_exit | guid, executable, command, observed_ms (how long the process was seen running), and from the kernel sensor only: exit_code (0-255; absent when not known, and 0 is a real code), signal (the signal that ended it, 1-64; then there is no exit_code), source (`proc` or `ebpf`) |
| ai_agent | guid, executable, command, key (the product or protocol: `claude-code`, `codex`, `gemini-cli`, `aider`, `goose`, `opencode`, `copilot-cli`, `cursor-agent`, `mcp`, `ollama`, `llama.cpp`, `vllm`), kind (mcp_server\|coding_agent\|model_server) |
| agent_tool | what an AI agent **reported** about a tool call, forgeable by that agent: key (tool), operation (pre\|post\|failure\|denied\|decision), outcome, command (masked), path, target, cwd, session_id, tool_use_id, exit_code, guid, executable, source, policy_rule. See [agent-tool-events.md](agent-tool-events.md) |
| agent_activity | session, key (the agent), kind (session\|exec\|file\|connect), guid, executable, command, path (the file, or the working directory of an exec), operation, target (project directory), dest_ip, dest_port, ci, via (MCP server) |
| kernel_exec | ppid, executable, command (15-character name), cgroup_id (the argument vector goes in the `process` event made from the same exec) |
| kernel_file | path (sensitive paths only), operation (read\|write), command, cgroup_id |
| kernel_priv | operation (setuid\|memfd_create\|ptrace\|init_module\|bpf), target, command, ppid, cgroup_id |
| kernel_net | dest_ip, dest_port (IPv4 only), command, cgroup_id |
| sensor_loss | key (sensor), kind (ringbuf\|agent_queue), lost (records lost since the last report) |

Required: registry key+operation; dns query; auth user+method+outcome; module
module_path+kind; process_exit pid; ai_agent pid+key; agent_tool key+operation+source; agent_activity pid+session+key+kind; kernel_* pid (kernel_file also path, kernel_priv also operation,
kernel_net also dest_ip); sensor_loss key+kind+lost; all need host and time. Unknown JSON fields are rejected.

## Detection

Accepted events feed content rules (`docs/content-framework.md`). After the batch is validated and
persisted, each event is evaluated against the live content rules whose `event_type` equals the
endpoint type, using the match view above (module `kind` is exposed to rules as `module_kind`).
Matches become Findings (same per-event cap and truncation as process/network/file rules) and the
response is `{"accepted":N,"findings":M,"not_evaluated":K}`. Evaluation is bounded to 150 ms per
request; events beyond that are stored but not evaluated (logged, counted in
`kavach_telemetry_eval_skipped_total`). Registry, dns, auth and module rules are included in
`/v1/attack/matrix` coverage and are no longer `pending_telemetry`.

If the persisted `<events ledger>.telemetry` file is corrupt at startup, the corrupt file is moved
aside to `<ledger>.telemetry.corrupt-<timestamp>`, a log line names the file and line number, and
persistence restarts on an empty file.

## Auth failure bursts (built-in detector)

Besides content rules, accepted `auth` events feed a small built-in counter
(`internal/edr/auth_burst.go`, observation only, it never locks or blocks anything).
It keeps a sliding 60 second window per `host|source_ip` (at most 10,000 keys) and
considers only events with `outcome: failure` and a `source_ip`. It raises
`auth-failed-login-burst` (T1110) or `auth-password-guessing` (T1110.001) when 8 failures
arrive from one source in the window, and `auth-password-spray` (T1110.003) when 5 distinct
user names fail from one source in the window. Each rule re-alerts at most once per 5
minutes per source. Events normalised from the syslog listener
([syslog-listener.md](syslog-listener.md)) take the same path.

## Authentication and limits

| Item | Value |
|---|---|
| Write auth | Admin token, or a per-host enrollment credential that matches the `host` of **every** event in the batch. Otherwise `401` |
| Batch | One object or an array, 1..500 events; empty or larger is `400 invalid telemetry event` |
| Body | 1 MiB; unknown JSON fields are rejected (`400`) |
| Validation | A single invalid event rejects the whole batch (`400`), nothing is stored |
| Read auth | Bearer token or console session; `limit` outside 1..1000 is `400 invalid limit`; `host` over 255 chars is `400` |
| Order of checks | The body is decoded and validated before the credential is checked, so an unauthenticated caller can make the server parse up to 1 MiB before a `401` (accepted risk, see [security-review.md](security-review.md)) |
| Storage error | `500 storage error`; nothing is evaluated |

## Examples

```bash
export KAVACH_URL=http://127.0.0.1:8099 KAVACH_TOKEN="$(cat ~/.kavach/api-key)"
H="Authorization: Bearer $KAVACH_TOKEN"

# ingest one failed ssh login
curl -s -X POST -H "$H" $KAVACH_URL/v1/events/auth \
  -d '{"host":"web-01","time":"2026-11-16T10:00:00Z","user":"root","source_ip":"203.0.113.9","method":"ssh","outcome":"failure"}'
# {"accepted":1,"findings":0,"not_evaluated":0}

# read it back
curl -s -H "$H" "$KAVACH_URL/v1/events/auth?host=web-01&limit=5"
# {"events":[{"host":"web-01","method":"ssh","outcome":"failure","source_ip":"203.0.113.9","time":"2026-11-16T10:00:00Z","type":"auth","user":"root"}],"type":"auth"}

# counts per type
curl -s -H "$H" $KAVACH_URL/v1/events/summary

# same data from the CLI (read-only)
kavachctl events auth --host web-01 --limit 5
kavachctl events summary
```

MCP (read-only): `kavach_events_auth`, `kavach_events_dns`, `kavach_events_module`,
`kavach_events_registry`, `kavach_events_summary`. Categories that never arrive on an
install are listed by `GET /v1/coverage/telemetry` (`kavachctl coverage telemetry`).

## Troubleshooting

| Symptom | Cause |
|---|---|
| `400 invalid telemetry event` | Missing required field, unknown field, bad enum value (`method`, `outcome`, `kind`, `operation`), more than 500 events, or body over 1 MiB |
| `401 unauthorized` from an agent | The credential is bound to a different `host` than an event in the batch |
| `findings: 0` for a suspicious event | No loaded content rule targets that `event_type`, or the rule did not match; check `GET /v1/content/rules` and use the validation lab |
| `not_evaluated` above 0 | The 150 ms evaluation budget ran out; the events are stored but not evaluated (`kavach_telemetry_eval_skipped_total` in `/metrics`) |
| Counts lower than expected | The ring keeps 5000 events per type; older events are dropped |

## Linux agent signals: exits, unusual libraries, connections, AI agents

Four opt-in flags make the host agent report more from `/proc`. Each reads other processes' files, so run the
agent as root to see all of them; each is off by default.

| flag | sends | what it is |
|------|-------|-----------|
| `-report-exits` | `process_exit` | A process the agent had seen is gone (a reused pid counts as the old process ending). |
| `-ebpf-exits` | `process_exit` with `exit_code` or `signal`, `source: ebpf` | Takes exits from the kernel instead of the poll: how the process ended, and processes that lived less than a poll interval. Needs a binary built with `-tags kavachbpf` on Linux, root (or CAP_BPF and CAP_PERFMON), kernel BTF and `kavach_process.o` (see [ebpf.md](ebpf.md)). Implies `-report-exits`. If the sensor cannot load, the agent says so and keeps polling. |
| `-report-modules` | `module` (kind `so`) | A library mapped executable from outside `/lib`, `/usr/lib` and the other system library directories, such as from `/tmp`, a home directory or a deleted file; its SHA-256 when readable. Each (process, path) once, at most 20 per process. |
| `-report-connections` | `POST /v1/network-events` | TCP established or opening (SYN sent) and connected UDP sockets, with `proto`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `state` (established\|syn_sent\|connected), `direction` (inbound when the local port is one a process is listening on) and the process `guid`. Each connection once, again if it goes away and returns. |
| `-report-ai-agents` | `ai_agent` | A running process that looks like an AI coding agent, an MCP server or a local model server, once per process. |

What the `ai_agent` signal is, and is not: the agent already reads every process's executable and command line, and
classifies it by **name shape** (the executable's name and the first few words of the command line, for example
`claude`, `@openai/codex`, `mcp-server-fetch`, `@modelcontextprotocol/...`, `ollama`). It finds the common products
and anything named for the Model Context Protocol; it misses an agent that is renamed or wrapped, and it can name a
process that only mentions a tool in a path (the match is against program words, not every argument, but it is a
guess). It reads no agent configuration file, no environment, and no tool list, and it never talks to the process,
so what an MCP server offers or which model a process uses is not known. A coding agent started as an MCP server
is reported as the agent. For what an agent is configured to allow, see [ai-agent-posture.md](ai-agent-posture.md). The `ai-agents` rule pack (see `content-framework.md`) alerts on one of these running
from `/tmp`, `/var/tmp` or `/dev/shm`, on one whose program file was deleted, and on an MCP server launched
straight from a git or archive URL; an agent running a shell is deliberately not a rule, because coding agents do
that all day.

What polling cannot see (the kernel sensor above can see the first one and the short-lived processes): the **exit code**, how many bytes moved, a process or connection that opened and closed
between two polls (`-interval`, 3 s by default), and which library a process loaded and then unmapped. `observed_ms`
is a lower bound on a process's life. Connections are matched to processes through socket inodes in
`/proc/<pid>/fd`, one network namespace read once through one of its processes. A kernel (eBPF) source would
know more; see `ebpf.md`.

Events not accepted by the server are kept (at most 2000 of each kind, oldest dropped) and tried again on the
next tick. They are also mirrored to one file, `signals-pending.json` (mode 0600), in a `signals` directory inside
the agent's `-queue` directory, which is replaced whole whenever the held set changes and removed once everything
is delivered; a restarted agent loads it and sends what it holds. Events older than 24 hours are dropped on load,
a file that cannot be read is moved aside as `signals-pending.json.corrupt`, and what was found since the
previous tick and not yet posted when the agent is killed is still lost. A server older than this agent answers
`process_exit` with an error, which the agent logs once and keeps retrying.
