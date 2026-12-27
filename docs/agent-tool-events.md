# AI agent tool calls: what the agent says it did

AI coding agents can report each tool call they make. With this turned on, Kavach keeps those reports as
`agent_tool` events beside what the host agent saw happen, on Linux servers and CI runners. It is **opt-in** and
**observation only**: nothing on this page blocks, changes or approves a tool call. Refusing calls is a separate opt-in,
[agent-tool-blocking.md](agent-tool-blocking.md).

Supported, from each product's own documentation:

- Claude Code [hooks](https://code.claude.com/docs/en/hooks): `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PermissionDenied`.
- Claude Code [OpenTelemetry](https://code.claude.com/docs/en/monitoring-usage) log events `tool_result` and `tool_decision`, as OTLP/HTTP JSON.
- Codex [hooks](https://learn.chatgpt.com/docs/hooks): `PreToolUse`, `PostToolUse`.

Other agents are not supported.

## Trust: this is a claim, not evidence

**Everything in an `agent_tool` event is untrusted and can be forged by the agent being watched.** The hook runs as
the agent's user, so the agent can read the sender token and post anything, and it can turn the hooks or the exporter
off and report nothing. An agent with root (many CI runners give passwordless `sudo`) can also stop the host agent or
read its server credential.

- Read it as "the agent said". What the host did is in the `process`, `kernel_*`, `network` and `file` events.
- A missing report does not show that nothing happened.
- The token only keeps other local senders out. It lets its holder add `agent_tool` records for that one host, and
  nothing else; the host's server credential stays with the host agent.
- If the host agent is not running, another local user could listen on the port and receive reports and the token.

## What is kept

| kept | from |
|------|------|
| tool name, phase, outcome, exit code | every call |
| shell command: secrets masked ([secret-masking.md](secret-masking.md)), heredoc bodies removed, at most 2048 bytes | `Bash`, `PowerShell`, `Monitor` |
| file path (not the content) | `Read`, `Write`, `Edit`, `NotebookEdit`, `Glob`, `Grep`, `apply_patch` |
| scheme and server of the URL (no path or query) | `WebFetch` |
| MCP server name | `mcp__server__tool` |
| session id, tool use id, working directory | every call, when given |

**Not stored:** prompts, model output, tool results, error text, file contents, search patterns and queries, MCP
and subagent arguments, the transcript path, user email or account ids. Other tools are kept by name only.

A shell command is itself written by the model and can carry content: `python -c '…'`, `echo '…' > file` or a commit
message are kept as written (masked, cut to length). Masking is by pattern and misses some secrets.

## Set it up

### 1. Host agent

```bash
kavach -mode=agent -url https://kavach.example:8099 ... \
  -agent-hooks-listen 127.0.0.1:8097 \
  -agent-hooks-token-file /etc/kavach/agent-hooks.token
```

It listens on loopback only. The token file is created with mode 0600 if missing; give the AI agent's user read access
to it (and search access to its directory) and no more, for example `chgrp developers /etc/kavach/agent-hooks.token && chmod 0640 …`. A token you write yourself
must be at least 32 characters and differ from the agent's credential. Upgrade the server first: an older one does not
know `agent_tool`.

### 2a. Claude Code hooks

Hooks run `kavach-hook`, a small program of its own (`go build ./cmd/kavach-hook`; the container image also carries
it at `/usr/local/bin/kavach-hook`). Put it on the agent user's `PATH`. Then, in `~/.claude/settings.json`, or for every user in `/etc/claude-code/managed-settings.json`:

```json
{
  "hooks": {
    "PreToolUse":        [{"hooks": [{"type": "command", "async": true, "command": "kavach-hook || true"}]}],
    "PostToolUse":       [{"hooks": [{"type": "command", "async": true, "command": "kavach-hook || true"}]}],
    "PostToolUseFailure":[{"hooks": [{"type": "command", "async": true, "command": "kavach-hook || true"}]}],
    "PermissionDenied":  [{"hooks": [{"type": "command", "async": true, "command": "kavach-hook || true"}]}]
  }
}
```

Keep `"async": true`: the agent then does not wait for the hook. Keep `|| true`: exit code 2 from a hook means
"block", and this guards against anything that could produce it, such as a binary that fails to start.

`kavach-hook` options: `-token-file` (default `/etc/kavach/agent-hooks.token`), `-url` (loopback only,
default `http://127.0.0.1:8097`), `-source claude-code|codex`, `-debug` (say on stderr why a call was not delivered).
It needs no `KAVACH_TOKEN`, prints nothing, gives the receiver 500 ms, ends within 2 s whatever happens and exits 0.
A report that cannot be delivered is dropped.

In non-interactive mode (`claude -p`, as in CI) Claude Code cancels async hooks still running when the session ends,
so the report of the very last call can be lost.

### 2b. Codex hooks

`~/.codex/hooks.json` (or `/etc/codex/hooks.json`), then review and trust them with `/hooks` in Codex:

```json
{
  "hooks": {
    "PreToolUse":  [{"hooks": [{"type": "command", "async": true, "command": "kavach-hook -source codex || true"}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "async": true, "command": "kavach-hook -source codex || true"}]}]
  }
}
```

### 2c. Claude Code OpenTelemetry, instead of or as well as hooks

```bash
export CLAUDE_CODE_ENABLE_TELEMETRY=1
export OTEL_LOGS_EXPORTER=otlp
export OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=http/json
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://127.0.0.1:8097/v1/logs
export OTEL_EXPORTER_OTLP_LOGS_HEADERS="Authorization=Bearer $(cat /etc/kavach/agent-hooks.token)"
export OTEL_LOG_TOOL_DETAILS=1   # without this only tool names arrive
```

Leave `OTEL_LOG_USER_PROMPTS` and `OTEL_LOG_RAW_API_BODIES` unset. Kavach drops everything except the two tool events,
but there is no reason to send them. Claude Code ignores these variables in a project's `.claude/settings.json`; set
them in the shell, user settings or managed settings. Only `http/json`, uncompressed, is accepted. OpenTelemetry gives
no process id, so these events carry no `guid`.

### CI runners

Run the host agent as a background step before the AI agent, with a per-host credential enrolled for that runner
([host-identity.md](host-identity.md)) and root if you want process and kernel events, then add the settings above.
The receiver holds at most 2000 unsent calls in memory and tries once more when the agent is stopped with `SIGTERM`, so
stop it at the end of the job rather than letting the runner discard it. On a runner where the job has `sudo`, the AI
agent can read the host credential: give each runner its own, revoke it after the job, and trust its events accordingly.

## Joining reports to what the host did

| field | joins to |
|-------|----------|
| `guid`, `pid` | the AI agent process: the same `guid` its `process`, `process_exit` and `ai_agent` events carry. Its commands are its child processes. |
| `session_id` + `tool_use_id` | the `pre`, `post` and `decision` records of one call, from hooks and from OpenTelemetry |
| `host`, `time`, `command` | host events of the same moment |

`guid` is found by walking up from the hook process to the first process that looks like a coding agent. It is absent
for OpenTelemetry, on non-Linux hosts, when the hook has already ended, and when the agent is renamed. Kavach does not
itself match a report to the processes that followed it, or alert on a difference between them.

Read events with `GET /v1/events/agent_tool?host=&limit=`, or hunt and sequence over the `agent_tool` category.
Content rules may target `agent_tool`; no shipped pack does.

## Limits and cost

- Receiver: 50 calls a second (burst 500), 8 requests at once, 2000 unsent calls; 64 KiB per hook report, 4 MiB per
  OTLP request. Discarded calls are reported as `sensor_loss` with key `agent_tool`.
- Server: like other telemetry types, the newest 5000 events are kept in memory per type, and they share the telemetry
  ledger's size limit ([operations.md](operations.md#event-ledger-retention)), so heavy use shortens the history of
  the other types.
- Overhead: with `"async": true` the agent does not wait for the hook; the cost is one short process per report.
  Measured on an Apple Silicon Mac under heavy other load (200 runs each): starting `/usr/bin/true` took a median
  5.6 ms (p95 12 ms), `kavach-hook` delivering a report 12 ms (p95 28 ms, worst 373 ms), and with no receiver
  listening 7 ms (p95 15 ms). Not measured on Linux or a CI runner. OpenTelemetry is batched by the agent and adds no
  process.
