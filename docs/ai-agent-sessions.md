# AI agent sessions

What an AI coding agent did on a Linux server or CI runner: the commands its processes ran, the sensitive files they
opened and where they connected, grouped per session, with a few rules for risky actions. Observation: nothing is
blocked or killed unless the host's operator turns on [blocking](agent-tool-blocking.md). No prompt, no file content and no environment variable is collected. Command lines are masked
([secret-masking.md](secret-masking.md)).

## Turn it on

```sh
kavach -mode agent -report-agent-sessions -ebpf-exits -ebpf-sensors exec,file,net ...
```

With the Helm chart:

```sh
helm upgrade kavach ./helm/kavach -n kavach-system --reuse-values \
  --set agent.enabled=true --set agent.reportAgentSessions=true --set agent.ebpf.enabled=true --set 'agent.ebpf.sensors=exec\,file\,net'
```

Run the agent as root. Upgrade the server first: an older server refuses the new event type.

The exits flag and the `exec` and `file` sensors are not optional in practice. In the lab run below, **polling alone
reported 3 or 4 of the session's 17 commands, none of its file opens and none of the 8 findings.** Without them this
shows which agents run and little of what they do. The `net` sensor is optional: it adds short connections to
sessions, and like the other sensors it also sends what it sees for the whole host (`kernel_net`).

## The timeline

`timeline` in a session's reply, and the table on the console page, is one list in time order. Each entry says where
it comes from:

| source | entries | how far to trust it |
|--------|---------|---------------------|
| `host` | `session`, `process` (with parent pid), `file`, `connection` | what the Kavach agent saw on the machine |
| `agent` | `tool_call`, one per call, with its outcome | the agent's own report ([agent-tool-events.md](agent-tool-events.md)): it can be left out or forged |
| `rule` | `finding` | a rule below matched |

What it does not show:

- **Which tool call started which process.** The two are placed side by side by time only.
- **Every file.** Only the opens listed above; the project's own files are not there.
- **Files written through a directory descriptor.** Claude Code's `Write` and `Edit` tools write a temporary file as
  `/proc/self/fd/N/name.tmp.…` and rename it into place (seen with Claude Code 2.1.358). The file sensor records that
  path, so such a write appears in the timeline only as the tool call, and only with tool call reports turned on.
- **Connections** without the `net` sensor that open and close between polls, IPv6 connections that do, and what was
  sent over any of them.
- **The order of things milliseconds apart.** The sensors are read separately; times are when the agent processed a
  record.

## How a session is built

A session starts at a process recognised as a coding agent: Claude Code (and the Claude Agent SDK), Codex, Gemini
CLI, Aider, goose (`goose run` / `goose session`), opencode, `cursor-agent` and the GitHub Copilot CLI. Only the
program, `argv[0]` or the script an interpreter was given is looked at.

Every process descended from it belongs to the session, including after the parents in between have gone:

- the kernel's fork and exec records (`-ebpf-exits`, `-ebpf-sensors exec`);
- the parent pid in `/proc`;
- the process group or session leader, when the parent ended and the process was given to another.

MCP servers the agent starts are members like any other process. What they and their children do is marked with the
server's name (`via`). An MCP server is recognised by its name shape only. One that the agent did not start (a
service of its own, a remote server, or one started by an editor) is not part of any session.

On a runner the CI system is taken from the ancestors (`Runner.Worker`, `gitlab-runner`, `buildkite-agent`, a
Jenkins `agent.jar`) or a GitHub Actions workspace path. The project is the agent process's working directory when
it is first seen.

## What is sent

Only members are reported, as `agent_activity` events ([telemetry-types.md](telemetry-types.md)):

| kind | when |
|------|------|
| `session` | the agent process is first seen |
| `exec` | a program started (the same command line at most once a minute) |
| `file` | an open that could matter: a credential or another process's environment read; a shell startup, cron, systemd, agent-config or (on a runner) workflow file written. Once per five minutes per program and path. Other opens are not sent. |
| `connect` | an outbound TCP or connected UDP socket held at a poll, and with the `net` sensor each `connect()` call (IPv4 only, marked `attempt`: it may have failed). Once per five minutes per process and destination; not loopback, not port 53 |

Bounds: 1200 events per session per minute, 5000 waiting to be sent. Past the rate only commands that match no rule are
left out; file opens, connections and matching commands still go (up to the 5000). What is left out is reported as `sensor_loss`
with key `agent_activity`. Unsent events are kept in memory only: they are not written to the signal spool, so an
agent stopped while the server is unreachable loses them.

## Where to look

- Console: Browse, then Agent sessions.
- `GET /v1/agent-sessions?host=` and `GET /v1/agent-sessions/{id}?host=` (events, findings, `tool_calls`, `timeline`).
- Findings carry the tags `ai-agent` and `session:<id>`, so they reach alerts and SIEM export like any other.

Sessions are built from the retained events: 5000 `agent_activity` events across all hosts. A long or old session is
shown in part; its findings stay in the finding store.

## With tool-call reports, blocking and posture

- **Tool-call reports** ([agent-tool-events.md](agent-tool-events.md)): a report whose process is one of the session's
  is listed with it (`tool_calls` in the session's API reply, "agent reported" in the console). Both use the same test
  for which process is a coding agent. These are the agent's claims; everything else here is what the host saw.
  Reports without a `guid` (OpenTelemetry) are not joined.
- **Blocking** ([agent-tool-blocking.md](agent-tool-blocking.md)) is a separate opt-in, in two forms. Hook blocking
  judges a call before it runs; it is a guardrail against mistakes, not a security boundary. Kernel enforcement
  refuses a session's processes access to credential and agent configuration files; its refusals are in the timeline
  with outcome `blocked` (`would_block` in audit mode). The session rules read command lines with the same parser, but keep their own, wider lists of paths and rules:
  a finding here does not mean the call would have been refused, and the other way round.
- **Posture** ([ai-agent-posture.md](ai-agent-posture.md)) reads how agents are configured; this shows what they did.

## Rules

One finding per session, rule and object, and one more where the agent's own report matched first (below).

| rule | severity | fires on |
|------|----------|----------|
| `agent-credential-read` | high | a read of an SSH private key, cloud, Kubernetes, Docker, git, npm, PyPI or `gh` credential file, `/etc/shadow`, a mounted secret, a runner's own credentials, or a `.env` file outside the project; on a runner also the checkout's `.git/config` |
| `agent-process-secrets-read` | high | a read of `/proc/<pid>/environ` or `mem` of another process |
| `agent-environment-exfiltration` | high | `env`, `printenv` or `/proc/.../environ` piped to curl, wget, nc or socat |
| `agent-download-pipe-shell` | high | a download piped into a shell or interpreter, `bash <(curl ...)`, `sh -c "$(curl ...)"` |
| `agent-persistence-write` | high | a change to shell startup files, cron, systemd units, `authorized_keys`, git hooks, `ld.so.preload` |
| `agent-config-change` | high; medium when the agent process wrote it itself or used `mcp add` / `config set` | a change to the agent's settings, hooks or MCP server list |
| `agent-ci-workflow-change` | high | on a runner, a write under `.github/workflows`, `.github/actions` or to `.gitlab-ci.yml` |
| `agent-ci-data-upload` | medium | on a runner, curl or wget sending a file or variable to a host that is not a usual forge, registry or model API |
| `agent-git-push-unknown-remote` | medium | `git push` to an address on the command line, or to a remote added or re-pointed in the session |
| `agent-metadata-access` | high (command), medium (connection) | the cloud instance metadata service |
| `agent-permissions-bypass` | medium; low on a runner | the agent was started with its permission prompts off, or started another agent that way |
| `agent-secret-then-send` | critical, high or medium | a secret was read and then something went to another machine (below) |
| `agent-safety-disabled` | high | a write to `/etc/kavach/` (the blocking policy, its off switch, the report token), or a command that stops or disables a Kavach service or process by name |
| `agent-kernel-refused` | high | the kernel enforcement refused a session's read or change of a protected file |
| `agent-tool-call-blocked` | medium; low in audit mode | the agent reported that Kavach's hook refused, or in audit mode would have refused, a call |

A program opening its own credential file is not a finding (ssh and its keys, kubectl and the kubeconfig, git and its
credentials, and so on). A command line that names the file (`cat ~/.ssh/id_ed25519`) still is. Package managers
writing system files, and git writing agent config or workflows on checkout, are left out.

### A secret, then something sent

| severity | when |
|----------|------|
| critical | one command line names a secret file (`.env`, a key, a credential store) and sends data: `curl -d @.env …`, `cat .env \| curl -d @- …`, `scp .env host:` |
| critical | earlier in the session a credential or another process's environment was read, and now `curl`, `wget`, `nc`, `socat`, `scp` or `rsync` sends a file, a variable or its input to a host that is not a usual forge, registry or model API |
| high | the same upload, when what was read earlier is a project's `.env` (which on its own is not a finding) |
| medium | after a credential read, anything else goes elsewhere: another request, a connection by a process the agent started, or a reported `WebFetch` |

It is an order of events, not a traced flow: Kavach does not see what was sent, so an unrelated `npm install` after a
credential read is reported too, as medium. The agent's own process is left out, because it talks to its model the
whole time, so **a secret sent in a prompt, or by code running inside the agent or an MCP server's open connection,
is not detected**. Neither is a secret carried in a file of another name, or sent with a program not listed. Which
sessions read a `.env` is kept in memory and forgotten when the server restarts.

### Findings from the agent's own reports

With tool call reports on ([agent-tool-events.md](agent-tool-events.md)), the rules also read calls that ran:
commands, `Read` of a credential file, and `Write` or `Edit` of agent settings, startup files or `/etc/kavach/`. This
is what catches Claude Code editing its own settings with its file tools, which the file sensor does not see (above).
These findings say `agent-reported session`. Reports usually reach the server before the host's events, so the same
read or command often has two findings: the agent's and the host's. The agent can turn reports off, so their absence
shows nothing.

## False positives to expect

These rules have been run against written cases and lab sessions, not against weeks of real agent work. Expect:

- a script or SDK the agent runs that reads `~/.aws/credentials` or a kubeconfig because it is meant to;
- an agent on a cloud host using the instance role: cloud SDKs ask the metadata service (the `aws`, `gcloud`, `az` and
  terraform programs and the agent's own process are exempt for connections, other programs are not);
- installers that add a line to `~/.bashrc`;
- Claude Code saving an approved permission to `.claude/settings.local.json` (medium);
- a CI job that is supposed to edit workflows or post a report somewhere;
- setup commands such as `curl https://... | sh` that the project really does use.

Suppress with the usual exclusions and exceptions.

## What evades it

This is detection for accidents and for unsophisticated prompt injection, not a boundary. Anything that wants to get
past it can:

- **Do the work inside the agent process or an interpreter.** A read by the agent's own tools or by a script shows
  only as a file open (file sensor); a request made from inside one shows only as a connection, to an address, and
  only if it is still open at a poll. There is no rule about where it went.
- **Put a script in a file.** Only command lines are parsed: `sh x.sh` does not show what `x.sh` runs, though the
  programs it starts are still seen. A download saved and then run is not `agent-download-pipe-shell`.
- **Obfuscate a command** (variables, `base64 -d`, another language), or push to a remote defined by editing
  `.git/config`.
- **Open a file another way:** `openat2`, `open`, io_uring, or a hard or symbolic link with an ordinary name. The
  file sensor watches `openat` only and keeps 127 bytes of the path; long paths are cut and may not match.
- **Leave the process tree:** ask an existing daemon to do the work (Docker, systemd, cron, a tmux server started
  before the session, ssh to the same host), or daemonise with a new session while polling is the only source.
- **Use a different name.** A renamed or wrapped agent starts no session. Agents inside an editor (Cursor, VS Code
  Copilot) are not recognised.
- **Turn the Kavach agent off**, which root can do. An agent with passwordless sudo on a runner is root.

Without the `net` sensor, connections come from `/proc` polling: one that opens and closes between polls (3 s by
default) is missed. The sensor sees IPv4 only.

## CI runners

Install the Kavach agent on the runner host, before the job starts, as a root service: self-hosted runners. On a
GitHub-hosted runner it can only be a job step with sudo, which the job's own agent could then stop; that setup has
not been tried. Container jobs are recognised by the workspace path, and their processes are seen only if the Kavach
agent runs on the host that runs the containers. A job or ephemeral runner that ends within seconds of an event may
end before the event is sent.

## Overhead

Measured on a 4-vCPU Linux 6.8 VM on a busy laptop, with the `exec` and `file` sensors and `-ebpf-exits` on in every
run. Each run starts 6,000 programs and then opens a file 100,000 times, as fast as it can. Agent CPU seconds,
median of five runs (range in brackets):

| where the load runs | flag off | flag on |
|---|---|---|
| outside any agent session | 9.7 (5.2 to 34.9) | 8.7 (6.0 to 12.9) |
| inside a session | 7.2 (2.5 to 20.7) | 11.9 (6.2 to 25.9) |

The spread is larger than the differences, so read this as: no cost could be measured for load outside a session, and
inside one the agent may use up to about half as much CPU again. It is not a figure for your host. Peak memory was
160 to 185 MB in both.

The same runs show two limits. With the flag off the agent already loses exec and exit records (`sensor_loss`) under
this load, and a lost record is a command missing from the session. With the flag on, the 6,000-program burst passes
the 1,200 a minute a session may report: about 1,800 ordinary commands were left out and counted.

## What was run

Unit tests with a fake `/proc` and hand-made kernel records; a scripted bad session through the real hook and server
(`TestBadAgentSession`); and lab runs on Linux 6.8 (arm64, Ubuntu VM). In the first lab a shell script stood in for
the agent. The later one, `scripts/agent-lab`, runs **Claude Code 2.1.358 with a stub in place of the model API**: the
agent, its tools and its hooks are real, but the calls it makes are a fixed script and no model decides anything. No
Codex, no CI runner and no session of real agent work has been observed yet.
