# AI coding agent posture

Which AI coding agents a Linux host or CI runner has, what their configuration lets them do without asking, and when
that configuration changes. Observation only: nothing is edited, blocked or executed, and no MCP server is contacted.

It complements the `ai_agent` signal (`-report-ai-agents`, [telemetry-types.md](telemetry-types.md)), which says that
such a process is running. This says what it is configured to do.

## On a host

```sh
kavach -mode agent -report-ai-posture ...
```

| Flag | Default | |
|---|---|---|
| `-report-ai-posture` | off | collect and send |
| `-ai-posture-interval` | `5m` | how often to look (at least `1m`); sent when something changed, and hourly |
| `-ai-posture-projects` | none | project directories to include, comma-separated |
| `-ai-posture-root` | `/` | where the host filesystem is mounted, when the agent runs in a container |

Upgrade the server first. Run the agent as root to see every user. The Helm chart does not set these flags and does
not mount home directories; this has not been tried as a DaemonSet.

The agent looks at the home directories of root, of accounts with uid 500 or higher and under `/home`; at the project
directories named in `~/.claude.json` and `~/.codex/config.toml`, the working directory of each running coding agent,
and those you list. It does not walk the filesystem, so a repository that no agent has been used in is not seen.

## In CI

`kavachctl ai-posture scan` reads the checkout and needs no server:

```sh
kavachctl ai-posture scan --fail-on high
kavachctl ai-posture scan --baseline main-snapshot.json      # what differs from an earlier --out
kavachctl ai-posture scan --discover --submit --host ci-myrepo   # the whole runner, and send it
```

`--submit` needs `KAVACH_URL` and `KAVACH_TOKEN`. Prefer the credential enrolled for the `--host` name over an
administrator token: a job that runs untrusted code should not hold one. Give ephemeral runners a fixed `--host`, or every run is a
new host with no baseline. Run the scan before the agent step: what is in a pull request's checkout is whatever its
author put there.

## What is read

| Agent | Files (user, project, machine-wide) |
|---|---|
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude.json`, `.mcp.json`, `/etc/claude-code/managed-settings.json` and `managed-mcp.json` |
| Codex | `.codex/config.toml`, `.codex/hooks.json`, `~/.codex/*.config.toml`, `/etc/codex/` |
| Gemini CLI | `.gemini/settings.json`, `/etc/gemini-cli/` |
| Cursor | `.cursor/mcp.json`, `.cursor/hooks.json`, `.cursor/cli.json`, `~/.cursor/cli-config.json` |
| OpenCode | `opencode.json(c)`, `.opencode/opencode.json`, `~/.config/opencode/`, `/etc/opencode/` (v1 and v2 keys) |
| VS Code | `.vscode/mcp.json` |

Aider, goose and cursor-agent are reported as installed or running; their configuration is not read. Formats follow
each project's documentation as of December 2026. Cursor's command-line permission files are the least certain: its
documentation pages for them were no longer available, so the `permissions.allow` shape was taken from a summary of
them.

Not covered: plugins and their hooks, skills and subagent definitions, managed settings delivered by a server or MDM,
`CLAUDE_CONFIG_DIR`, `CODEX_HOME` and other relocations by environment variable, and Gemini CLI or Codex extensions.
Each file is judged on its own: the precedence between files is not computed, so a risky value that another file
overrides is still reported.

## Running agents and MCP servers

Each snapshot also lists the running coding agents and MCP servers (classified by name shape, as for `-report-ai-agents`,
so an MCP server started as `node ./server.js` is not recognised): pid, parent pid and parent program, user, program
path and SHA-256 (the interpreter's, for a script), working directory, package and whether it is pinned, and origin
(`deleted`, `temp-dir`, `git-url`). An MCP server's command line is sent masked, with the user and query of URLs removed;
masking is by pattern and can miss a secret passed as an argument. A coding agent's command line is reduced to the
program and its flag names, because the rest can be a prompt. Processes are seen only on the interval.

## Changed definitions (rug pull signal)

A configured server whose command, package version, address or approval changes raises `aip-mcp-server-changed`
besides `aip-config-changed`. Each configuration file's SHA-256 is kept too, so an edit outside the settings that are
read is still a change. `~/.claude.json` is not hashed (it also holds history and changes constantly).

**Tool descriptions are not observed.** They exist only in what a running MCP server answers, and Kavach does not
start or call servers. A server that changes its tools behind an unchanged definition, or an unpinned package that
publishes a new version, is not detected; `aip-mcp-unpinned` marks where that can happen.

## What leaves the machine

* Names of MCP servers, the program and package each runs, whether it is pinned, the scheme and host of a URL (never
  its user, path or query), and the **names** of environment variables and headers.
* For a hook: event, matcher, type, the program, URL origins and the kind of risk. Not the command line. Prompts of
  prompt and agent hooks are not read into the snapshot.
* Permission mode, sandbox setting, the number of rules, and only those allow rules that cover a whole tool.
* For running processes, what is listed above.
* A SHA-256 of each configuration file.
* Digests of the masked values, so that a change anywhere in those settings is visible.

File contents, arguments, values of variables and headers, history and prompts are not sent. Strings are masked
([secret-masking.md](secret-masking.md)) by the sender and again by the server. Names and paths are still whatever
the file's author wrote: treat them as untrusted.

The collector often runs as root over directories users control. It opens only regular files of at most 1 MiB
(32 MiB for `~/.claude.json`), follows a link only to a file that the link directory's owner owns or that everyone
may read, and never out of a project directory. What it could not read is reported as `aip-config-unread`. A snapshot
too large for the server loses its largest files and says so (`truncated`).

## Findings

| Rule | Severity | Meaning |
|---|---|---|
| `aip-permission-bypass` | high (medium in a Claude Code project file) | no permission prompts (`bypassPermissions`; Codex `never` with `danger-full-access`) |
| `aip-process-bypass-flag` | high | an agent is running with `--dangerously-skip-permissions`, `--yolo` or the like |
| `aip-approval-disabled` | low to medium | some confirmation is switched off |
| `aip-sandbox-disabled` | medium | Codex `sandbox_mode = "danger-full-access"` |
| `aip-broad-allow` | medium | a whole tool is allowed, such as `Bash(*)` |
| `aip-project-mcp-auto-approve` | medium | `enableAllProjectMcpServers` |
| `aip-mcp-unpinned` | medium | a package or image fetched at whatever version is current |
| `aip-mcp-remote` / `aip-mcp-plaintext` | low / high | remote server / remote server without TLS |
| `aip-mcp-download-run`, `aip-mcp-writable-path` | high, medium | how the server is started |
| `aip-mcp-auto-accept` | medium | its tool calls run without confirmation |
| `aip-inline-secret` | medium | a secret is written in the file instead of referenced |
| `aip-hook-download-run`, `aip-hook-network`, `aip-hook-writable-path` | high, medium, medium | what a hook runs |
| `aip-config-world-writable` | high | anyone can change the file |
| `aip-config-unread` | low | the file could not be assessed |
| `aip-process-origin` | medium | a process run from a deleted file, a temporary directory or a git URL |
| `aip-mcp-server-changed` | medium | a server's definition changed |
| `aip-config-added`, `-changed`, `-removed` | medium, medium, low | differs from the host's previous snapshot |

The command checks are pattern matching on the configured command. They miss a script that downloads something
itself, and a change to a script that a hook calls is not seen, only a change to the configuration.

Findings carry the tags `ai-agents` and `ai-posture` and go through exceptions, exclusions and SIEM export like any
other. An unchanged risk is raised once.

## API

* `POST /v1/ai-posture`: one snapshot; host credential or administrator.
* `GET /v1/ai-posture`: hosts with risk counts, and recent changes. `?host=NAME` returns that host's snapshot, risks
  and changes. Also `kavachctl ai-posture list [--host NAME]`.
* `GET /v1/ai-posture/export`: every host's snapshot, risks and the change log as one JSON file. Also
  `kavachctl ai-posture export`.
* Read-only MCP tools `kavach_ai_posture` and `kavach_ai_posture_export` ([mcp-integration.md](mcp-integration.md)).
* Console: the **AI agents** page (under Browse) lists hosts, risks, processes, servers, hooks and changes.

The server keeps the latest snapshot of up to 1000 hosts and the last 500 changes.
