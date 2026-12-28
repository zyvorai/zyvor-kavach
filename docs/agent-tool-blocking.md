# Refusing risky AI agent tool calls (opt-in, off by default)

Kavach observes and reports. This is the one exception: on a host where you turn it on, `kavach-hook` can refuse a
few kinds of tool call by AI coding agents, using the agent's own pre-tool-call hook. It does not kill processes,
block network traffic or change anything on the host, and the Kavach server cannot turn it on.

**It is a guard against mistakes and against an agent that has been talked into something obvious. It is not a
security boundary.** The hook runs with the agent's own privileges, and there are easy ways around it (below).

Supported: Claude Code [hooks](https://code.claude.com/docs/en/hooks) and Codex
[hooks](https://learn.chatgpt.com/docs/hooks), through their documented `PreToolUse` deny decision.

## Turn it on

Nothing is judged unless **both** are true: the host has a policy file, and the hook is run with `-enforce`.

### 1. Policy file, `/etc/kavach/agent-policy.json`

Make it owned by root and readable by the agent's user (`0644` in a `0755` directory), so the agent cannot edit it.

```json
{
  "mode": "audit",
  "allowed_remotes": ["github.com/yourorg"],
  "allow_paths": [],
  "rules": ["credential-read", "pipe-to-shell", "agent-config-edit", "unknown-remote-push"],
  "log": "/var/log/kavach/agent-blocks.jsonl"
}
```

| field | meaning |
|-------|---------|
| `mode` | `off`, `audit` (record what would be refused, allow everything) or `block` |
| `rules` | which rules apply; left out, all four |
| `allowed_remotes` | host or host/path prefixes a push may go to; see the rule |
| `allow_paths` | credential or configuration files that are exempt; a trailing `/` exempts a directory |
| `log` | the local record; default `/var/log/kavach/agent-blocks.jsonl`, and if it cannot be written, `~/.kavach/agent-blocks.jsonl` |

Check it with `kavach-hook -check-policy`. A policy with a mistake in it (bad JSON, unknown field, mode or rule)
allows everything, and this command is how you find out.

### 2. The hook

Replace the asynchronous `PreToolUse` entry from [agent-tool-events.md](agent-tool-events.md) with a **synchronous**
one (no `"async"`; an asynchronous hook's decision is ignored by the agent):

```json
{
  "hooks": {
    "PreToolUse": [{"hooks": [{"type": "command", "command": "kavach-hook -enforce || true", "timeout": 5}]}]
  }
}
```

For Codex, the same in `hooks.json` with `-source codex`, then trust it with `/hooks`. Keep `|| true`: the deny is a
JSON reply with exit status 0, so it still works, and a hook that fails to start never blocks.

The other hook entries stay asynchronous and without `-enforce`.

### 3. Run in audit mode first

Leave `"mode": "audit"` through some normal work, then read the log (or `agent_tool` events with
`outcome: would_block`). Add `allowed_remotes` or `allow_paths` for what is legitimate, then set `"block"`. The policy
is read at every call; no restart is needed.

## Turn it off

```bash
sudo touch /etc/kavach/agent-block.off      # takes effect on the next call; remove the file to turn it back on
```

Or set `"mode": "off"`, delete the policy file, or remove `-enforce` from the hook. The switch is a file beside the
policy, so only someone who can write that directory can use it.

## The rules

They are written to be wrong rarely, at the cost of missing things.

| rule | refuses | does not refuse |
|------|---------|-----------------|
| `credential-read` | reading or copying a known credential store outside the project: SSH private keys, `~/.aws/credentials`, `~/.kube/config`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, Docker, `gh`, gcloud, Azure, Vault and GnuPG key files, `/etc/shadow`, SSH host keys, the Kubernetes service account token. By the `Read` and `Grep` tools, or `cat`, `cp`, `tar`, `curl -F …=@…`, `<` and similar in a shell command | `ssh -i key`, `chmod` on a key, `ls`, public keys, `known_hosts`, files inside the project |
| `pipe-to-shell` | `curl … \| sh` and the like, `bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(wget …)"`, a download piped into a bare `python`, `perl`, `ruby` or `node` | downloading to a file, piping into a program that only reads it |
| `agent-config-edit` | writing, moving or removing `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`, `.claude.json`, `.codex/hooks.json`, `.codex/config.toml`, anything under `/etc/claude-code`, `/etc/codex` or `/etc/kavach`, and the policy file | reading them |
| `unknown-remote-push` | `git push` to a location that is not known (below) | pushes to a local directory, `--dry-run` |

A project that is a home directory or `/` exempts nothing from `credential-read`. The project is
`CLAUDE_PROJECT_DIR`, or the call's working directory.

**Known remotes.** With `allowed_remotes`, a push must go to one of them, matched on whole path segments. Without it,
a push must go where the repository's `origin` or `upstream` points *before the command runs*; if neither exists,
nothing is known and the push is allowed. Without the list, an agent that first changes `origin` in one call can push
in the next, so **set `allowed_remotes`**.

## What happens when something goes wrong: fail open

**Every failure allows the call.** A CI job is never stalled or failed by Kavach being broken or away.

| situation | result |
|-----------|--------|
| Kavach server or host agent unreachable | no effect on the decision: rules are judged on the machine from the policy file. The report is dropped after at most 200 ms; the local log has the record |
| policy missing | off |
| policy unreadable or invalid, unreadable hook input, a crash, or the hook takes over 2 s | allowed |
| `kavach-hook` missing or cannot start | allowed (`\|\| true`) |
| a call should be refused but no log can be written | allowed, so that every block has a record |

There is no fail-closed setting.

## What the agent is told, and what is recorded

The agent gets the rule and why, for example: *Kavach blocked this call (rule pipe-to-shell): it runs a download
straight in a shell or interpreter; download to a file and read it first. The block is recorded. If this is intended,
ask the person running you.*

Each refused (or, in audit mode, would-be refused) call is appended to the log as one JSON line with the time, rule,
outcome, tool, session and the command (masked, heredoc bodies removed) or path. If the host agent's receiver is
reachable it also becomes an `agent_tool` event with `outcome` `blocked` or `would_block` and `policy_rule`. The local
log is the complete record: the receiver's rate limit can drop events. The log is written by the agent's user, so
that user can edit it.

## How it can be bypassed

The agent can get around this, deliberately or by accident:

- **Spell it differently.** The command line is read by a small parser, not a shell. It does not follow variables
  other than `HOME`, aliases, functions, globs in directory names, encodings (`base64 -d | sh`), here-documents fed to
  a shell, `python -c`, `find -exec`, `xargs`, or commands built at run time.
- **Put it in a file.** Writing a script and running it shows the hook only the script's name.
- **Use another tool.** Only shell, file and patch tools are judged. MCP tools, other agents' tools, Codex
  `write_stdin` and hosted tools are not.
- **Turn it off.** A process with the agent's privileges can change the hook settings in a way the rule does not
  recognise, or with `sudo` (common on CI runners) write `/etc/kavach` and create the off switch.
- **Run without hooks.** A user or a setting that disables hooks, another configuration directory, or another agent.

For enforcement that does not depend on the agent's cooperation, use the operating system and the network:
a separate user without the credentials, a sandbox, egress rules, and branch protection on the git server. Claude
Code's own permission rules and managed settings (`allowManagedHooksOnly`) make the hook harder to remove.

## What was run

Unit tests; `TestBadAgentSession`, which plays a bad session through the real hook in each mode; and
`scripts/agent-lab` in a throwaway Linux VM with Claude Code 2.1.358 and a stub in place of the model API. There, in
block mode, the credential read, the upload of the credential file, the edits of the agent's settings and the attempt
to create the off switch were refused, also with `--dangerously-skip-permissions`. An upload of the project's own
`.env` was **not** refused: no rule covers it, and only the session rules flag it
([ai-agent-sessions.md](ai-agent-sessions.md#a-secret-then-something-sent)). Codex has not been tried.

## Cost

The agent waits for this hook on every tool call: one short process, plus up to 200 ms if the host agent's receiver
accepts the connection and then does not answer. Measured on an Apple Silicon Mac under heavy other load (200 runs
each): `/usr/bin/true` a median 4.9 ms (p95 18 ms), an allowed call 11 ms (p95 25 ms, worst 525 ms), a refused one
10 ms (p95 21 ms). Not measured on Linux or a CI runner.
