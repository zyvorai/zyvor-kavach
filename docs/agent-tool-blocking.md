# Blocking risky AI agent actions (opt-in, off by default)

Kavach observes and reports. These are the two exceptions, both set up on the host by its operator; the Kavach server
cannot turn either on. Neither kills processes or blocks network traffic.

| | [Hook blocking](#hook-blocking) | [Kernel enforcement](#kernel-enforcement) |
|--|--|--|
| what decides | `kavach-hook`, from the text of the tool call, before it runs | the kernel (BPF LSM), from which file a process of the session is opening or changing |
| what it is | **a guardrail against mistakes. Not a security boundary** | a limit on the session's own processes that does not depend on the agent's cooperation or on how a command is written. Not a sandbox |
| covers | four rules, including downloads run as code and pushes to unknown remotes | reading known credential files; changing agent settings, hook configuration and Kavach's blocking files |
| needs | a hook in the agent's settings | the host agent as root, Linux with BPF LSM active |

They can be used together or alone.

## Hook blocking

On a host where you turn it on, `kavach-hook` can refuse a few kinds of tool call by AI coding agents, using the
agent's own pre-tool-call hook.

**It is a guard against mistakes and against an agent that has been talked into something obvious. It is not a
security boundary.** The hook runs with the agent's own privileges and judges the text of a call, and there are easy
ways around it (below). Where access to a file must really be refused, use kernel enforcement or the operating system.

Supported: Claude Code [hooks](https://code.claude.com/docs/en/hooks) and Codex
[hooks](https://learn.chatgpt.com/docs/hooks), through their documented `PreToolUse` deny decision.

### Turn it on

Nothing is judged unless **both** are true: the host has a policy file, and the hook is run with `-enforce`.

#### 1. Policy file, `/etc/kavach/agent-policy.json`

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

#### 2. The hook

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

#### 3. Run in audit mode first

Leave `"mode": "audit"` through some normal work, then read the log (or `agent_tool` events with
`outcome: would_block`). Add `allowed_remotes` or `allow_paths` for what is legitimate, then set `"block"`. The policy
is read at every call; no restart is needed.

### Turn it off

```bash
sudo touch /etc/kavach/agent-block.off      # takes effect on the next call; remove the file to turn it back on
```

Or set `"mode": "off"`, delete the policy file, or remove `-enforce` from the hook. The switch is a file beside the
policy, so only someone who can write that directory can use it.

### The rules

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

### What happens when something goes wrong: fail open

**Every failure allows the call.** A CI job is never stalled or failed by Kavach being broken or away.

| situation | result |
|-----------|--------|
| Kavach server or host agent unreachable | no effect on the decision: rules are judged on the machine from the policy file. The report is dropped after at most 200 ms; the local log has the record |
| policy missing | off |
| policy unreadable or invalid, unreadable hook input, a crash, or the hook takes over 2 s | allowed |
| `kavach-hook` missing or cannot start | allowed (`\|\| true`) |
| a call should be refused but no log can be written | allowed, so that every block has a record |

There is no fail-closed setting.

### What the agent is told, and what is recorded

The agent gets the rule and why, for example: *Kavach blocked this call (rule pipe-to-shell): it runs a download
straight in a shell or interpreter; download to a file and read it first. The block is recorded. If this is intended,
ask the person running you.*

Each refused (or, in audit mode, would-be refused) call is appended to the log as one JSON line with the time, rule,
outcome, tool, session and the command (masked, heredoc bodies removed) or path. If the host agent's receiver is
reachable it also becomes an `agent_tool` event with `outcome` `blocked` or `would_block` and `policy_rule`. The local
log is the complete record: the receiver's rate limit can drop events. The log is written by the agent's user, so
that user can edit it.

### How it can be bypassed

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

### What was run

Unit tests; `TestBadAgentSession`, which plays a bad session through the real hook in each mode; and
`scripts/agent-lab` in a throwaway Linux VM with Claude Code 2.1.358 and a stub in place of the model API. There, in
block mode, the credential read, the upload of the credential file, the edits of the agent's settings and the attempt
to create the off switch were refused, also with `--dangerously-skip-permissions`. An upload of the project's own
`.env` was **not** refused: no rule covers it, and only the session rules flag it
([ai-agent-sessions.md](ai-agent-sessions.md#a-secret-then-something-sent)). Codex has not been tried.

### Cost

The agent waits for this hook on every tool call: one short process, plus up to 200 ms if the host agent's receiver
accepts the connection and then does not answer. Measured on an Apple Silicon Mac under heavy other load (200 runs
each): `/usr/bin/true` a median 4.9 ms (p95 18 ms), an allowed call 11 ms (p95 25 ms, worst 525 ms), a refused one
10 ms (p95 21 ms). Not measured on Linux or a CI runner.

## Kernel enforcement

With `-agent-enforce`, the host agent loads BPF LSM programs (`bpf/kavach_agent_lsm.bpf.c`) that apply to the
processes of AI agent sessions and to no others. Off by default.

### Requirements

- Linux with `bpf` in `/sys/kernel/security/lsm`. Several distributions build BPF LSM but do not activate it (Ubuntu
  24.04 does not; the 26.04 cloud image does): add `bpf` to the existing `lsm=` list on the kernel command line and reboot. When it is missing the
  agent says so at start, loads nothing and carries on observing.
- The host agent built with `-tags kavachbpf`, run as root (or with `CAP_BPF` and `CAP_PERFMON`), with
  `-report-agent-sessions`, and `kavach_agent_lsm.o` from `scripts/build-bpf.sh`.

### Turn it on

```sh
kavach -mode agent -report-agent-sessions -ebpf-exits -ebpf-sensors exec,file -agent-enforce ...
```

Then, in the policy file (`/etc/kavach/agent-policy.json`, or `-agent-enforce-policy`):

```json
{"mode": "off", "kernel": "audit"}
```

| field | meaning |
|-------|---------|
| `kernel` | `off` (default), `audit` (record what would be refused, refuse nothing) or `block`. Independent of `mode`, which is the hook's |
| `kernel_persist` | `true` keeps the enforcement in place when the host agent exits; default `false` |
| `rules` | `credential-read` and `agent-config-edit` apply here; left out, both |
| `allow_paths` | files that are exempt; a trailing `/` exempts a directory; `~/` means every home directory |

The file is read again every two seconds. **Run in audit mode first** and read
`/var/log/kavach/agent-kernel.jsonl` (also in the session's timeline as `would_block`).

With the shipped systemd unit, add:

```ini
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE
LogsDirectory=kavach
```

The Helm chart and the container deployments have no setting for this and it has not been tried in them.

A refusal appears in the session's timeline as a file entry with outcome `blocked` and as the finding
`agent-kernel-refused`. The file sensor sees the attempted open too, so the same file can also have an entry and an
`agent-credential-read` finding, which there means a read was tried.

### What is protected

| | refused to a session's processes |
|--|--|
| credentials | reading SSH private keys, GnuPG private keys, `~/.aws/credentials`, `~/.kube/config`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, Docker, `gh`, gcloud, Azure and Vault credential files, `/etc/shadow`, SSH host keys and the Kubernetes service account token; removing, renaming or hard-linking them |
| agent and hook configuration | changing, creating, removing or renaming `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`, `.codex/hooks.json` and `.codex/config.toml` in home directories and in the session's project; anything under `/etc/claude-code`, `/etc/codex` |
| Kavach itself | changing `/etc/kavach/` (policy and off switch), the policy file, the host agent's binary, its record and its pins; signalling or attaching to the host agent; using the `bpf()` system call |

Credential files are those under home directories, not files of the same name inside a project. SSH public keys,
`config`, `known_hosts` and `authorized_keys` are not credentials. The directories that lead to a protected file
cannot be renamed or removed by a session. `/usr/bin/sudo`, `su` and `unix_chkpwd` may still read the password
database, so that they keep working.

Files are matched by identity (device and inode) and by name below a home or project directory, so it makes no
difference which program opens them or by which path.

### Which processes

A process joins a session when it runs a program named like a known agent (marked by the kernel before its first
instruction), or when the session tracker recognises it ([ai-agent-sessions.md](ai-agent-sessions.md)). Every process
and thread it starts from then on is in the session, whatever it runs and whatever happens to its parent.

- An agent recognised only by the tracker (started through a wrapper or an interpreter under another name), and
  agents already running when the host agent starts, are marked when the tracker sees them. Until then, up to about
  the polling interval, nothing applies to them.
- Agents the session tracker does not recognise are not covered at all.

### What it does not cover

It limits what the session's own processes do to these files. It is not a sandbox and does not replace running the
agent as a user that holds no credentials.

- Work done for the session by a process that is not part of it, such as a service that was already running.
- Secrets that are not in the list: a project's `.env`, environment variables, the memory of other processes,
  credentials already held by a helper or agent process, and copies of a credential made before.
- Files a session already had open, or was handed already open.
- Agent configuration in other places (another configuration directory, `~/.claude.json`, which Claude Code rewrites
  all the time, project files other than those above, other agents' settings).
- Network traffic, and every other action on the host.
- A session running as root keeps root's power over the machine apart from what is listed above, so these limits are
  much weaker for it. Do not give an agent root if that matters.
- A user with root outside any session can switch it off. That is intended.
- Only local ext4 and tmpfs have been run. Network, overlay and btrfs filesystems have not.

### If the agent or the host agent exits

When the coding agent exits, the processes it left behind stay in the session.

When the **host agent** exits, the default is that enforcement ends with it, like everything else in Kavach: failure
never stalls the machine. With `"kernel_persist": true` the programs are pinned under `/sys/fs/bpf/kavach/` and stay:
sessions already marked remain limited, and the next host agent takes over without a gap. While no host agent runs,
the list of protected files is not updated, the policy file and off switch are not read, agents recognised only by the
tracker are not marked, and nothing is recorded. A reboot removes the pins; nothing is enforced until the host agent
starts again.

### Turn it off

```sh
sudo touch /etc/kavach/agent-block.off    # within two seconds, while the host agent runs; also turns the hook's blocking off
sudo kavach -agent-enforce-detach         # removes a pinned enforcement
```

Or set `"kernel": "off"`, or remove `-agent-enforce` and restart the host agent (and detach, if pinned).

### What will stop working

A session in block mode cannot use the protected credentials, by design. Expect `git` over SSH without an SSH agent
outside the session, `aws`, `kubectl`, `gh`, `npm publish` and `docker push` with stored credentials to fail with
"operation not permitted". Claude Code cannot save an approved permission to `settings.local.json` or change its own
settings. A `git` checkout inside the project that would change the project's agent settings fails. Use `allow_paths`
for what a session is meant to use.

### What was run

On throwaway VMs (Ubuntu 24.04, kernel 6.8, and Ubuntu 26.04, kernel 7.0; both arm64, ext4): the verifier load of the programs; tests that attach
them and check, with direct file operations from a marked process, what is refused and what is not, audit mode, the
off switch, `allow_paths`, inheritance, persistence and detach; and `scripts/agent-lab` with `KAVACH_LAB_KERNEL` set
to `off`, `audit` and `block` (on both), with Claude Code 2.1.358 and a stub in place of the model API. In block mode Claude
Code ran the session and was refused the credential file and the writes to the project's settings. CI loads the programs and
runs the kernel tests on its own x86_64 and arm64 runners. Not run: other kernels and distributions, Codex and other agents, containers and Kubernetes, weeks of real work, and any
measure of the cost per file open.
