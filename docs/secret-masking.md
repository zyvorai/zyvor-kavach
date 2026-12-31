# Masking tokens and passwords in command lines

Programs are often given secrets as arguments, for example `kubectl --token=<service account JWT>`. Kavach reads command lines, so without care it would keep those secrets and show them to anyone who can read findings. Kavach replaces the secrets it recognises with `REDACTED`. It is always on and has no setting.

This is separate from the optional export redaction under data governance (`kavachctl governance redaction`), which also hides email and IP addresses in exports and reports.

**It is pattern matching and it will miss some secrets.** Treat findings, ledgers and exports as sensitive, restrict who can read them, and rotate any credential that has been on a command line: every local user can read it from `/proc` anyway.

## What is masked

- Flags whose name ends in `token`, `password`, `passwd`, `pass`, `passphrase`, `secret`, `api-key` and the like, followed by `=` or a space: `--token=…`, `--client-secret …`.
- `Authorization`, `X-Api-Key`, `X-Auth-Token`, `Private-Token` and `X-Vault-Token` header values, and `Bearer …`.
- The value of a session or token cookie in a `Cookie:` header or `curl --cookie`, and a password echoed into `sudo -S` or `--password-stdin`.
- The password in `scheme://user:password@host`, and `access_token=` and similar in a query string.
- Short flags, only for these programs: `-p<password>` for mysql and mariadb tools; `-p` for mongo tools and `sshpass`; `redis-cli -a`; `docker`, `podman`, `nerdctl`, `helm`, `az`, `oc` `login -p`; `curl -u user:password`; `openssl -k`.
- Assignments such as `GITHUB_TOKEN=…`, `PGPASSWORD=…`, `DB_PASS=…`, `password=…`, and `"password": "…"` in a JSON argument.
- On their own: JSON Web Tokens, AWS access key ids, and keys with a known prefix (GitHub, GitLab, Slack, Stripe, Google, npm, PyPI, Vault, DigitalOcean, SendGrid, `sk-`, and Kavach's own personal tokens, `kvt_`).

Only the secret is replaced. Flag names stay, and a token keeps its shape (`eyJ__REDACTED__.__REDACTED__.__REDACTED__`, `AKIAREDACTEDREDACTED`, `ghp_REDACTED`), so rules such as "kubectl with an inline token" still match.

Not masked, on purpose: a path to a file that holds the secret (`--token=/var/run/secrets/…`), a reference (`$TOKEN`, `$(cat …)`), and a quoted value that reads as a script, so that a command cannot hide from the rules by putting itself where a password goes.

## What it misses

Among others: a secret given as a plain argument with no name (`vault login s3cr3t`), an unknown flag (`-k`, `--auth`, `--key`), the rest of an unquoted password that contains spaces (the kernel's argument boundaries are lost when arguments are joined), a password that looks like a path under `/etc`, `/var`, `/home` and similar, encoded or concatenated secrets, private key blocks, and secrets in file paths or DNS names.

## Where it happens

- **Agent:** the command line is masked as it is read from `/proc` or the exec sensor, before it is cut to length, written to the outbox or signal spool, or sent. Events an older agent left in the queue are masked when they are sent.
- **Server:** everything received is masked again, so older agents are covered: process events, telemetry, inventory, offline VM reports, imported evidence, ransomware log records and findings from every source. Rules run on what arrived; the masked copy is stored, served and forwarded (API, console, exports, SIEM webhook and syslog, alerts).
- **Records stored before this version** are masked when the server reads them.

## What stays unmasked

- **Files and database rows written before the upgrade are not rewritten.** The old `findings.jsonl`, `.events` and `.events.telemetry` ledgers (or their Postgres rows), exception, rule lifecycle and scheduled detection state, saved inventory and backups still hold what they held. Ledger retention removes old event lines in time; findings are not trimmed. To remove secrets now, delete or edit those records yourself, and rotate the credentials.
- **Copies that already left:** anything sent to a SIEM, webhook or export before the upgrade, and reports already rendered.
- **Agents not yet upgraded** keep writing secrets to their outbox and send them to the server, which masks them on arrival.
- **Text people type** (notes, case comments, custom rules and IOCs) and logs of other kinds (web, auth, network, identity, cloud), which have their own redaction.

## Effect on detection

Built-in and pack rules see the same flags and shapes. On events from upgraded agents, a custom rule, IOC or exception that matches the text of a secret itself no longer matches, and neither does a custom rule that needs a secret of a particular length. Hunts, scheduled detections and backtests run over stored, masked text.

An event is still recognised when it is sent twice: its id is worked out before masking. For an older agent that id is a hash of the unmasked event, so someone who can read the ledger could test guesses of a very weak password against it.
