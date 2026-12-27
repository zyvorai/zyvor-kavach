# Operating Kavach: upgrade, rollback, outages, uninstall

Day-2 jobs for a server and agents run as in [run-modes.md](run-modes.md). Backup and restore of state files are in [persistence-files.md](persistence-files.md); this page adds what happens when things stop, and the order to change them. **Measured** means observed with the real binaries on a Linux 7.0 kernel; **not tested** means read from code or unverified.

## What happens when the server is down (measured)

The agent keeps working. It writes every event to its `-queue` directory first and delivers later.

| Step | Observed |
|---|---|
| Agent started with no server listening | stays running; heartbeats fail with `heartbeat failed, this host will not show as online`; after 25 s the queue held 357 files |
| Server started | the queue drained to 0 within 10 s; the findings appeared on the server |

Process events are written and sent in batches: the agent gathers them for 200 ms, writes them to one file with one
disk sync, and sends up to 500 in one request to `POST /v1/events/batch`, which the server also stores with one sync.
The `-queue` limit (10000) counts events. Events wait in memory for up to about 200 ms before they are on disk, and are
written on a clean stop; an agent that is killed loses what it had not yet written. When the queue is full the agent
keeps running, holds up to 10000 more in memory and reports what it discards as `sensor_loss`.

Mixed versions: a newer agent in front of an older server sends one event per request, at most 80 a second, and an
older server syncs once per event, so it will fall behind on a busy host with the exec sensor on; upgrade the server
first. An older agent works unchanged with a newer server. An agent **rolled back** to an older version does not read
the batch files (`*.jsonl`) left in its queue; they stay there and are sent once a newer agent runs again.

So a server restart or upgrade does not lose agent events, as long as the agent host's disk holds the queue. The queue directory is the only state an agent has; keep it on persistent storage (the path you pass as `-queue`; `/var/lib/kavach-agent/outbox` in the shipped unit).

**Not tested:** a very long outage (queue size limits and what is dropped when the disk fills), and a restart of the agent while its queue holds files.

## Server restart and restore (measured)

| Step | Findings |
|---|---|
| 23 findings stored, server restarted | 23 after restart |
| State directory backed up, wiped, server started | 0 |
| Backup copied back, server restarted | 23 |

Restore needs the whole set of `<store>*` files and the credentials file from the same moment; see [persistence-files.md](persistence-files.md) for the list.

## Upgrade

1. Read [CHANGELOG.md](CHANGELOG.md) for the target version.
2. Stop the server and copy the state directory (see persistence-files.md). Agents keep queueing meanwhile.
3. Install the new binary. The install script is safe to re-run: it replaces the binary and unit but only creates `/etc/kavach/<role>.env` when it does not exist.
   ```bash
   sudo deploy/systemd/install.sh install server ./kavach
   sudo systemctl daemon-reload && sudo systemctl restart kavach-server
   ```
4. Check `curl -s localhost:8099/readyz` and that a finding count matches what you had.
5. Upgrade agents afterwards (`install.sh install agent ./kavach`, then restart `kavach-agent`). Upgrade the server first, then agents. A mixed fleet of old agents and a new server is **not tested** here.

In containers and Kubernetes, change the image tag and restart; keep the same volume or PVC.

## Event ledger retention

The server writes every process, file and network event to `<state>.events` and every other telemetry event to
`<state>.events.telemetry` (ledger rows of the same names with Postgres), and reloads them at start. Both are bounded:

| Variable | Helm value | Default |
|---|---|---|
| `KAVACH_EVENT_LEDGER_MAX_MB` | `retention.events.maxMB` | 256 |
| `KAVACH_EVENT_LEDGER_MAX_DAYS` | `retention.events.maxDays` | 0 (no age limit) |
| `KAVACH_TELEMETRY_LEDGER_MAX_MB` | `retention.telemetry.maxMB` | 256 |
| `KAVACH_TELEMETRY_LEDGER_MAX_DAYS` | `retention.telemetry.maxDays` | 0 (no age limit) |

0 switches a limit off; anything that is not a whole number stops the server at start.

- **What goes.** The oldest records, in the order they arrived. A ledger over its size is cut to 80% of it. Age is
  counted from when the server received a record (from the event's own time for records written before this existed),
  and checked at start and then hourly while events arrive: an idle server does not delete anything. Deleted records
  are gone; send events to a SIEM if you must keep them longer.
- **What stays.** Findings (with the evidence embedded in them), the action and governance audit records and the
  analyst ledgers are not touched.
- **An existing installation** has its ledgers cut to the limit at the first start.
- **Replay.** De-duplication covers the events still in the ledger, at most the newest 250,000. An event sent again
  after that is ingested again.
- **Disk.** Trimming a file writes what is kept to `<ledger>.retain.tmp` and renames it, so allow free space for one
  more ledger. With Postgres, deleted rows are reused after autovacuum; the table does not shrink on disk by itself.
- At about 25 process starts a second, 256 MB holds roughly 1.5 days of events and 17 hours of telemetry.

The per-class ages of `/v1/governance/retention` still work, on the event ledger and findings, within these limits.
They do not cover the telemetry ledger.

`findings.jsonl` has no size limit: it is the record of what was detected. Purge it by age with governance retention.

## With Postgres (`KAVACH_STORE=postgres`)

See [ha.md](ha.md) for setup and what is stored where.

- **Backup.** Dump the database and copy the data volume; both hold state. For the bundled Postgres:
  `kubectl -n kavach-system exec kavach-postgres-0 -- pg_dump -U kavach -Fc kavach > kavach.dump`.
- **Upgrade.** Take the dump first: schema migrations run at start and have no way back. The controller is stopped
  before the new one starts, so ingestion pauses; agents queue and resend.
- **Rollback.** An older binary refuses a newer schema. Restore the dump taken before the upgrade, then roll back.
  Anything written since is lost.
- **Restore.** Stop the controller (`kubectl -n kavach-system scale deploy/kavach --replicas=0`), restore with
  `pg_restore --clean --if-exists`, start it again. Do not restore under a running controller: it caches documents.
- **First start on Postgres.** Existing files are imported; large event ledgers take a while, and the server is not
  ready until it finishes. The chart allows 15 minutes before Kubernetes restarts the pod.

## Rollback

Reinstall the previous binary and restore the state backup from step 2. State written by a newer version may contain files an older one ignores or rejects; the backup is what makes this safe.

## Uninstall

```bash
sudo deploy/systemd/install.sh uninstall agent            # keeps /var/lib/kavach-agent (the unsent queue) unless --purge
sudo deploy/systemd/install.sh uninstall server --purge   # also deletes findings, credentials registry and env file
```

Without `--purge` the state, env file and user stay. With it, the findings are gone; copy `/var/lib/kavach` first if you may want them.
