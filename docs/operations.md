# Operating Kavach: upgrade, rollback, outages, uninstall

Day-2 jobs for a server and agents run as in [run-modes.md](run-modes.md). Backup and restore of state files are in [persistence-files.md](persistence-files.md); this page adds what happens when things stop, and the order to change them. **Measured** means observed with the real binaries on a Linux 7.0 kernel; **not tested** means read from code or unverified.

## What happens when the server is down (measured)

The agent keeps working. It writes every event to its `-queue` directory first and delivers later.

| Step | Observed |
|---|---|
| Agent started with no server listening | stays running; heartbeats fail with `heartbeat failed, this host will not show as online`; after 25 s the queue held 357 files |
| Server started | the queue drained to 0 within 10 s; the findings appeared on the server |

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
