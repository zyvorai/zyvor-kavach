# External state store and high availability

**Kavach does not run with more than one controller replica.** With `KAVACH_STORE=postgres` its state is kept in
Postgres instead of in files next to `-state`, but a second controller on the same database is refused. This gives
database backups and survives a lost data volume; it is not high availability.

## Using Postgres

| Variable | Meaning |
|---|---|
| `KAVACH_STORE` | `file` (default) or `postgres`. Anything else stops the server at start |
| `KAVACH_POSTGRES_DSN` | Connection URL, e.g. `postgres://kavach:secret@db:5432/kavach?sslmode=verify-full`. Keep it in a secret |

Helm, on top of an [existing install](guide.md#install-on-kubernetes-helm) (`--reuse-values` keeps its image and settings):

```bash
kubectl -n kavach-system create secret generic kavach-db --from-literal=dsn='postgres://...'
helm upgrade kavach ./helm/kavach -n kavach-system --reuse-values \
  --set store.backend=postgres --set store.postgres.existingSecret=kavach-db
```

Use a database you run and back up where you have one. It can be on the same private network with no outbound access.
Or let the chart install a single Postgres pod:

```bash
helm upgrade kavach ./helm/kavach -n kavach-system --reuse-values \
  --set store.backend=postgres --set store.postgres.bundled.enabled=true
```

The bundled pod has no replication and no backups. Its connection is unencrypted inside the cluster (a NetworkPolicy
admits only the controller, where the network plugin enforces policies). Its volume and the `kavach-postgres` Secret
stay after `helm uninstall`; delete both to start again. Connect directly or through a session-mode pooler: the writer lock needs a session of its own.

Keep `replicaCount: 1`. Keep the PVC as well: it holds the files that are not in the database, and what was imported.

## What is in the database

| Domain | State |
|---|---|
| findings | findings |
| identity | console users, sessions, personal API tokens, agent enrolment credentials, the action audit record |
| analyst | incident ledger and detection timings, cases and case templates, notes, journal and saved searches, exceptions, containment requests, evidence cases, feedback, suggested actions, hunt schedules and history, retention and redaction settings, the governance audit |
| events | process, file, network and telemetry event ledgers (so replay de-duplication survives too) |

| detection | custom content and versions, content snapshots, lab rules, scheduled detections, rule health and tuning, regression results, alert rules, canaries, tripwires, the local behaviour models |
| intel | intel feeds and indicators, imported indicators, CERT feed, KEV/EPSS and vulnerability caches |
| posture | posture assets and trend, regulatory profile, exposure (SBOMs, advisories), offline VM assets, Kubernetes imports, live inventory, fleet SLO series, report schedules and rendered reports |

Files named by an environment variable instead of derived from `-state` (for example `KAVACH_AUDIT_FILE`,
`KAVACH_INVENTORY`), `<store>.beacon_allowlist.json` (you write it, Kavach only reads it) and the alert outboxes on
agents stay on disk. Documents are held in the controller's memory as well as the database (rendered reports and
caches included), so memory use is higher than with files.

The event ledgers are limited in size as the files are ([operations.md](operations.md#event-ledger-retention)). Each event is one
database round trip, one at a time, so database latency bounds the ingest rate; this has not been load tested.

## What happens

- **Schema.** Created and upgraded at start, one numbered migration at a time, each in a transaction, under an
  advisory lock. Applied versions are in `kavach_schema_migrations`. A binary that is older than the schema refuses to
  start. There are no down migrations: back up before upgrading. The role needs `CREATE` in its schema.
- **Start.** The server waits up to 30 seconds for the database, then as long again for another controller to let go
  of it, then exits.
- **Import from files.** The first time the database needs something it does not have, an existing file is copied in
  (findings only into an empty table), and logged. The file is left as it is and is never read for that again, so what
  you delete later stays deleted. Switching back to `file` does not copy anything out: the files are as they were when
  imported.
- **One writer.** A controller holds an advisory lock and sends every write of the state above, other than findings,
  through that connection. If it loses the connection and another controller ran meanwhile, it stops writing and fails
  `/livez` so that it is restarted.
- **Findings.** 1000 are held in memory, as with the file; new rows are read every two seconds, and everything is read again after a purge. A finding whose
  id is already stored is not stored again.
- **Database down.** `/readyz` answers 503. Requests that store findings or ledger records return an error. Findings
  (at most 10,000), changed documents and audit records are held in memory and written when the database returns; what
  is still waiting when the process stops is lost, including a revoked session or a changed password. Ingestion waits
  up to five seconds on a database that does not answer, so a slow database slows ingestion.
- **Retention, governance inventory and subject search** read and delete findings in the database.

Tested against PostgreSQL 14 locally; CI uses PostgreSQL 17. Not tested with a connection pooler or a managed
database, or with large imports.

## What remains

Until all of this is done, run one replica.

- **In-memory state** that replicas would not share: rate limits, sign-in lockouts, live stream subscribers, and the
  lists that are not persisted at all.
- **Background jobs** (scheduled detections and reports, digests, feed refresh, pollers) have no leader election. The
  writer lock refuses a second controller outright; there is no standby.
- Replication, leader election and standby: none exist.

See [ROADMAP.md](ROADMAP.md#2-external-state-store-option-postgres).
