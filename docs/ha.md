# External state store and high availability

**Kavach does not yet run with more than one controller replica.** What exists today is the first step: findings can be kept in Postgres. Everything else is still in files next to `-state`.

## Keeping findings in Postgres

| Variable | Meaning |
|---|---|
| `KAVACH_STORE` | `file` (default) or `postgres`. Anything else stops the server at start |
| `KAVACH_POSTGRES_DSN` | Connection URL, e.g. `postgres://kavach:secret@db:5432/kavach?sslmode=verify-full`. Keep it in a secret |

Helm:

```bash
kubectl -n kavach-system create secret generic kavach-db --from-literal=dsn='postgres://...'
helm upgrade --install kavach ./helm/kavach -n kavach-system \
  --set store.backend=postgres --set store.postgres.existingSecret=kavach-db
```

The chart does not install a database. Use one you run and back up. It can be on the same private network with no outbound access.

The data volume is still needed: keep the PVC and `replicaCount: 1`.

## What happens

- **Schema.** Created and upgraded at start, one numbered migration at a time, each in a transaction, under an advisory lock. Applied versions are in `kavach_schema_migrations`. A binary that is older than the schema refuses to start. There are no down migrations: back up before upgrading. The role needs `CREATE` in its schema.
- **Start.** The server waits up to 30 seconds for the database, then exits.
- **Reads.** The newest 1000 findings are held in memory, as with the file, and re-read every two seconds.
- **Duplicates.** A finding whose id is already stored is not stored again.
- **Database down.** `/readyz` answers 503. A request that would have stored a finding returns an error, and the finding is also held in memory (at most 10,000) and written when the database returns. Findings still waiting when the process stops are lost. Ingestion waits up to five seconds on a database that does not answer, so a slow database slows ingestion.
- **Retention, governance inventory and subject search** read and delete findings in the database.
- **Switching from `file`.** Findings already in the file are not imported; the file is left as it is and the server logs how many there are. Switching back to `file` likewise does not copy them out.

Tested against PostgreSQL 14 locally; CI uses PostgreSQL 17.

## What remains

Until all of this is done, run one replica.

- **State still in files** (see [persistence-files.md](persistence-files.md)): the process, network, file and telemetry event ledgers (and so replay de-duplication and process/network correlation), the incident ledger, cases, notes and the analyst journal, exceptions, custom content and versions, content snapshots, rule health and tuning, alert rules, scheduled detections and reports, intel feeds and indicators, exposure (SBOMs, advisories) and vulnerability caches, agent enrolment credentials, console users, sessions, personal tokens, the action audit record, evidence cases, deception canaries and tripwires, posture and compliance trends, and the other sidecars.
- **In-memory state** that replicas would not share: rate limits, sign-in lockouts, live stream subscribers, and the lists that are not persisted at all.
- **Background jobs** (scheduled detections and reports, digests, feed refresh, pollers) have no leader election, so two replicas would run each twice.
- A bundled Postgres option in the chart, an import from the file store, and deployment docs.

See [ROADMAP.md](ROADMAP.md#2-external-state-store-option-postgres).
