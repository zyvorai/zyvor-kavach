# Observability & posture

Unless a section says otherwise the endpoints here are read-only. These endpoints never act on a host.
Writes described below (alert rules, feeds, notes, tuning, retention, SLO targets) change Kavach's own
configuration or ledgers only, never a host.

| Endpoint | Auth | What |
|---|---|---|
| `GET /healthz` · `/livez` · `/readyz` | none | Probes. `/healthz` and `/livez` return 200 while the process runs; `/readyz` returns 503 as soon as shutdown starts so load balancers stop routing (Helm probes use `/livez` and `/readyz`) |
| `GET /metrics` | bearer/session | Prometheus text. See [Metrics reference](#metrics-reference) |
| `GET /v1/attack/matrix` | bearer/session | MITRE ATT&CK tactics → techniques, rule coverage, observed hits |
| `GET /v1/compliance/score` | bearer/session | Overall grade + per-framework score (CIS, NIST CSF, SOC2, ISO 27001) |
| `GET /v1/export/findings` | bearer/session | Download findings, `format=csv`, `json` or `ndjson`; filters `severity`, `host`, `rule`, `since` (RFC3339); CSV neutralises formula injection; capped at 50k rows. The SIEM formats (`ocsf`, `ecs`, `cef`, `leef`, `splunk-hec`, with cursor paging) are on the same route; see [siem-export.md](siem-export.md) |
| `GET /v1/export/report` | bearer/session | Self-contained executive posture report, `format=html` or `json` (severity counts, top hosts, ATT&CK, compliance) |
| `GET /v1/risk/hosts` | bearer/session | Per-host risk 0-100 (ScoreFinding weight, 72h half-life decay), top rules, last seen, rank; `/metrics` exports `kavach_host_risk{host}` for the top 20 |
| `GET /v1/risk/summary` | bearer/session | Fleet risk index and host counts by band (low <25, medium <50, high <75, critical) |
| `GET /v1/trends?days=7\|14\|30&bucket=hour\|day` | bearer/session | Finding counts per UTC-aligned bucket by severity, delta vs previous period, top rules |
| `GET /v1/stream` | bearer/session | Server-Sent Events, `event: finding` with a detection payload |
| `GET /v1/search?q=&types=&limit=` | bearer/session | Global search across findings, hosts, rules, CVEs, IOCs, cases and more; see [global-search.md](global-search.md) |
| `GET /v1/posture/trend`, `/trend/diff`, `/trend/config` | bearer/session (PUT config: admin) | Counts-only posture history; see [posture-reports.md](posture-reports.md) |
| `GET /v1/fleet/slo`, `/slo/history`, `/slo/definitions`, `PUT /v1/fleet/slo` | bearer/session (PUT: admin) | Agent heartbeat and telemetry SLOs; see [Fleet SLOs](#fleet-slos) |
| `GET /v1/exposure/report` and friends | bearer/session (writes: admin) | Software exposure from imported SBOMs; see [exposure.md](exposure.md) |
| `GET /v1/cloud/audit/sources`, `POST /v1/cloud/audit/events` | bearer; POST is admin only | Cloud and SaaS audit-log detection; see [cloud-audit.md](cloud-audit.md) |
| `GET /v1/web/sources`, `POST /v1/web/logs`, `POST /v1/web/analyze`, `POST /v1/auth/logs` | bearer; POSTs are admin only | Web access-log and auth-log detection and analytics; see [web-detection.md](web-detection.md) |
| `GET /v1/net/sources`, `POST /v1/net/logs`, `POST /v1/net/analyze`, `GET /v1/net/timeline` | bearer; POSTs are admin only | Offline network-log analytics and evidence timeline; see [network-detection.md](network-detection.md) |
| `GET /v1/idp/sources`, `POST /v1/idp/logs`, `GET /v1/ransom/logs/sources`, `POST /v1/ransom/logs` | bearer; POSTs are admin only | Offline identity-provider and file or backup log analytics; see [identity-detection.md](identity-detection.md), [ransomware-logs.md](ransomware-logs.md) |
| `GET/POST /v1/intel/exploit-feeds`, `GET .../lookup`, `DELETE .../{kind}` | bearer; changes are admin only | Offline KEV and EPSS import; see [exploit-intel.md](exploit-intel.md) |
| `GET/POST /v1/deception/tripwires`, `DELETE .../{id}`, `POST .../scan` | bearer; changes are admin only | Declared decoys matched against logs; see [tripwires.md](tripwires.md) |
| `GET /v1/email/threats`, `POST /v1/inspect/email` | bearer/session | Email signals (inventory domain) and the parse-only e-mail analyzer; see [url-email-inspection.md](url-email-inspection.md) |
| `GET /v1/syslog/status` | bearer/session | Agentless syslog listener state; see [syslog-listener.md](syslog-listener.md) |

```bash
kavachctl attack
kavachctl compliance score
kavachctl metrics
curl -N -H "Authorization: Bearer $KAVACH_TOKEN" $KAVACH_URL/v1/stream
```

Console: **Browse → Observe** shows the ATT&CK heatmap, compliance gauges and live feed.

### Worked examples

```bash
export KAVACH_URL=http://127.0.0.1:8099 KAVACH_TOKEN="$(cat ~/.kavach/api-key)"
H="Authorization: Bearer $KAVACH_TOKEN"

curl -s $KAVACH_URL/readyz                                  # no auth needed; 200 ok
curl -s -H "$H" $KAVACH_URL/v1/summary                      # {"findings":0,"hosts":0,"severities":{}}
curl -s -H "$H" $KAVACH_URL/v1/compliance/score             # includes "certification":false and the evidence counts
curl -s -H "$H" "$KAVACH_URL/v1/trends?days=14&bucket=day"
curl -s -H "$H" "$KAVACH_URL/v1/export/findings?format=ndjson&severity=high" > high.ndjson
curl -s -H "$H" "$KAVACH_URL/v1/export/report?format=html" > report.html
curl -s -H "$H" $KAVACH_URL/metrics | grep '^kavach_'

kavachctl status --json --wait
kavachctl doctor
kavachctl risk hosts
kavachctl watch --severity high --max-events 5
```

A wrong or missing token returns `401 unauthorized` with `Cache-Control: no-store`. Compliance scores
are evidence-based counts, explicitly not a certification (the payload says `"certification": false`).

## Metrics reference

Names exposed by `GET /metrics` (labels in braces; all label sets are bounded):

| Metric | Meaning |
|---|---|
| `kavach_findings{severity}`, `kavach_findings_total` | Findings currently held, by severity and in total |
| `kavach_agents{state}` | Enrolled agents by state |
| `kavach_host_risk{host}` | Risk 0-100 for the top 20 hosts |
| `kavach_fleet_coverage_score`, `kavach_fleet_stale_agents` | Fleet health score (0-100) and agents older than 15 minutes |
| `kavach_telemetry_events_total{type}`, `kavach_telemetry_eval_skipped_total` | Typed telemetry accepted, and events stored but not evaluated because the 150 ms budget ran out |
| `kavach_http_requests_total`, `kavach_http_request_duration_seconds` (histogram), `kavach_http_inflight` | Request counts and latency, labelled by registered route pattern and a fixed method set (never the raw path) |
| `kavach_uptime_seconds` | Process uptime |

Example alert rules (Prometheus):

```yaml
- alert: KavachStaleAgents
  expr: kavach_fleet_stale_agents > 0
  for: 15m
- alert: KavachNotReady
  expr: up{job="kavach"} == 0
```

Limits: `/metrics` needs the token, so the scrape config must carry it (see below); metrics are
computed from the in-memory window (1000 findings, [shared between groups of repeats](console.md#repeated-findings)), not the whole findings file.

## Prometheus scrape

```yaml
scrape_configs:
  - job_name: kavach
    scheme: https
    tls_config: {insecure_skip_verify: true}   # lab self-signed cert
    authorization: {credentials: "<KAVACH_TOKEN>"}
    static_configs: [{targets: ["HOST:30899"]}]
```

## Hardening

Every response carries `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a CSP;
`/v1/*` and `/metrics` also send `Cache-Control: no-store`.
`POST /v1/session` is limited to a burst of 10 then 1 per 2 s per IP and is never disabled, even with
`KAVACH_RATE_LIMIT=0`. Other POST, PUT, PATCH and DELETE requests are limited per IP by `KAVACH_RATE_LIMIT`
(requests/sec, default `100`; `0` disables that limiter). Repeated failed authentication (token guessing) is
throttled per IP on every route (burst 20, then 1 per 5 s). Exceeding a limit returns `429` with `Retry-After: 2`.
Limits key on the TCP peer address; behind a proxy all clients share one bucket
(see [security-review.md](security-review.md)).

## Exposure posture (Spotlight/Exposure class, observe only)
- `GET/POST/DELETE /v1/posture/assets`: asset criticality (`host`, `criticality` 1-5, `owner`, `tags`; max 1000
  assets, 10 tags), persisted in `<findings file>.posture.json`. Text is HTML-escaped; writes need admin token or session.
- `GET /v1/posture/vuln-priority[?limit=]` ranks spotlight vulnerabilities with a transparent 0-100 score and a
  per-item `breakdown`: CVSS/ExPRT x4 (40, falls back to severity) + criticality x6 (30, default 3 when the host is
  unregistered) + host also has high/critical findings (5 + min(n,5), 10) + internet tag (`internet`, `internet-facing`,
  `public`, `exposed`, `dmz`; 10) + `exploited_in_wild` (10).
- `POST /v1/posture/baseline[?host=]` snapshots SBOM, FIM and persistence inventory (all observed hosts when `host`
  is omitted; max 200 hosts, 2000 items per domain). `GET /v1/posture/drift?host=` returns `added`, `removed`,
  `changed` with a `severity_hint`: new persistence entry high (critical if risk high/critical), setuid FIM
  add/change critical, other FIM add/change high, SBOM add/change medium, removals low/medium. Max 200 items per class.
- `GET /v1/posture/summary` rolls up asset criticality mix, top-5 priorities, and baselined hosts with drift.

## Alert rules and notifications

Observation-only notifications: Kavach reports matching findings; it never blocks or kills anything.

- `GET/POST/DELETE /v1/alerts/rules` manage rules (`min_severity`, optional `rule_contains` / `host_contains`
  substrings, `type` of `webhook`, `slack`, `teams`, `pagerduty` or `email`, and `url`). Rules persist in
  `<findings file>.alerts.json`. Teams takes the URL of a Teams Workflows webhook and gets an Adaptive Card.
  PagerDuty sends an Events API v2 trigger (the finding id is the dedup key, so a retry does not page twice); its
  `url` is optional (default `https://events.pagerduty.com/v2/enqueue`, or the EU host) and the routing key is
  read from `KAVACH_PAGERDUTY_ROUTING_KEY`, or from the variable named in the rule's `secret_env`; it is never
  accepted or returned by the API. Email takes `to` (1 to 10 plain addresses) and sends through the server in
  `KAVACH_SMTP_ADDR` (`host:port`; with `KAVACH_SMTP_USER`, `KAVACH_SMTP_PASSWORD` and `KAVACH_SMTP_FROM`); TLS is
  required (implicit on port 465, STARTTLS otherwise) except to a loopback server. Creating a rule fails if the
  routing key or mail server is not configured. All of them only report a finding.
- Threat-intel feeds: `GET/POST/DELETE /v1/intel/feeds` (name, https `url`, `format` of `csv`, `plain` or
  `stix-lite-json`, `interval` minutes (min 15), `tlp`, `ttl_days` (default 30), `enabled`) persist in
  `<findings file>.intel.json`. A background fetcher polls each feed (15s timeout, 1 MiB cap, ETag
  support, redirects not followed, same SSRF guards as alert URLs), normalises ip/domain/sha256/url
  indicators and adds them to the IOC store tagged `source=feed:<name>`, always `detect_only`. Analyst-created
  IOCs are never overwritten; indicators expire after the feed TTL; deleting a feed removes only its
  indicators. `GET /v1/intel/feeds/status` reports last fetch, status, added/expired/active counts and errors;
  `POST /v1/intel/feeds/refresh?id=` fetches one feed now.
- Analyst workspace, persisted in `<findings file>.workspace.json`: `GET/POST/DELETE /v1/saved-searches`
  (name, scope `detections|findings|hosts`, query; max 100), `GET/POST/DELETE /v1/notes` (`?finding_id=`
  to list, `?id=` to delete; text max 2000 chars, max 200 per finding, author is `admin` or `session`),
  and a SHA-256 hash-chained activity journal at `GET /v1/journal`. Note and saved-search mutations are
  journaled automatically; alert-rule changes are recorded by `POST /v1/journal` with action
  `alert_rule.create|delete`. `GET /v1/journal/verify` re-walks the chain and returns `valid` plus
  `first_broken_seq` and `reason` on tampering. Input is HTML-escaped; writes need admin token or session.
- `GET /v1/alerts/deliveries` returns the last 100 delivery results (newest first).
- A dispatcher polls the store each second, notifies once per (rule, finding), and retries failures 4 times
  with exponential backoff. Findings that already exist at startup are not re-notified.
- Webhook bodies are signed: header `X-Kavach-Signature: sha256=<hex HMAC-SHA256 of body>` using
  `KAVACH_WEBHOOK_SECRET`. Slack rules post `{"text": ...}`. The API token is never included.
- SSRF controls: https only (http for localhost/127.0.0.1), private/loopback/link-local destinations are rejected at
  creation and again at connect time, redirects are not followed. Set `KAVACH_ALERT_ALLOW_PRIVATE=1` to allow
  internal receivers.

## Per-user API tokens

The shared `KAVACH_TOKEN` is one secret for everyone and names nobody. A per-user token belongs to one named person,
has a role and an expiry, and is revoked on its own:

- `POST /v1/tokens` `{user, role, label, expires_in_days}` creates one. `role` is `analyst` (the default) or
  `viewer`; `expires_in_days` is 1 to 365 (default 90); `user` is 1 to 64 letters, digits or `. _ @ -`. The response
  carries the full token (`kvt_<id>_<secret>`) **once**; it cannot be shown again.
- `GET /v1/tokens` lists them (user, role, label, created, expires, last used), never the secret or its hash.
  `DELETE /v1/tokens?id=` revokes one. `GET /v1/whoami` says which credential a request carries.
- Only the master token creates, lists and revokes tokens. No user token is ever the master, and a token cannot
  mint another.
- Send it as `Authorization: Bearer kvt_...`. An **analyst** token has the access a console session has. A
  **viewer** token reads and may run the read-only POST endpoints (hunt and KQL queries, AI chat and what-if,
  previews, exports, file inspection); every other write is refused (403) in front of the whole server, so a new
  endpoint is closed to viewers by default.
  With `KAVACH_RBAC=1` the role is applied by the endpoints that check roles, and a caller cannot raise it with
  an `X-Kavach-Role` header.
- Changes made with a token are attributed to the person (`user:ana`) in the alert-rule, rule-lifecycle and tuning
  records, not to "session". Creating and revoking tokens are in the audit log.
- Stored in `<findings file>.tokens.json` (or `KAVACH_TOKENS_FILE`), mode 0600, with only a SHA-256 of each secret.

Limits: this is not single sign-on and not a role system. Endpoints that check the shared token directly (agent
ingest, a few admin routes) do not accept user tokens. The console's sign-in is unchanged.

## Detection-as-code lab (sandbox)

A sandbox for authoring detections. Lab rules are **never** promoted into live detection or the
ATT&CK `ruleMITRE` mapping; every response carries `mode: sandbox`. Observation-only.

- Rule JSON: `id`, `name`, `technique` (e.g. `T1059.004`), `enabled`, `condition`, optional
  `threshold {count, within_seconds, group_by}`. A condition is a leaf `{field, op, value}` (or `values`
  for `in`; `case_sensitive` optional, default off) or a boolean node `all`, `any` or `not`.
  Fields: `executable command parent_exe host uid path destination kind rule severity operation`.
  Operators: `equals contains startswith endswith regex in`. Regex is Go RE2 (no backtracking), max 256 chars.
  A field absent on an event never matches (so `not` of it does). Validation errors name the field
  (e.g. `condition.all[1].field: unknown field "x"`).
- `POST /v1/lab/rules/validate` checks a rule. `POST /v1/lab/rules/test` takes `{rule | rule_id, events}`
  (max 1000 samples) and returns per-event match plus a per-condition trace and threshold hits.
  `POST /v1/lab/rules/backtest` replays a rule over stored process, file and network events plus findings
  (cap 50,000) and returns `hit_count`, `hit_sample` (max 20), `top_hosts`, `hits_per_day` and
  `noise_per_host_per_day` (hits / hosts observed / days spanned).
- `GET/POST/DELETE /v1/lab/rules` persist rules to `<findings file>.labrules.json` (max 200; POST upserts
  by id). Reads need auth; writes, validate, test and backtest need the admin token or a session.
  Body cap 256 KB (4 MB for test), nesting depth 6, 50 nodes per rule.
## SOC operations analytics

Read-only analytics for SOC management (all require the bearer token or a session):

- `GET /v1/soc/metrics?days=30` (max 365): MTTA (first status change away from new/open), MTTR (first change to
  `closed|true_positive|false_positive|resolved`), open backlog by severity and age bucket
  (`lt_1h|1h_24h|1d_7d|gt_7d`), false-positive rate per rule, top noisy rules and SLA breach counts per severity.
  MTTA/MTTR are `null` when nothing qualifies. Timestamps come from the incident ledger (`<findings>.incidents`)
  plus an append-only transition log (`<findings>.transitions`) written by detection triage.
- SLA targets: `KAVACH_SLA_ACK_MIN` (minutes) and `KAVACH_SLA_RESOLVE_HOURS`. Each is one number for all
  severities or pairs such as `critical=15,high=60`. Defaults: ack 15/60/240/1440 min and resolve 4/24/72/168 h
  for critical/high/medium/low. The effective targets are echoed in `sla_targets`.
- `GET /v1/storyline/host?host=&hours=24` (max 720): findings, process, network and file events for one host
  merged by time. Each step has `tactic`, `phase` (ATT&CK tactic order, 1-14), `tactic_source`
  (`rule`, `pid-correlation` with a finding for the same PID, or `default` per event kind) and `burst`.
  A gap over 15 minutes starts a new burst; its first step carries `gap_seconds`. `host` is required (400).
- `GET /v1/soc/shift-report?hours=12` (max 168): counts of new/open/closed, top 5 risk hosts, unresolved
  criticals and deterministic template questions for the next shift (no LLM).

## Canary / honeytoken tripwires

Observation only: a trip raises a finding; nothing is blocked or contained.

- `GET/POST /v1/deception/canaries`, `DELETE /v1/deception/canaries/{id}` manage canaries
  (`kind`: `credential` fake AWS-key/password text marked non-functional, `document-beacon` unique `/c/{id}` path, `dns-name` unique label;
  plus `name`, `placement`, `owner`). Ids are 128-bit crypto/rand hex. Stored in `<findings file>.deception.json`.
- `GET|POST /c/{id}` is public (no auth) and returns an identical `200 ok` for known, unknown and malformed ids. Known ids record a trip
  (source IP from the TCP peer, user-agent truncated). Per-IP and global rate limits apply; limited requests still get the same `200`.
- `POST /v1/deception/trip` (admin) lets agents report `{canary_id?, host, path}` for a touched planted file or credential.
- `GET /v1/deception/trips` lists recent trips. One finding `deception-canary-tripped` (high; tags `deception`, `canary`; ATT&CK T1552)
  is created per canary per 10 minutes; further trips are counted and recorded (capped).
## Fleet health diagnostics

Read-only diagnostics of agent liveness and data flow (bearer token or session required). Kavach only
observes and describes; recommendations are plain-English suggestions, never actions Kavach performs.

- `GET /v1/fleet/health`: per agent `state`, `heartbeat_age_seconds`, `sensor_kind` (`ebpf`, `proc-poll`,
  `unknown`), `queued` and `backlog_high` (over 100), `last_event`, `never_reported_events`,
  `sensor_blind_suspected` (heartbeat online but no events for over 1 hour; an idle host is also possible) and
  `flags`. Heartbeat gap history is not stored, so age is derived from the last heartbeat only; agents do not
  report a version, so `version` is "not reported" and drift is unknown. Includes `score` (0-100) and `factors`:
  heartbeat_online 40, data_flowing 25, strong_sensor 15, backlog_healthy 10, no_shadow_hosts 10, each weighted
  by the share of active (non-revoked) agents. No active agents scores 0.
- `GET /v1/fleet/coverage-gaps`: `shadow_hosts` (seen in findings or events, not enrolled),
  `agents_without_data`, `agents_on_polling_sensor`.
- `GET /v1/fleet/stale?minutes=15` (1-10080): agents whose last heartbeat is older than the cutoff, plus
  `never_seen` agents that have not sent a heartbeat.
- `GET /v1/fleet/health/{host}`: single-host diagnostic with deterministic `recommendations`. 404 when the host
  is neither enrolled nor seen in data; a shadow host returns `enrolled: false`.
- Metrics: `kavach_fleet_coverage_score` and `kavach_fleet_stale_agents` (15 minute cutoff).
## Fleet SLOs

Read-only measurement of whether agents keep reporting, derived only from data agents already send
(heartbeats and event timestamps). Nothing is estimated for facts agents do not report.

- A sampler records one point per enrolled, non-revoked agent every 5 minutes (max 500 agents, window
  1-72 h). State is kept in `<store>.fleetslo.json`, persisted at most every 10 minutes.
- Indicators: `heartbeat_freshness` (last heartbeat no older than `heartbeat_fresh_minutes`),
  `telemetry_continuity` (no event gap longer than `continuity_gap_minutes` for an agent that normally sends
  events; needs two windows of history) and per-category `coverage` (process, network, file).
- Error budget: allowed bad time = (1 - target) x judged time; remaining budget is floored at 0. With no judged
  samples the status is `unknown` and the percentages are `null`, not zero.
- Defaults: heartbeat fresh 5 min, heartbeat target 99%, continuity gap 30 min, continuity target 95%,
  coverage target 90%, window 24 h.
- `GET /v1/fleet/slo` (report), `GET /v1/fleet/slo/definitions` (definitions and the agent fields that would
  be needed for footprint SLOs, currently "not reported by agent"), `GET /v1/fleet/slo/history?window=6h&agent=`
  (`window` 5m to 72h such as `6h` or `2d`; 404 for an unknown agent) and `PUT /v1/fleet/slo` (admin token;
  omitted fields keep their value; invalid values return 400 with the reason, for example
  `window_hours must be 1-72`).

```bash
kavachctl fleet slo
kavachctl fleet slo history
echo '{"window_hours":48}' > slo.json && kavachctl fleet slo set --file slo.json   # admin token
curl -s -X PUT -H "$H" $KAVACH_URL/v1/fleet/slo -d '{"heartbeat_fresh_minutes":10,"window_hours":48}'
```

Limits: no agent reports CPU, memory, version or queue depth to the heartbeat today, so footprint and version
SLOs are listed as not measurable. A freshly started server has no history; the first sample is taken at start.

## Prevalence and blast radius

Observation-only analytics over the in-memory event stores (last 100k process/network events, no external calls).

- `GET /v1/prevalence/executables?min_hosts=&max_hosts=&limit=` (limit max 1000): executable plus normalised command
  shape (uuids, hex, PIDs and numbers replaced by `<uuid>`, `<hex>`, `<n>`) with distinct host count, first/last
  seen, uids and parent executables; rarest first.
- `GET /v1/prevalence/rare?hours=24&fraction=` (max 720): executables seen in the window on exactly one host, or on
  at most `fraction` of the fleet. `rarity` = 1 - (hosts-1)/fleet; `in_findings` marks executables that appear as
  finding evidence (listed first).
- `GET /v1/prevalence/first-seen?host=&hours=24`: executables and network destinations first seen on that host inside
  the window (never before it). `host` is required (400).
- `GET /v1/graph/blast-radius?host=&hours=24&depth=2` (depth max 3, max 500 nodes, `truncated` when capped): hosts
  linked by shared destinations (<=10 hosts), shared rare executables (<=3 hosts fleet-wide) and shared finding
  rules. Nodes carry `risk` from the host risk model; `likely_affected` is ranked by edge weight / depth + risk/100
  with the reason edges listed. Output is deterministic.
### Rule-tuning advisor and scheduled digests

Observation only: suggestions never change anything by themselves, and digests are notifications.

- `GET /v1/tuning/suggestions?days=14` (max 90): rules that are noisy (10+ hits) or mostly false positive
  (3+ analyst false-positive verdicts at 50%+). Each carries top hosts, executables and command prefixes
  (program name only, no arguments) with their share of the volume, `would_remove_hits` and
  `would_remove_percent` of the proposed exclusion, `collateral_hits` on other rules, a `risk`
  (`low|medium|high|blocked`) with notes, and a ready-to-review `proposed_exclusion` body. Critical severity
  rules are never proposed for suppression (`risk: blocked`, `action: review_rule`). Proposals are always
  scoped `"<rule> <host>"` with no wildcards.
- `POST /v1/tuning/apply` (admin or session) body `{rule, pattern, reason}`: re-validates (specific pattern,
  never a critical rule or a pattern that matches critical findings) and creates the exclusion in the existing
  exclusions list, recording who and when. `GET /v1/tuning/history` lists records;
  `POST /v1/tuning/revert?id=` removes the exclusion. State is persisted in `<findings>.tuning.json`; active
  tuning exclusions are re-applied at startup.
- `GET/POST/DELETE /v1/digests`: `{name, schedule: daily|weekly, hour_utc, content: shift-report|soc-metrics|top-risks,
  type: webhook|slack|teams|email, url | to}`. Weekly digests fire on Mondays. The URL uses the same validation and guarded dialer
  as alert rules (https, no private ranges unless `KAVACH_ALERT_ALLOW_PRIVATE=1`) and is redacted to its host in
  listings. Webhooks are signed with `X-Kavach-Signature: sha256=<hmac>` using `KAVACH_WEBHOOK_SECRET` and carry
  the full JSON; Slack, Teams (an Adaptive Card) and email carry the same numbers as a few readable lines. Email
  takes `to` (1 to 10 plain addresses) and uses the server's mail settings (`KAVACH_SMTP_ADDR`, `_USER`,
  `_PASSWORD`, `_FROM`; TLS required except to a loopback server), as alert rules do. PagerDuty is not offered:
  it pages about one incident, not a periodic report.
- A scheduler (checks every minute) fires each digest at most once per period (day or ISO week) once the UTC
  hour has passed; the period is persisted before sending so restarts never double-send (at-most-once; a crash
  mid-send loses that period rather than repeating it). `POST /v1/digests/send-now?id=` (admin) sends immediately;
  `GET /v1/digests/deliveries` shows recent results. Payloads contain only counts, ids, host and rule names, never
  evidence, command lines or tokens.
## Data governance (DPDP / GDPR-minded)

A hygiene and triage aid, not a certified compliance control. Kavach stays observation-only.

- `GET /v1/governance/inventory`: per data class (findings, process/network/file events, notes, journal,
  saved searches, alert rules, credentials registry): file name relative to the store, record count (read
  from disk, not the capped in-memory window), oldest/newest timestamps and approximate bytes.
- `GET|POST /v1/governance/retention`: per-class max age in days (`findings`, `process_events`,
  `network_events`, `file_events`; min 1, default unlimited), persisted as `<findings>.retention.json`.
  Notes, saved searches, alert rules, the hash-chained journal and credentials are never purged.
- `POST /v1/governance/retention/preview` is a dry run. `POST /v1/governance/retention/apply` needs the admin
  token (not a session) and body `{"confirm":"purge"}`; it rewrites the jsonl files atomically under the store
  mutex and appends an audit line to `<findings>.governance.audit.jsonl` (separate from the journal).
  Limits: copies in backups, SIEM exports or other systems are not touched; replay of purged event ids stays
  deduplicated in memory until restart.
- Redaction: `GET /v1/governance/redaction` lists RE2 rules (emails, IPv4/IPv6, AWS key ids, bearer tokens,
  `password=`/`--password`/`token=` values, 32+ char hex). `POST` `{"enabled":true}` persists a toggle that
  redacts `GET /v1/export/findings` output (description, command, destination, parent exe, tags).
  `POST /v1/governance/redact/preview` tests sample text. Pattern based: it will miss free-form names, and the
  hex rule also hides file hashes.
- `GET /v1/governance/subject?q=` (3-128 chars): counts and up to 200 ids of findings and notes mentioning
  the string (case-insensitive substring). Process/network/file ledgers are not searched; no record bodies
  are returned.
