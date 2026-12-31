# Kavach MCP integration

`kavach-mcp` exposes a running Kavach controller as [Model Context Protocol](https://modelcontextprotocol.io/) tools over **stdio** — the sister of `netra-mcp`.

## Build

```bash
go build -o bin/kavach-mcp ./cmd/kavach-mcp
```

## Run

```bash
export KAVACH_URL=https://kavach.192.0.2.10.sslip.io:30943
export KAVACH_TOKEN="$(ssh USER@HOST cat .kavach/admin-token)"   # written by deploy-remote.sh
export KAVACH_MCP_TLS_INSECURE=true   # self-signed lab certs
# optional ledger mutations (still observation-only on the controller):
# export KAVACH_MCP_ALLOW_MUTATIONS=true
./bin/kavach-mcp
```

Stdout is JSON-RPC only; diagnostics go to stderr (a start line `kavach-mcp 0.4.0 → <url> (mutations=false)`).

| Variable | Meaning |
|---|---|
| `KAVACH_URL` (alias `KAVACH_MCP_URL`) | Controller base URL; default `https://127.0.0.1:30899` |
| `KAVACH_TOKEN` (aliases `KAVACH_MCP_TOKEN`, `ZYVOR_EDR_TOKEN`) | Bearer token. Without it every tool call returns `set KAVACH_TOKEN (or KAVACH_MCP_TOKEN)` |
| `KAVACH_MCP_TLS_INSECURE` or `KAVACH_TLS_INSECURE` | `true` skips certificate verification. Unlike `kavachctl`, there is no automatic skip on loopback |
| `KAVACH_MCP_TOOLSETS` | Which toolsets `tools/list` advertises: `all` (default, everything), `core`, or a comma list such as `triage,hunt`. See [Toolsets](#toolsets-and-tool-search) |
| `KAVACH_MCP_HTTP_ADDR` | Set (for example `127.0.0.1:8765`) to serve MCP over HTTP at `/mcp` instead of stdio. Off by default. See [HTTP transport](#http-transport-optional) |
| `KAVACH_MCP_HTTP_TOKEN` | Bearer token callers must present to the HTTP listener; at least 16 characters, required whenever HTTP is on. It is not the Kavach token |
| `KAVACH_MCP_HTTP_CERT`, `KAVACH_MCP_HTTP_KEY` | TLS certificate and key; both or neither. Required to listen on anything but loopback |
| `KAVACH_MCP_HTTP_ORIGINS` | Comma list of browser origins allowed to call; a request with any other `Origin` header is refused (clients that send none are fine) |
| `KAVACH_MCP_ALLOW_MUTATIONS` | `true` registers the mutating tools (below); anything else keeps the server read-only |
| `KAVACH_MCP_ACTOR` | A label for this MCP client (default `kavach-mcp`), sent on every request as `X-Kavach-Actor`. The controller records it next to who authenticated, for example `admin-token via claude-desktop` in the journal and in the author of cases, notes and saved searches. It is a label the caller chooses, not proof of who it is: it never replaces the authenticated identity, and a value that is not 1-64 of letters, digits and `. _ @ : + -` is ignored |

HTTP calls to the controller have a 30 second timeout. By default the server speaks MCP over stdio and has no network listener; the optional HTTP transport below is off unless `KAVACH_MCP_HTTP_ADDR` is set.

## Claude Desktop / Cursor config

```json
{
  "mcpServers": {
    "kavach": {
      "command": "/path/to/bin/kavach-mcp",
      "env": {
        "KAVACH_URL": "https://127.0.0.1:30899",
        "KAVACH_TOKEN": "your-token",
        "KAVACH_MCP_TLS_INSECURE": "true"
      }
    }
  }
}
```

## How many tools

Measured at this commit with `tools/list`: **442 tools in the default read-only mode, 517 with
`KAVACH_MCP_ALLOW_MUTATIONS=true`**. Names are mostly `kavach_<area>_<thing>`, but several families use a bare prefix
(`fleet_*`, `ml_*`, `vulns_*`, `inspect_*`, `syslog_*`, `detections_scheduled_*`, `exceptions_*`, `reports_scheduled_*`,
`tuning_*`, `digest_*`, `global_search`, `export_*`). Use your client's tool list rather than guessing names. The counts
change as tools are added; [cli-reference.md](cli-reference.md) shows how to re-measure.

## Toolsets and tool search

A client that is handed 442 tool definitions spends most of its context on them. `KAVACH_MCP_TOOLSETS` limits what
`tools/list` advertises; the default `all` keeps today's behaviour. Every tool belongs to one toolset, chosen from the
first word of its name (`toolsetFor` in `cmd/kavach-mcp/toolsets.go`; a test fails if a new tool fits none):

| Toolset | What it covers |
|---|---|
| `triage` | summary, findings, detections, incidents, timeline, risk, trends, notes, SOC metrics, shift report |
| `investigate` | provenance (`prov_*`, including `prov_process`), TTP similarity, ransomware, chains, prevalence, blast radius, forensics, fusion |
| `hunt` | hunts, saved queries, global search |
| `cases` | cases, incidents, ITSM, containment and RTR request ledgers |
| `intel` | IOC/IOA, threat feeds, adversaries, watchlists, advisories |
| `detection` | content and rules, Sigma/YARA, the lab, tuning, exceptions, coverage, ATT&CK, ML, canaries |
| `fleet` | fleet, hosts, agents, eBPF, syslog, discovery, inventory, network and device telemetry |
| `posture` | posture, compliance, governance, regulatory, vulnerabilities, SBOM, exposure, cloud, reports, digests |
| `identity`, `ai`, `export`, `inspect`, `sectors`, `finance` | as named |

`core` is shorthand for `triage,investigate,hunt,cases` (86 tools in read-only mode, plus the search tool). An unknown
name is reported on stderr and ignored.

`kavach_tools_search` is always advertised. It takes words (`process story`, `posture drift`) and returns matching tools
from every toolset with their schema, toolset and whether they are advertised. A toolset only controls what is listed:
a tool outside it can still be called by name, subject to the same mutation flag and controller auth as before.

Every tool carries MCP annotations in `tools/list`: `readOnlyHint` is true for GET-backed tools; PUT and DELETE tools are
marked idempotent, DELETE ones destructive (a record in Kavach's own ledger, never a host), and `openWorldHint` is false
for all because no tool reaches outside the controller. They are hints for the client, not enforcement.

## Tools

- **Read-only (default):** findings, detections, fleet, hosts, SIEM, IOC/IOA, Discover/Spotlight, OverWatch, Identity, Fusion, cases, threat-graph, modules, and the full AI surface (`kavach_ai_*`).
- **Mutations (`KAVACH_MCP_ALLOW_MUTATIONS=true`):** NL hunt, chat, triage, IOC create, cases, containment *requests*, RTR read-only diagnostics, enroll/revoke. A containment request is never enforced, and no MCP tool can order or approve a response action.
- **Analyst and risk tools:** read-only `kavach_risk_hosts`, `kavach_risk_summary`, `kavach_trends` (`days` 7|14|30, `bucket` hour|day), `kavach_export_findings` (json or ndjson only, severity/host/rule/since filters, `limit` default 200, max 1000), `kavach_notes`, `kavach_saved_searches`, `kavach_alert_rules`, `kavach_alert_deliveries`, `kavach_journal`, `kavach_journal_verify`. With mutations enabled: `kavach_note_add` and `kavach_saved_search_add` (both journaled). Alert rule and webhook create/delete are deliberately not exposed (SSRF and notification risk); manage those through the console or HTTP API.
- **Ops, posture and compliance tools (read-only):** `kavach_intel_feeds`, `kavach_intel_feed_status`, `kavach_lab_rules`, `kavach_soc_metrics` (`days`), `kavach_host_storyline` (`host`, `hours`), `kavach_shift_report` (`hours`), `kavach_posture_summary`, `kavach_vuln_priority` (`limit`), `kavach_posture_assets`, `kavach_posture_drift` (`host`), `kavach_compliance_controls` and `kavach_compliance_evidence` (`framework` one of cis-v8, nist-csf-2, soc2, iso27001, rbi, cert-in, dpdp; evidence `format` is json only, HTML is never served through MCP), `kavach_cert_in_clock` (informational; Kavach files no CERT-In reports).
- **Detection lab and posture (mutation flag):** `kavach_lab_validate`, `kavach_lab_test` and `kavach_lab_backtest` are sandbox-only and persist nothing, but they are HTTP POSTs. Existing gating treats every POST as mutating (`kavach_hunt_query` is likewise a read-in-effect POST behind the flag), so they register only when `KAVACH_MCP_ALLOW_MUTATIONS=true`. `kavach_posture_asset_set` (criticality 1-5, ledger only) is also behind the flag.
- **Never exposed:** creating or deleting intel feeds, lab rules or posture assets, feed refresh and posture baseline (SSRF and state-change risk). Humans manage those through the console or HTTP API.

- **Newer read-only families (examples):** `fleet_health`, `fleet_slo`, `fleet_coverage_gaps`, `fleet_stale`; `ml_status`,
  `ml_beacons`, `ml_dns`, `ml_users`, `ml_peers`, `ml_priority`; `vulns_priority`, `vuln_advisories`; `inspect_reports`,
  `inspect_similar`, `inspect_sarif`; `kavach_posture_trend`, `kavach_posture_diff`; `kavach_regression_*`; `global_search`;
  `syslog_status`, `syslog_samples`; `kavach_siem_status`; `export_findings_siem`, `export_iocs_stix`, `export_attack_layer`;
  and the surface-parity set listed in [cli-reference.md](cli-reference.md).
- **Mutation-flag tools added by later work (all write only Kavach's own state):** `exceptions_create|update|expire|delete`,
  `detections_scheduled_create|update|delete|run`, `reports_scheduled_create|update|delete|run`, `tuning_apply|revert`,
  `digest_set|send_now`, `fleet_slo_set`, `feedback_record`, `canary_create|delete`, `case_*` write tools, `hunt_run`,
  `hunt_schedule_add|remove`, `kavach_agents_enroll|revoke`, `kavach_rtr_open|execute` (allowlisted read-only diagnostics),
  `kavach_containment_request` (request ledger only).
- **Exposure and cloud audit, read side:** `kavach_exposure_sboms`, `kavach_exposure_sbom`, `kavach_exposure_report`, `kavach_exposure_advisories` and `kavach_cloud_audit_sources` (all `GET`, toolset `posture`).
- **Not available over MCP at this commit:** SBOM and advisory import, cloud audit ingest (they need the admin token and carry large bodies) and
  the URL/e-mail inspector endpoints. Use HTTP or `kavachctl` for those ([exposure.md](exposure.md),
  [cloud-audit.md](cloud-audit.md), [url-email-inspection.md](url-email-inspection.md)).

## Worked example (raw JSON-RPC)

```bash
export KAVACH_URL=http://127.0.0.1:8099 KAVACH_TOKEN="$(cat ~/.kavach/api-key)"
(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kavach_summary","arguments":{}}}'; sleep 1) | ./bin/kavach-mcp
```

A mutating tool called without `KAVACH_MCP_ALLOW_MUTATIONS=true` is simply not registered, so the client sees an unknown-tool
error rather than a refusal from the controller. Even with the flag on, the controller still enforces its own auth (an admin
token for writes) and observation-only rules.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Client shows no tools or a parse error | Something wrote to stdout. Only JSON-RPC may go to stdout; keep wrappers quiet |
| Tool result `set KAVACH_TOKEN` | Token is not in the server's `env` block of the client config |
| `x509: certificate signed by unknown authority` | Set `KAVACH_MCP_TLS_INSECURE=true` for a self-signed lab certificate |
| `HTTP 403` on a write tool | The token is not the admin token, or the controller refuses (for example session-only routes) |
| A tool you expected is missing | Either it needs `KAVACH_MCP_ALLOW_MUTATIONS=true`, or it is one of the gaps above |

## HTTP transport (optional)

For a hosted agent that cannot start a local process, `KAVACH_MCP_HTTP_ADDR=127.0.0.1:8765 KAVACH_MCP_HTTP_TOKEN=<16+ characters> kavach-mcp` serves the same tools, prompts and resources at `POST /mcp` instead of reading stdin. It is the simple form of MCP's streamable HTTP: one JSON-RPC object in the body, one JSON response (HTTP 202 and no body for a notification). There is no server-to-client event stream (`GET` answers 405), no JSON-RPC batch and no session id.

What to know before turning it on:

- **Everyone who reaches it acts with this process's Kavach token.** The listener has its own bearer token (`KAVACH_MCP_HTTP_TOKEN`, compared in constant time), but past it a caller has exactly the access `KAVACH_TOKEN` gives, read-only unless `KAVACH_MCP_ALLOW_MUTATIONS=true`, and every write is labelled with the one `KAVACH_MCP_ACTOR`. There is no per-caller identity, so give each hosted agent its own `kavach-mcp` process (and its own, least-privileged Kavach token) if you need to tell them apart.
- **Loopback unless TLS.** An address that is not loopback (`:8765` and `0.0.0.0` included) is refused unless a certificate and key are set. On loopback the `Host` header must be `localhost`, `127.0.0.1` or `[::1]` with the port, which blocks DNS-rebinding pages, and a request carrying an `Origin` header is refused unless listed in `KAVACH_MCP_HTTP_ORIGINS`.
- Request bodies are capped at 4 MiB. Nothing about a caller is logged by this process.
- Stdio stays the default and is unchanged.

## Prompts & resources

Prompts: `kavach_triage`, `kavach_hunt`, `kavach_incident_report`, `kavach_host_risk_briefing`, `kavach_shift_handoff` (`hours`), `kavach_compliance_gap_review` (`framework`), `kavach_xdr`.  
Resources: `kavach://summary`, `kavach://ai/briefing`, `kavach://ai/capabilities`, `kavach://modules`.  
Resource templates (`resources/templates/list`): `kavach://host/{host}` (the host's findings and its last 24 hours of storyline; if the storyline cannot be read the document says so in `storyline_error` instead of failing) and `kavach://finding/{id}` (one finding, read by listing findings, so it is only as complete as `GET /v1/findings`). A value with a slash or an empty value is an unknown resource.

## Safety

Same as the HTTP API: observation-first. MCP mutations that “contain” only write the request ledger. No process kill, host isolate, or prevent actions.
