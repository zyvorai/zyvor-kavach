# Changelog

Kavach is an observation-only security platform: every change below detects, reports or stores records. Nothing here contains, kills or blocks.

This file was written from `git log` and the docs on 2026-11-16, grouped by area. It is a summary, not a release process: the repository has tags `v0.1.0`, `v0.2.0`, `v0.2.1`, `v0.2.2`, `v0.2.3`, `v0.2.4` and `v0.2.5`; each section describes the commits since the previous tag. Changes after `v0.2.5` are under Unreleased. Counts such as rule totals come from the commit messages and the linked docs and were not recounted.

There was no changelog file before this one, and no version string in the source tree, so the tag is the only version marker.

## Unreleased

- **CI runs on GitHub's hosted runners.** The `go` and `go-full` jobs asked for a self-hosted runner labelled `self-hosted, Linux, ARM64, fluxvm`, and no runner with that label is registered (the organization's four self-hosted runners are X64, labelled `zyvor-build`, and offline), so those jobs sat queued and had not run on any pull request. Both now run on `ubuntu-latest`, as the `image` job and pull requests from forks already did. The tests, the race detector and the time limits are unchanged. This also means a pull request's code no longer runs on a self-hosted machine.
- **Only the shared token can create or list console users.** `POST /v1/users` and `GET /v1/users` accepted any authenticated caller: a console session, and since personal tokens, an analyst token. Creating a user grants a role, so a session left open on a laptop, or an analyst token, could have added an administrator. Both routes now answer 403 unless the request carries the shared `KAVACH_TOKEN` itself (401 with no credentials, as before). Nothing signs in with this store yet, so this closes the door before per-user sign-in is built rather than a hole being used today. A console session and a personal token are refused; a test covers each.
- **Digests can go to Microsoft Teams and email, and the Slack digest now says something.** `POST /v1/digests` takes `type` webhook, slack, teams or email (`to` for email, 1 to 10 plain addresses; the mail server comes from `KAVACH_SMTP_ADDR` as for alert rules, and the digest is refused with that message if it is not set). Teams gets an Adaptive Card; email gets one plain-text message with the digest in the body. Until now a Slack digest was only a title line with no numbers (`[Kavach digest] name (content, period)`); Slack, Teams and email now carry the same figures as the webhook JSON, as readable lines: counts, the highest-risk hosts, SLA and backlog numbers, and up to 10 unresolved critical finding ids, never evidence, commands or tokens. The webhook payload is unchanged. The console form, `kavachctl digest set` (`--to a@x,b@x`) and the MCP `digest_set` tool take the new kinds. PagerDuty is not offered for digests: it pages about one incident, not a report. Email goes through the same TLS-required sender and retry as alert email, and a name or recipient with a line break cannot add a header.
- **An API tokens page in the console.** Under Browse, API tokens: create a personal token for a person with a role (analyst or viewer), an expiry of 30, 90, 180 or 365 days and an optional label; see each token's role, expiry (flagged when it expires within a week or has expired), when it was last used and its id; revoke one with a confirm step. The new token is shown once in a highlighted box with Copy and Done, and Done clears it from the page; it is never kept in the page or the list. To make this possible without the shared token in the browser, `/v1/tokens` now also accepts a console session (a session can only be created with the shared token, so it grants nothing new); a user token still cannot create or list tokens. Tests cover a session managing tokens, a user token and a forged session being refused, and the docs and menu checks.
- **A viewer token is read-only on every endpoint, not just some.** An audit of the 172 write routes found that most only check that the caller is authenticated, so a viewer token (added with per-user tokens) passed them: in a test it could create a console user with the admin role (`POST /v1/users`) and reach `POST /v1/hunts/schedules`. Requests made with a viewer token are now refused (403) unless they are a GET or one of the POST endpoints that only query, analyse, preview or export (hunt query, KQL, sequence hunts and their explain, AI chat, natural-language hunt, what-if and assist, action suggestions, attack-path evaluation, the redaction and retention previews, content and feedback export, custom-rule dry run, and file inspection). The check sits in front of the whole server and is default-deny, so a write endpoint added later is closed to viewers without anyone remembering to do it. A test walks every registered write route to prove it, and another fails if the read-only list names a route that does not exist. Analyst tokens, console sessions and the shared token are unchanged.
- **Per-user API tokens.** `POST /v1/tokens` (master token only) mints a token for one named user with a role (`analyst` or `viewer`) and an expiry (1 to 365 days, default 90); the full `kvt_...` token is shown once and only a SHA-256 of its secret is stored (mode 0600). `GET /v1/tokens` lists them without secrets, `DELETE /v1/tokens?id=` revokes one, and `GET /v1/whoami` says who a credential is. A token works anywhere the shared token or a console session does for reads, an analyst token also where a session may write, and a viewer token is refused (403) where a write needs a session. It is never the master token and cannot create tokens. Changes made with one are attributed to the person (`user:ana`) in alert-rule, rule-lifecycle and tuning records, and the role comes from the token, never from an `X-Kavach-Role` header. This is not single sign-on or a full role system: agent ingest and the few routes that compare the shared token directly do not accept user tokens, and the console sign-in is unchanged.
- **Process events carry the executable's SHA-256 and a process GUID.** The agent now hashes the executable of each newly seen process (`exe_sha256`; read through `/proc/<pid>/exe`, so a deleted or replaced file is still hashed; cached by path, size and modification time so a program that starts a thousand times is read once; nothing over 256 MiB is hashed) and gives it a `guid`, a hash of host, pid and start time that a reused pid cannot share. Threat-intel hash indicators (SHA-256 IOCs, including those from feeds) now match a running program: `Detect` includes the hash in what it checks, so an `ioc-sha256` finding appears when a known-bad binary starts. Before this, a hash IOC could not match process events at all. This closes part of two items in the competitive matrix (exec hashing, process GUID), which are now marked partial: file events and network events still carry neither. Terminate events, image loads and network 5-tuples are still open. The agent reads the executable file only to hash it and changes nothing.
- **User passwords are stored with a salted, slow hash.** `POST /v1/users` used to keep a single unsalted SHA-256 of the password in the users file, which a leaked file would let someone crack quickly. It now stores PBKDF2-HMAC-SHA256 (600,000 iterations, a random 16-byte salt per user, the work factor kept inside each hash). Existing users are not locked out: an old SHA-256 hash is still accepted and is replaced with the new format the first time that user authenticates. Note that console sign-in still checks only the shared token, not this store, so this closes the at-rest weakness ahead of per-user sign-in (see the roadmap) and changes no sign-in behaviour today.
- **Alert rules can deliver to Microsoft Teams, PagerDuty and email.** Before this, `/v1/notify/channels` and the competitive matrix listed Teams, PagerDuty and email as active, but only webhook and Slack delivered. Rule `type` now also accepts `teams` (an Adaptive Card for a Teams Workflows webhook), `pagerduty` (an Events API v2 trigger; the finding id is the dedup key, severities map to critical, error, warning and info) and `email` (a plain-text report to 1 to 10 recipients over SMTP with TLS required, except to loopback). The PagerDuty routing key and the SMTP password come only from environment variables on the server and are never accepted or returned by the API; creating a rule fails with a clear message if they are not set. The console's alert form has the three new kinds. Email subjects and headers strip line breaks from finding fields. They share the existing retries, delivery log and private-address guard, and, like the rest, only report a finding.
- **Risk and Posture have gauges.** On Risk: a dial for the fleet risk index (coloured by its band), a segmented bar of hosts by band, and bars for the five riskiest hosts. On Posture: two rings, the share of prioritised vulnerabilities scoring 70 or more and the share of baselined hosts that have drifted. Each has a text summary, a designed empty state, and no motion under `prefers-reduced-motion`. They are drawn from the summaries those pages already load, so there is no new API and the tables are unchanged. There is no trend arrow on the dial: the risk summary carries no history, so none is shown.
- **A finding now shows its process tree.** The finding drawer has a "Process tree" section: the process that raised the finding is highlighted, with its ancestors above it and what it started below, within three steps. Network destinations and files appear as leaves (denied flows are marked), other findings on a process in the tree are chips that open them, and each branch collapses. It uses `/v1/prov/trace`, which the Provenance page already uses, so there is no new API; a finding that cannot be attached to an observed process says so instead of drawing nothing.
- **The Timeline page has a host timeline.** One lane per host (the busiest ten), over a window sized to the data (15 minutes up to 7 days). Process events, network flows and denied flows are stacked bars along the lane; findings are dots coloured by severity and open the finding. A guide follows the pointer with a tooltip of what that host did in that slice of time, and the chart is readable with the arrow keys (left and right for time, up and down for host). Drawn from the events and findings the page already loads, so there is no new API; the process and network tables below are unchanged. The shared tooltip element moved out of the Overview section so any page can use it.
- **An attack chain now has a graph.** Opening a chain on the Attack chains page shows "How it unfolded": one node per finding, oldest on the left, in one lane per tactic (in the order the tactics were reached), coloured by severity, with an arrow per link whose width is the link strength and whose hover text is the reason. Nodes are keyboard-focusable and open the finding; the nodes and arrows draw in order, and not at all under `prefers-reduced-motion`. It is drawn from the chain detail the page already loads, so there is no new API; the table of members and links below it is unchanged. Charts past 60 findings show the first 60 and say so.
- **The ATT&CK matrix on the Observe page is now a heatmap.** Each technique is a tile: dashed for no rule yet, green for covered with nothing observed, and red for observed, deeper with more hits (the count is on the tile). A legend explains the three states, each tactic shows its hit total, and a tile still opens Detections filtered to that technique. Same data as before (`/v1/attack/matrix`); no new API.
- **The Overview now shows the data, not just five numbers.** A live pulse line in the hero (events seen in the last 60 minutes, a calm dashed line when quiet), 7-day sparklines under Findings and High severity, a 24-hour stacked area chart of findings by severity with a hover guide, a severity ring (select a severity to open those findings), and a fleet grid with one tile per agent (select one to open Fleet). The chart covers the last 24 full hours (rolling, ending now, so there is no partial last hour), is readable with the arrow keys, and the severity colours have darker outlines in light mode so they stay above 3:1. All drawn in the console file from the findings, fleet and recent events it already loads: no new API, no library. Each visual has a designed empty state, a text summary for screen readers, light and dark themes, and no motion under `prefers-reduced-motion`.
- **`deploy-remote.sh` no longer installs Go on the target host when the `Dockerfile` can build the image.** The host Go download and `/usr/local/go` install now run only for `Dockerfile.runtime` or when there is no `Dockerfile`; the plain `Dockerfile` compiles in its own builder stage.
- **`deploy-remote.sh --setura-gateway` keeps Kavach private and no longer rewrites the shared gateway Service.** The Kavach Service becomes ClusterIP and serves the certificate the gateway verifies (`tls.existingSecret=kavach-tls`); the script adds only port 8443 to the `setura-gateway` Service, additively, instead of switching it to NodePort and replacing its ports (which dropped 80/443). The health check and printed URL use the gateway (`https://kavach.<ip>.sslip.io:8443/`). Image and binary builds now run under `nice -n 15 ionice -c2 -n7`.
- **Kavach has its own mark.** A shield with an eye in it (observation, not containment) replaces the Zyvor logo in the console, the favicon, the docs site and the README. The console draws it inline so it follows the light and dark theme; `/kavach-mark.svg` (app icon) and `/kavach-logomark.svg` (glyph) replace `/zyvor-mark.svg` and `/zyvor-logomark.svg`.
- **A new sign-in screen, in the apple.com style.** One centred composition: the mark, a large headline, one line, and a single rounded username and password group with floating labels and a round arrow button. The username, token, session and "Don't have the token?" help are unchanged. Light and dark, and no sideways scroll at phone width.
- **The Overview has no toolbar above it.** The saved-views bar is not shown on the Overview, which is a one-composition page; every other page keeps it.
- **Behaviour change:** there is no fixed default console token any more. The Helm chart generates a random token when `auth.token` and `auth.existingSecret` are empty (it used to refuse to render) and keeps an existing `kavach-auth` Secret on upgrade; `scripts/deploy-remote.sh` without `KAVACH_ADMIN_TOKEN` keeps the token already on the host or in the cluster, else generates one (it used to set the lab value). Installs that already use the old lab token keep it: set a new one. `helm template` and Argo CD cannot read the Secret, so set `auth.token` or `auth.existingSecret` there.
- The sign-in page says that the user is `admin` and the password is the console token, with a **Don't have the token?** section listing the read command for each install method, with copy buttons. The docs generate a random token instead of using a fixed one.
- Cloudflare and Cisco Umbrella export analytics (docs: [sase-log-analytics.md](sase-log-analytics.md)): offline parsers for exported Cloudflare Logpush HTTP requests, firewall events, Gateway DNS and Gateway HTTP logs and Cisco Umbrella DNS and proxy CSV logs (headerless S3 form or with a header; JSON, JSON lines, CSV, TSV) feed 12 `cf-an-*` rules (attack-class and injection scores served, block bursts, leaked credentials, automated bots, Tor and scanner classes, 5xx bursts, Gateway threat DNS, untrusted-certificate passthrough, DLP matches not blocked, DNS tunnelling, NXDOMAIN bursts) and 6 `umb-an-*` rules (threat and anonymiser categories allowed, DNS tunnelling, NXDOMAIN and block bursts, proxy antivirus or AMP verdicts allowed), with per-identity risk; an exported Cloudflare ruleset review adds 6 `cfpol-*` rules, a posture score and grade (no managed WAF, no rate limit, broad skip, log-only, disabled and undocumented rules). Routes `POST /v1/cloudflare/logs|policy`, `POST /v1/umbrella/logs`, `GET /v1/cloudflare/sources`, `GET /v1/umbrella/sources` (admin token); `kavachctl cloudflare logs|policy|sources` and `kavachctl umbrella logs|sources`; content-harness kinds `cflog`, `umblog` and `cfpolicy` with 48 examples; ATT&CK guidance gained T1119, T1090.002, T1090.003 and T1553. Field names were checked against Cloudflare developer-documentation pages and Google SecOps and Graylog parser pages; the Umbrella headerless column order (official pages returned a socket error), Gateway resolver-decision and action vocabularies, ruleset phase names and Umbrella category names are unverified and marked [U]. Observation only and offline; nothing contacts either vendor. The parsers were not run against real exports.
- Zscaler field names re-checked (2026-11-24): the firewall, DNS and ZPA user-activity feed keys are now verified against the Google SecOps parser pages and the Elastic ZPA integration page (docs/zscaler-analytics.md). The ZPA reader also treats an `InternalReason` such as `ZPN_STATUS_AUTH_FAILED` as a denied attempt, because the published `ConnectionStatus` values are open, close and active and never show a denial.
- Zscaler export analytics (docs: [zscaler-analytics.md](zscaler-analytics.md)): offline parsers for exported ZIA NSS web, firewall and DNS logs and ZPA LSS user-activity logs (JSON, JSON lines, CSV, TSV) feed 16 `zs-an-*` rules (threat and sandbox verdicts allowed, blocked-then-allowed, DLP hits and repeats, risky URL categories, unsanctioned SaaS from an operator list, large uploads, unscannable content, ZPA denied bursts and application sweeps, impossible travel, off-hours, bypass tools and DNS-over-HTTPS, DNS tunnelling shapes, risky firewall ports) with per-user and per-app risk scores; an exported ZIA/ZPA policy review with 15 `zspol-*` rules, a posture score and grade (any-any allows, broad SSL inspection bypass, missing or monitor-only DLP, unsanctioned-app allows, shadowed and stale rules, ZPA scope and wildcard segments); and a ZDX-style experience score from exported probe metrics with 4 `zdx-an-*` rules. Routes `POST /v1/zscaler/logs|policy|zdx` (admin token) and `GET /v1/zscaler/sources`; `kavachctl zscaler logs|policy|zdx|sources`; content-harness kinds `zslog`, `zspolicy` and `zdx` with 71 examples. Observation only and offline: nothing contacts Zscaler, URL query strings are dropped, no field is fetched. Field names marked unverified in the doc could not be checked because help.zscaler.com returned no text to the fetch tool.

- Network-device configuration posture review (docs: [netcfg-posture.md](netcfg-posture.md), [RESEARCH-network-posture.md](RESEARCH-network-posture.md)): offline parsers for documented subsets of PAN-OS XML, FortiGate `show` text, Cisco ASA running-config, `iptables-save` and `nft list ruleset` feed one rule-base model with 20 `netcfg-*` rules (shadowed and redundant rules with explicit cost caps, any-any and any-service permits, risky services from untrusted sources, logging off, disabled and temporary rules, missing descriptions, unused and duplicate objects, management exposure and weak administrative protocols, weak crypto, default SNMP communities, cleartext and empty credential patterns, default-accept chains, logging off), a posture score and a diff of two exports. Routes `POST /v1/netcfg/analyze`, `POST /v1/netcfg/diff` (admin token), `GET /v1/netcfg/sources`; `kavachctl netcfg analyze|diff|sources`; test kind `netcfg` and 40 examples for the detection-as-code harness. ATT&CK guidance gained T1600, T1078.001 and T1040. Observation only and offline; credential values are never shown; parsers were not run against real device exports and fields marked [U] in the docs are unverified.
- Network-log analytics (docs: [network-detection.md](network-detection.md), [RESEARCH-vendors-network.md](RESEARCH-vendors-network.md)): offline Zeek (TSV and JSON), Suricata EVE, DNS query-log, AWS VPC and Azure NSG flow-log, NetFlow CSV and PAN-OS, FortiGate and Cisco ASA log subsets with 32 rules (`net-an-*`, `net-eve-*`: beaconing, long connections, scans, brute force, SMB and east-west fan-out, certificate and JA3/JA4 list checks, DGA, DNS tunnelling, NXDOMAIN storms, fast flux, exfiltration outliers, address-list contact, alert grouping, firewall deny and admin events) and an evidence timeline joining stored findings. Routes `POST /v1/net/logs`, `POST /v1/net/analyze` (admin token), `GET /v1/net/sources`, `GET /v1/net/timeline`; `kavachctl netlog analyze|sources|timeline`. ATT&CK guidance gained T1568, T1568.001, T1568.002 and T1562.004. Observation only and offline: nothing is captured, fetched, looked up or blocked; thresholds are fixed heuristics for summarising a supplied log.
- Posture, cloud and configuration analysis (observation-only, offline): F5 BIG-IP configuration format with 12 policies, 7 nginx proxy and logging policies, a versioned and operator-replaceable advisory table for BIG-IP and nginx versions (`config-advisory`, `KAVACH_CONFIG_ADVISORIES`; embedded sample entries are unverified against vendor pages), Terraform plan JSON and CloudFormation (JSON and YAML) exposure checks with 17 policies, a generic firewall and WAF rule export review (`config-firewall`, `fw-*` findings), and attack-path scoring that ranks internet exposure, vulnerable software, excess privilege and sensitive-data signals per asset (`GET /v1/exposure/attack-paths`, `POST /v1/exposure/attack-paths/evaluate`, `kavachctl exposure attack-paths`, MCP `kavach_attack_paths`). Config policies are now 186. Research and rationale in `docs/RESEARCH-vendors-posture.md`.
- Detection content and analytics (docs: [web-detection.md](web-detection.md), [RESEARCH-vendors-detection.md](RESEARCH-vendors-detection.md)): offline web access-log detection with a new `web-` content pack (49 rules, batch `web-access-v1`: injection, traversal and inclusion, command injection, framework and edge-appliance exploit probes, SSRF and metadata, scanner User-Agents, secret-file and admin-interface probes, web shell footprints); API discovery and a shadow-API check against an OpenAPI JSON you send (inventory, shadow and undocumented-but-protected endpoints, verb and query-parameter drift); built-in HTTP flood, login brute-force, credential-stuffing, path-enumeration and User-Agent-rotation detectors (`web-an-*`); authentication-log analytics (`auth-an-*`: credential stuffing, many sources against one account, velocity, success after a failure storm, impossible travel from geo fields in the log). Routes `POST /v1/web/logs`, `POST /v1/web/analyze`, `POST /v1/auth/logs` (admin token) and `GET /v1/web/sources`; `kavachctl web analyze|sources` and `kavachctl authlog analyze`. Observation only, offline: no log is fetched, no server contacted, no geo lookup, secret-looking query values redacted from evidence. Vendor and open-content research in `docs/RESEARCH-vendors-detection.md`.
- Identity, ransomware-log, exploit-intelligence and deception analytics (docs: [identity-detection.md](identity-detection.md), [ransomware-logs.md](ransomware-logs.md), [exploit-intel.md](exploit-intel.md), [tripwires.md](tripwires.md), [RESEARCH-vendors-identity-intel.md](RESEARCH-vendors-identity-intel.md)): offline Okta and Microsoft Entra sign-in and audit log analytics (`idp-an-*`: MFA push fatigue then success, password spray, impossible travel, new device then privilege change, admin role grants, MFA removal, password reset then MFA enrolment, legacy authentication, dormant account use, session reuse from two places, authentication policy weakened, application credential or consent, provider risk) on `POST /v1/idp/logs`; ransomware indicators from file-activity and backup-job logs (`rwlog-an-*`: mass rename, extension churn, entropy flags, ransom-note spread, mass delete, recovery-inhibiting commands, backup deletion and weakening, vendor malware flags, backup size spikes, backup tampering near encryption) on `POST /v1/ransom/logs`; offline import of CISA KEV (JSON or CSV) and FIRST EPSS (CSV, gzip or API JSON) files with versions and expiry on `/v1/intel/exploit-feeds`, used to mark SBOM matches, feed SSVC and weight attack-path scores with every adjustment listed; a declared tripwire registry (honey accounts, decoy values, hosts, IPs and paths) matched against uploaded logs on `/v1/deception/tripwires`. New `kavachctl idplog|ransomlog|exploitintel|tripwire` commands and seven ATT&CK techniques with guidance (T1621, T1098.001, T1098.003, T1098.005, T1556, T1556.006, T1550.004). Observation only and offline: no provider, feed or decoy is contacted, no account is locked or reset, no file content is read, and allow-listed fields only.
- Detection as code (docs: [content-testing.md](content-testing.md)): `kavachctl content test` runs fixture-driven rule tests in the new `kavach-content-tests/1` JSON-lines format (raw log lines, records, events or a generator, expected and forbidden rule ids, line-numbered diffs, JSON output, non-zero exit); `content selftest` requires every `web-*` content rule and every built-in analytic rule to fire on its own positive example and stay quiet on its own negative one (examples in `internal/edr/content_examples/`, enforced on every `go test`); `content fp-report` replays benign logs you supply (or a built-in synthetic corpus) and reports per-rule hit counts and rates with redacted samples and noisy-rule flags; `content tested-coverage` reports ATT&CK techniques covered by rules that pass their own examples. CLI only, offline, no new routes. The first self-test run found one rule that missed its own attack: `web-recon-iot-router-probe` required a literal `+` in `/shell?cd+/tmp`, but the access-log normaliser turns `+` into a space before matching, so the real probe line never fired; the pattern now accepts either.
- Gateway API front door: Setura Gateway (`zyvor.dev/setura-gateway`, GatewayClass `setura`) replaces Envoy Gateway. Helm values `envoyGateway.*` are now `seturaGateway.*`, `--envoy-gateway` is `--setura-gateway`, `ensure-envoy-gateway.sh` is `ensure-setura-gateway.sh` and `docs/envoy-gateway.md` is `docs/setura-gateway.md`. The EnvoyProxy and BackendTrafficPolicy objects are gone. Not run on a live cluster.

## v0.2.5 (2026-11-17)

Docs only; no code changes since v0.2.4.

- Docs: `-client-auth optional` and `require` verified end to end against a local server with a throwaway CA; recorded in `docs/agent-mtls.md` and `docs/verification-log.md`. Still not run on a live cluster.

## v0.2.4 (2026-11-17)

### Security
- SIEM push webhook: URL validation (http/https, blocks loopback, link-local/metadata, unspecified, multicast, and private ranges unless `KAVACH_SIEM_ALLOW_PRIVATE=1`), dial-time IP re-check against DNS rebinding, redirect checks, and 3 attempts with capped backoff that stop at shutdown.
- `scripts/deploy-remote.sh` no longer prints the admin token; it logs only that one is set and whether the lab default is in use. Behaviour otherwise unchanged.

### Content and compliance
- Validation lab: investigated the 3 remaining failing scenarios (Normal.dotm persistence, fast-flux DNS, revoked-signer module). None is detectable from the telemetry as modelled without overfitting, so no rule was added; reasons documented. Refreshed the stale top-table numbers in `docs/research-validation-lab.md` to the measured 501/504 pass, 231 detected, 0 partial, 2 missed, 0/63 benign false positives.
- Compliance framework verification pass (2026-11-17): Singapore CCoP ids now follow the official 2026 edition section numbers, Canada CCCS ids follow baseline controls 3.1-3.13 (two non-baseline controls removed), South Korea ISMS-P breach control moved to 2.11, FedRAMP CA family title corrected. Australia ISM, Japan METI/NISC, UAE IA, HKMA/PCPD, `ae-pdpl` and `hk-pdpo` stay UNVERIFIED (official sources unreachable). See [verification-log](verification-log.md).

## v0.2.3 (2026-11-17)

### Security and robustness
- Server flag `-client-auth require|optional` (default `require`); `optional` verifies a client certificate only when one is presented. The Helm chart passes it from `mtls.mode`. With `mtls.mode=required` kubelet plain-HTTPS probes still fail the handshake (documented). Not tested on live Kubernetes.
- A corrupt `<store>.incidents` file is moved to `.incidents.corrupt-<unixtime>` instead of blocking start; a corrupt credentials file still fails closed with a clear error and never prints its contents.
- Removed `KAVACH_TLS_INSECURE` and `tls.agentInsecureSkipVerify` from the chart.
- `kavachctl` accepts `KAVACH_ADMIN_TOKEN` (environment or `~/.kavach/env`) as the lowest-precedence token source.

### Content
- Content versioning: `GET /v1/content/manifest`, admin `POST /v1/content/snapshots` (cap 20), `GET /v1/content/snapshots`, `GET /v1/content/diff`, optional HMAC with `KAVACH_CONTENT_SIGN_KEY`; `kavachctl content`, MCP tools. See [content-versioning](content-versioning.md).
- Validation lab fix: pack `labfix.json` (14 `lab-` rules). Scenarios passing 486/504 to 501/504; benign controls firing 0/63; three scenarios still fail. The earlier shortfall was scenarios that never passed, not a regression.
- IOC import: admin `POST /v1/ioc/import` (dry-run by default; STIX 2.1, MISP, CSV, text), IOC aging, `GET /v1/ioc/stats`, `kavachctl ioc`. See [ioc-import](ioc-import.md).

### Console
- Theme follows the OS (system, light, dark); Browse menu moved out of the scrolling strip; phone navigation wraps; contrast and table fixes. Checked in headless Chrome on synthetic data only.

## v0.2.2 (2026-11-16)

- Competitive matrix: backlog items 21 (cloud audit logs) and 24 (offline vulnerability matching) moved from open to partial, with evidence and limits.
- Changelog: v0.2.1 section corrected.

## v0.2.1 (2026-11-16)

### Fixes
- `/v1/ml/priority`: the optional factors `dns_anomaly`, `user_behaviour`, `peer_outlier` and `rule_fatigue` now influence score, coverage and the factor list (they were computed after the weighted sum and dropped). Regression test `TestMLExtFactorsReachPriorityScore`.
- CI: race job timeout raised from 15 to 30 minutes.
- Docs: full accuracy pass (see `docs/verification-log.md`).

## v0.2.0 (2026-11-16)

Twelve commits after `v0.1.0`, plus the merge of the `feat/observability-attack-compliance` branch.

### Content

- Unix content pack `ux2-*` for Linux, macOS, container and Kubernetes depth, with new validation scenarios (`val3`) and an extended benign corpus.
- Sigma importer v2: quantifiers, wildcards, `windash` and `base64offset` modifiers, authentication fields, regex safety, derived test samples, a noisy-rule guard, an admin dry-run route and Sigma export with a round trip. See [sigma-import](sigma-import.md).
- Cloud and SaaS audit-log rule pack `cld-` (batch `cloud-audit-v1`, 159 rules); see Cloud below.

### Inspector

- New analyzers: .NET, OneNote and extension or package files.
- Email-extra analyzer: ATT&CK T1566 tags, hidden links, QR hints, defanged-link restoration and a basic `.msg` detector.
- Report clustering and SARIF export (API only; no console control). See [artifact-analyzers](artifact-analyzers.md) and [url-email-inspection](url-email-inspection.md).

### Models

- No new model code after `v0.1.0`. The Models page gained four tabs, listed under Console.

### Reporting

- No new reporting features after `v0.1.0`; see Exposure for the new exposed-assets report.

### Exposure

- Offline software exposure reporting: CycloneDX and SPDX 2.x SBOM ingestion, operator advisory import (Kavach format, OSV, CISA KEV) and a ranked exposed-assets report. Nothing is fetched from the network; the built-in advisory set is a five-entry labelled sample. Optional exposure factor in `/v1/ml/priority` behind `KAVACH_EXPOSURE_PRIORITY=1`. See [exposure](exposure.md).
- `kavachctl` commands for the exposure report, advisories and SBOMs, with a parity test.

### Cloud

- Cloud and SaaS audit-log detection: `POST /v1/cloud/audit/events` (admin token) normalises AWS CloudTrail, Azure (Activity Log, Entra sign-in and audit), GCP Cloud Audit Logs, Okta System Log and Microsoft 365 records into events the existing rule engine evaluates; `GET /v1/cloud/audit/sources`; `kavachctl cloudaudit sources`. Push-only: Kavach calls no cloud API. Field shapes come from public provider documentation and were not replayed against real tenant exports. See [cloud-audit](cloud-audit.md).

### Console

- Command palette lookups (`host`, `cve`, `ioc`, `rule`, `case`, `finding`, `technique`, `huntpack`) and actions; sortable tables with column toggle and CSV/JSON export; per-page saved views kept in browser `localStorage`.
- Models page: four new tabs (DNS tunneling, Users, Peers, Alert fatigue) and a Priority factor reference; per-type learned events render correctly instead of `[object Object]`.
- Inspector page: URL, Email and Lockfile modes (the server already supported them).
- Light-theme contrast fixes (`--text-tertiary`, tags) and a `--danger-text` token.
- Static dashboard tests: every page resolves, inline script parses, Models and Inspector tabs have panes, text-token contrast, usability safety rules.
- Console QA notes added. Dark theme and phone width of the new features are unverified in a browser. See [console](console.md) and [console-qa](console-qa.md).

### CLI and MCP

- Surface parity work: `kavachctl` commands and read-only MCP tools for routes that lacked them, a GET-route parity test, and a CLI reference. See [cli-reference](cli-reference.md).
- `kavachctl` exposure, Sigma and cloud-audit commands; MCP tools for Sigma import and export.

### Security

- Security review hardening: route-walk authentication tests, request body caps, bounded in-memory state and new fuzz targets. See [security-review](security-review.md).

### CI

- Race-detector job timeout raised to 30 minutes because the `edr` test suite exceeds the 10-minute default; the non-race job runs `go test ./...`. See [testing](testing.md).

## v0.1.0

First tagged release. About 310 commits between 2026-11-12 and 2026-11-16. Summarised by area; follow the linked docs for detail and limits.

### Content

- Data-driven detection content framework with a seed pack and validation harness, then packs: macOS (136 rules), behavioural IOA (153), Windows, Linux A1 (170), cloud-v1 (195) with 33 cloud and container hunt packs, regional threat landscape, gap closers (`gaps-v1`, gap2 with 97 `gp2-*` rules), plus a telemetry pack. Registry, DNS, auth and module event types were wired into the rules, with a literal prefilter.
- Extended ATT&CK hunt pack library, curated query library, advisory guidance catalogue and report templates.
- Customer-authored content lifecycle with a Sigma-subset importer; detection rule health and lifecycle (metrics, testing shadow mode, hash-chained history).
- Benign false-positive corpus guard (51 rules tuned); ATT&CK mapping fixes.
- Content versioning and a telemetry blind-spot report; 60 public adversary profiles with a coverage API; adversary-technique similarity.
- Detection validation lab (synthetic scenario replay, per-technique scoring) and continuous control validation with regression diffs. See [content-framework](content-framework.md), [rule-health](rule-health.md), [research-validation-lab](research-validation-lab.md).

### Inspector

- Artifact inspector contract, analyzer registry and limits; file analyzers (PE, ELF, Mach-O, OOXML, PDF, OLE2, archives, LNK, ISO, VBA macros), script and command-line deobfuscation, byte-pattern rule engine (151 rules), domain inspector (offline DGA scorer), configuration assessment (150 embedded policies), lockfile SCA analyzer, URL and email inspectors, obfuscation statistics, similarity hashing (kavach-ctph, kavach-lsh) with a Similar submissions view. See [artifact-analyzers](artifact-analyzers.md).

### Models

- Fleet-learned local models: process lineage, command similarity, hour-of-week baselines, beaconing, draft-rule synthesis and priority fusion; later DNS tunneling and DGA, user baseline, peer outliers and alert fatigue. Provenance-graph stories, metadata-only ransomware behaviour scoring, TTP similarity and next-technique hints, each with synthetic evaluation and stated limits. See [local-models](local-models.md), [research-provenance](research-provenance.md), [research-ransomware](research-ransomware.md), [research-ttp](research-ttp.md).
- Analyst feedback loop: hash-chained verdicts and per-rule precision.

### Reporting

- Executive posture report, findings export, SIEM and standards export (OCSF, ECS, CEF, LEEF, Splunk HEC, STIX 2.1, ATT&CK layer).
- Compliance evidence: 18 framework catalogs and 230 controls scored per control with an honest "not observable" state, CERT-In clock, regional incident-reporting clocks, posture trend, executive digest and auditor evidence bundle.
- Scheduled pull-only reports, fleet SLO views, scheduled detections with hunt quotas and expiring exceptions, attack chains, case workflow with templates and SLAs, offline evidence import. See [compliance-evidence](compliance-evidence.md), [posture-reports](posture-reports.md), [regional-reporting](regional-reporting.md), [siem-export](siem-export.md).

### Exposure

- Software inventory, vulnerability management and CycloneDX SBOM export; opt-in CISA KEV and OSV feeds; SSVC prioritisation with an opt-in EPSS feed; worldwide CERT advisory feeds with inventory correlation; Spotlight-style posture (asset criticality, drift). See [vuln-feeds](vuln-feeds.md), [vuln-priority](vuln-priority.md), [cert-feeds](cert-feeds.md).

### Cloud

- Cloud-v1 content pack and cloud and container hunt packs, container visibility, and cloud posture ledgers. No native cloud audit-log ingestion yet (added in v0.2.0).

### Console

- Initial Netra-sister console, then pages for every area above: Search, Models, Inspector, Provenance, Ransomware behaviour, TTP similarity, Regulatory clocks, CERT advisories, Adversaries, Rule health, Export, Content library, Coverage, Sequence hunt, Vulnerability priority, Feedback, Attack chains, Automation, Reports and SLO, Content versions, Syslog, Competitive, Posture trend, Executive digest and Auditor bundle. Command palette, `g` shortcuts and hash routing. Finance, Sectors and eBPF pages. See [console](console.md).

### CLI and MCP

- `kavachctl` (grouped commands, watch, doctor, completion, table views) and the `kavach-mcp` stdio server, with read-only MCP tools for most areas above. See [kavachctl](kavachctl.md), [mcp-integration](mcp-integration.md), [cli-reference](cli-reference.md).

### Security

- Metadata-only collection by design, HttpOnly session cookie, signed alert webhooks, hash-chained journal and verdict logs, data governance (inventory, retention, redaction, subject lookup), opt-in agentless syslog listener, agent mTLS. See [agent-mtls](agent-mtls.md), [security-review](security-review.md).

### CI

- Go test and vet workflows, a Docker build, an Envoy Gateway front door, a persistent TLS cert Secret for redeploys, GitHub Pages docs site, route-coverage and docs-index tests, and a docs count and index guard. See [testing](testing.md), [deploy-remote](deploy-remote.md).

## Not covered here

Observation boundary: response, containment and blocking are out of scope by design and are not planned; see [competitive-analysis](competitive-analysis.md).
