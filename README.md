<p align="center"><img src="internal/edr/static/kavach-mark.svg" alt="Kavach" width="72" height="72"></p>

<h1 align="center">Kavach.</h1>

<p align="center"><b>Security without compromise.</b><br>
Observation-first endpoint, cloud, and AI security by <a href="https://zyvor.dev">ZYVOR</a>, sister to <a href="https://github.com/zyvorai/zyvor-netra">Netra</a>.</p>

<p align="center">
  <a href="https://github.com/zyvorai/zyvor-kavach/actions/workflows/ci.yml"><img src="https://github.com/zyvorai/zyvor-kavach/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://zyvorai.github.io/zyvor-kavach/"><img src="https://img.shields.io/badge/Docs-zyvorai.github.io-0071e3" alt="Docs"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Zyvor%20Production%20v2.0-6e6e73" alt="License"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white" alt="Go"></a>
  <img src="https://img.shields.io/badge/Mode-observation%20only-34c759" alt="Observation only">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="https://zyvorai.github.io/zyvor-kavach/">Docs</a> ·
  <a href="docs/tutorial.md">Tutorial</a> ·
  <a href="docs/screenshots.md">Screenshots</a> ·
  <a href="#operator-surfaces">Surfaces</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#pricing">Pricing</a> ·
  <a href="docs/Kavach-Client-Overview.pdf">Client overview (PDF)</a>
</p>

<p align="center">
  <img src="docs/social/kavach-hero-dark.jpg" alt="Kavach — Security without compromise" width="100%">
</p>

<p align="center">
  <img src="docs/screenshots/overview-dark.jpg" alt="Kavach console overview: findings, fleet, detections per hour and severity split" width="49%">
  <img src="docs/screenshots/risk-dark.jpg" alt="Kavach console risk page: fleet risk dial, hosts by band and riskiest hosts" width="49%">
  <img src="docs/screenshots/attack-matrix-dark.jpg" alt="Kavach console ATT&amp;CK matrix with observed techniques highlighted" width="49%">
  <img src="docs/screenshots/process-tree-dark.jpg" alt="Kavach finding drawer showing the process tree behind a flagged process" width="49%">
</p>

<sub>The console, on synthetic data. [More screenshots](docs/screenshots.md), including the light theme.</sub>

<h3 align="center">Detect and report. Never contain.</h3>

| | |
|---|---|
| **Observation only** | Findings, fleet, hunt and AI assist. Containment stays a request ledger: nothing is blocked, killed or isolated. |
| **One console, a CLI and agents** | A quiet investigate console, `kavachctl`, and an MCP server for agents. Sign in with the shared token, or give each person their own login and role ([auth](docs/auth.md)). |
| **Finance and sectors** | Banks, insurance, public fleets, industry, space and eBPF. Observe only. |
| **Cloud, exposure, e-mail** | You send audit logs, SBOMs and messages; Kavach reads them offline and reports. It never calls a cloud API, scans a host or fetches a link. |

→ **[Product docs & story](https://zyvorai.github.io/zyvor-kavach/)**

---

## Quickstart

**Install the dependencies in one step** (Debian or Ubuntu; uses `sudo`):

```bash
git clone https://github.com/zyvorai/zyvor-kavach.git && cd zyvor-kavach
./scripts/install-deps.sh
```

It installs git, openssl, Go, Helm and kubectl; tools that are already new enough are left alone, and downloads are checked against their published SHA-256. It does not create a Kubernetes cluster or install Docker or Podman. Installing more than one Zyvor product? See [Install the whole stack](https://github.com/zyvorai/zyvor-kairon/blob/main/docs/guides/install-the-stack.md).

Run from source (from the checkout):

```bash
mkdir -p ~/.kavach
[ -s ~/.kavach/api-key ] || (umask 077; openssl rand -hex 24 > ~/.kavach/api-key)   # random token, made once
export KAVACH_TOKEN="$(cat ~/.kavach/api-key)"

go run ./cmd/kavach -mode server -listen 127.0.0.1:8099
```

The token must be at least 8 characters (a warning is logged under 16). State is written under `./data/` (`-state` moves it).
`go test ./...` runs the full suite; the race variant is `go test -race -timeout 30m ./...` ([testing.md](docs/testing.md)).

Second terminal:

```bash
export KAVACH_TOKEN="$(cat ~/.kavach/api-key)"
go run ./cmd/kavach -mode agent -url http://127.0.0.1:8099
go build -o bin/kavachctl ./cmd/kavachctl
KAVACH_URL=http://127.0.0.1:8099 ./bin/kavachctl status
open http://127.0.0.1:8099/   # sign in: username admin, password = the token (or a console user, see docs/auth.md)
cat ~/.kavach/api-key         # prints the token
```

### Install on Kubernetes (Helm)

No public Kavach image is published, so build one and load it where the cluster can run it. On a k3s node, with Docker, from the checkout:

```bash
docker build -t kavach:local .
docker save kavach:local | sudo k3s ctr -n k8s.io images import -
helm upgrade --install kavach ./helm/kavach -n kavach-system --create-namespace \
  --set image.repository=docker.io/library/kavach --set image.tag=local \
  --set agent.enabled=false --wait
```

This installs the controller and console on NodePort `30899` (`https://<node-ip>:30899/`, self-signed certificate). With Podman, build and save the image as `docker.io/library/kavach:local`. On another cluster, push the image to your registry and set `image.repository` and `image.tag` to match. The node agent needs its own image and stays off here.

### Console password

Sign in as `admin`. The password is the console token; there is no fixed default. Read it with the command for your install (default names; use yours if you changed them):

| Install | Command |
|---|---|
| Quick start above (from source) | `cat ~/.kavach/api-key` |
| Helm (random on the first install unless `auth.token` is set) | `kubectl -n kavach-system get secret kavach-auth -o jsonpath='{.data.token}' \| base64 -d; echo` |
| `scripts/deploy-remote.sh` (on the deployed host) | `cat ~/.kavach/admin-token` |

To give people their own sign-ins instead of sharing the token, create console users with `POST /v1/users` ([auth.md](docs/auth.md)).

Check it end to end:

```bash
curl -s http://127.0.0.1:8099/readyz                                   # public probe
curl -s -H "Authorization: Bearer $KAVACH_TOKEN" http://127.0.0.1:8099/v1/summary
./bin/kavachctl doctor                                                 # URL, token, probes, auth, TLS hint
```

---

## Deploy

**Local**

```bash
export KAVACH_TOKEN="$(cat ~/.kavach/api-key)"
# a non-loopback listener needs TLS
go run ./cmd/kavach -mode server -listen 0.0.0.0:8099 -tls-cert tls.crt -tls-key tls.key
```

**Kubernetes lab** (run the test gates first, see [deploy-remote.md](docs/deploy-remote.md); the script does not run tests itself)

```bash
go test -race -timeout 30m ./... && go test ./... && go vet ./...
KAVACH_ADMIN_TOKEN='use-a-real-secret' ./scripts/deploy-remote.sh user@host --k8s --setura-gateway
# NodePort  → https://HOST:30899/
# Setura    → https://kavach.HOST.sslip.io:30943/
```

→ [Tutorial](docs/tutorial.md) · [Remote deploy](docs/deploy-remote.md) · [Setura Gateway](docs/setura-gateway.md) · [mTLS](docs/agent-mtls.md)

---

## Operator surfaces

| Surface | |
|---------|--|
| **Console** | Sign in as `admin` with the controller token as password ([read it](#console-password)), or as a console user with their own password and an analyst or viewer role; every person has an Account page for their password and sign-ins — [console.md](docs/console.md), [auth.md](docs/auth.md) |
| **kavachctl** | `status` · `doctor` · `watch` · `findings` · `export` · `exposure` · `fleet slo` · `finance` · `sectors` · `ebpf` — [kavachctl.md](docs/kavachctl.md), [cli-reference.md](docs/cli-reference.md) |
| **Finance** | Banks, UPI, insurance, IRDAI — never freezes money — [finance.md](docs/finance.md) |
| **Sectors** | Rail, fleets, industry, space — never immobilizes — [sectors.md](docs/sectors.md) |
| **eBPF** | Observe-only CO-RE — [ebpf.md](docs/ebpf.md) |
| **Observe** | ATT&CK matrix · compliance grade · live SSE · Prometheus — [observability.md](docs/observability.md) |
| **MCP** | Agent tooling over stdio, or optionally HTTP with a bearer token: 437 read-only tools (512 with `KAVACH_MCP_ALLOW_MUTATIONS=true`, measured at this commit), toolsets and tool search, host and finding resources, and writes attributed to `KAVACH_MCP_ACTOR` — [mcp-integration.md](docs/mcp-integration.md) |
| **AI** | `POST /v1/ai/investigate` gathers the evidence for one finding and keeps only claims that cite it; an optional model step cannot add an uncited claim — [ai-investigate.md](docs/ai-investigate.md) |
| **Linux agent** | Opt-in signals: process exits, unusual libraries, connection five-tuples, and AI agents and MCP servers on the host (`-report-ai-agents`, the `ai-agents` rule pack). Undelivered signals survive a restart. Exit codes and short-lived processes from the kernel with `-ebpf-exits` (build tag `kavachbpf`) — [telemetry-types.md](docs/telemetry-types.md), [ebpf.md](docs/ebpf.md) |
| **Cloud** | CloudTrail, Azure, GCP, Okta, M365 audit-log detection from logs you POST — [cloud-audit.md](docs/cloud-audit.md) |
| **Web / auth logs** | Offline access-log attack detection (49 `web-` rules), API discovery and shadow-API check against an OpenAPI JSON you send, flood and credential-stuffing summaries, impossible travel from your own geo fields — [web-detection.md](docs/web-detection.md) |
| **Detection as code** | `kavachctl content test` runs fixture-driven rule tests (`kavach-content-tests/1`), `content selftest` requires every `web-` and built-in analytic rule to fire on its own positive example and stay quiet on its negative one, `content fp-report` replays benign logs you supply and flags noisy rules, `content tested-coverage` maps ATT&CK techniques to rules that pass their examples, all offline — [content-testing.md](docs/content-testing.md) |
| **Identity / ransomware logs, exploit intel, tripwires** | Offline Okta and Entra log analytics (MFA fatigue, spray, role grants, session reuse), ransomware indicators from file-activity and backup-job logs, CISA KEV and EPSS file import that weights SBOM findings and attack paths, declared decoys matched against your logs — [identity-detection.md](docs/identity-detection.md), [ransomware-logs.md](docs/ransomware-logs.md), [exploit-intel.md](docs/exploit-intel.md), [tripwires.md](docs/tripwires.md) |
| **Exposure** | SBOM-based software exposure, offline, SAMPLE advisories until you import data — [exposure.md](docs/exposure.md) |
| **E-mail / URL** | Parse-only analyzers, no fetching — [url-email-inspection.md](docs/url-email-inspection.md) |
| **Telemetry / syslog** | Typed events and an opt-in agentless syslog listener — [telemetry-types.md](docs/telemetry-types.md), [syslog-listener.md](docs/syslog-listener.md) |
| **SIEM** | Pull export (OCSF, ECS, CEF, LEEF, Splunk HEC, STIX, Navigator) with cursors; optional push sink — [siem-export.md](docs/siem-export.md) |
| **State** | Every on-disk file, reset and backup — [persistence-files.md](docs/persistence-files.md) |

```bash
./bin/kavachctl finance summary
./bin/kavachctl sectors public-vehicles
./bin/kavachctl ebpf health
./bin/kavachctl exposure report                       # after PUT /v1/exposure/sboms/{host}
./bin/kavachctl export findings --format ocsf         # SIEM pull export with cursor paging
```

---

## Architecture

```text
  Browser / kavachctl / MCP / SIEM
              │
              ▼
     ┌───────────────────┐
     │  kavach controller │  HTTPS :30899 / Setura :30943
     │  findings · AI Hub │  Apple.com console · /v1/*
     │  eBPF platform API │
     └─────────┬──────────┘
               │ bearer / session / optional mTLS
     ┌─────────▼──────────┐      ┌────────────────┐
     │  kavach agent      │      │ Netra poller /  │
     │  /proc · eBPF pins │      │ netra-bridge    │
     └───────────────────┘      └────────────────┘
```

→ [architecture.md](docs/architecture.md)

---

## Docs

| | |
|--|--|
| [Site](https://zyvorai.github.io/zyvor-kavach/) | Story + full guides |
| [Tutorial](docs/tutorial.md) | First hour |
| [Use cases](docs/use-cases.md) | SOC, hunt, XDR |
| [Auth](docs/auth.md) | The shared token, console users and roles, personal API tokens |
| [Roadmap](docs/ROADMAP.md) | Planned features (OIDC and full RBAC, Postgres, Netra XDR, GuestKit, K8s, India finance, AI/hunt) |
| [Testing](docs/testing.md) | Unit, race, smoke, lab |
| [Security review](docs/security-review.md) | What was reviewed, accepted risks, gaps |
| [OpenAPI](docs/openapi.yaml) | HTTP contract |
| [Docs index](docs/index.md) | Every document by area |

```bash
go test -race -timeout 30m ./...   # CI race job (the edr package needs more than the default 10m)
go test ./...                      # full corpora, no race detector
```

---

## Honest limits

- Observation only: findings, ledgers and exports. Containment, RTR and similar APIs append request ledgers; nothing is enforced.
- Detection and similarity numbers come from **synthetic corpora** and heuristics; they are not a guarantee against real attacks.
- Reporting-regime clocks, compliance scores and framework catalogs are informational evidence, not legal advice or a certification; some items remain unverified ([verification-log.md](docs/verification-log.md)).
- The embedded advisory set used for exposure is a small SAMPLE. SIEM mappings and syslog parsers were tested with fixtures, not live vendor systems. The eBPF programs all compile and pass the kernel verifier, and the exit sensor was run on one Linux 7.0 x86-64 kernel; the exec, file, privilege and network programs were each attached once on that kernel by the opt-in `-ebpf-sensors` loaders, but not on other kernels or architectures, under load, or inside a full agent run ([ebpf.md](docs/ebpf.md)).
- Single controller replica with file-backed state. Console users have two roles (analyst, viewer); single sign-on and the other built-in roles are not done. See [ROADMAP](docs/ROADMAP.md) for planned improvements.

---

## Pricing

A commercial licence is required to run Kavach in production; a 30-day trial key is available for evaluation. A production licence is priced per endpoint per year: INR including 18% GST in India, US dollars excluding tax elsewhere:

| Plan | India (INR incl. 18% GST) | Worldwide (USD excl. tax) | Minimum |
|---|---|---|---|
| Kavach Pro | INR 3,999 per endpoint per year | USD 40 per endpoint per year | 25 endpoints (INR 99,975 / USD 1,009) |
| Kavach Enterprise | INR 6,499 per endpoint per year | USD 66 per endpoint per year | 100 endpoints (INR 649,900 / USD 6,557) |

A server counts as 3 endpoints. Volume: 256-499 endpoints -10%, 500-999 -15%, 1,000+ -20%. Multi-year: 2 years -5%, 3 years -10%. Volume and multi-year together are capped at 25%. Kavach detects and reports only; it never contains or blocks. After payment you receive a GST invoice (India) or a US-dollar invoice, and the Zyvor team issues your licence and onboarding help. A 30-day trial key is available for production evaluation. Buy or get a quote: [zyvor.dev/buy](https://zyvor.dev/buy#kavach) (online payment opens shortly). Prices: INR incl. 18% GST in India; US dollars excl. tax elsewhere (VAT, GST or sales tax added where applicable). Pay online by UPI, card or netbanking where a buy page exists; international cards work (charged in rupees). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo. Custom pricing: contact [sales@zyvor.dev](mailto:sales@zyvor.dev).

---

## Licence key (30-day trial)

**Free, with no order** ([Kavach Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

Kavach verifies a signed licence key (`ZYV1.`) offline against a public key built into the binary; nothing is sent to Zyvor. A 30-day trial key from [sales@zyvor.dev](mailto:sales@zyvor.dev) applies to the paid production licence and support. Enforcement is soft: nothing is disabled when a trial or licence ends or when there is no key. Set `KAVACH_LICENCE_KEY` or put the key in `./data/licence.key` (or the file named by `KAVACH_LICENCE_FILE`). The status (`licensed`, `trial`, `licence_expired`, `unlicensed`, `invalid`) is logged at server start and returned as `licence` by `GET /v1/sensor`.

## License

Zyvor Production Licence v2.0. A 30-day trial is available on request from sales@zyvor.dev (a paid evaluation Order at no charge); production and any other use needs a paid Order under the Zyvor Production Licence v2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

**Repo:** https://github.com/zyvorai/zyvor-kavach
