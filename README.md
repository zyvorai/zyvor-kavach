<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/social/kavach-banner-dark.png">
  <img src="docs/social/kavach-banner-light.png" width="840" alt="Kavach: detect and report, never contain. Endpoint, cloud and AI security.">
</picture>

[![CI](https://github.com/zyvorai/zyvor-kavach/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-kavach/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-kavach?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-kavach/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](docs/index.md) &nbsp;·&nbsp; [Tutorial](docs/tutorial.md) &nbsp;·&nbsp; [Website](https://zyvorai.github.io/zyvor-kavach/) &nbsp;·&nbsp; [Pricing](#pricing)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.jpg">
  <img src="docs/screenshots/overview-light.jpg" alt="Kavach console overview: findings, fleet, detections per hour and severity split (synthetic data)." width="100%">
</picture>

*The console, on synthetic data. [More screenshots](docs/screenshots.md).*

Observation-first endpoint, cloud and AI security, sister to [Netra](https://github.com/zyvorai/zyvor-netra). Containment stays a request ledger: nothing is blocked, killed or isolated.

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

The password is the console token; for this setup, `cat ~/.kavach/api-key`. Check it with `./bin/kavachctl doctor`.

Kubernetes (Helm), console passwords per install type and remote deploy: [docs/guide.md](docs/guide.md#install-on-kubernetes-helm).

<a id="operator-surfaces"></a>

## What you get

| Feature | What it does |
|---|---|
| **Observation only** | Findings, fleet, hunt and AI assist. [Use cases](docs/use-cases.md) |
| **Console, CLI and agents** | A quiet investigate console, `kavachctl`, and an MCP server for agents. Shared token, or a login and role per person. [Auth](docs/auth.md) |
| **Linux agent** | Opt-in signals including process exits, unusual libraries, connection five-tuples, and AI agents and MCP servers on the host. [Telemetry](docs/telemetry-types.md) |
| **Cloud, exposure, e-mail** | You send audit logs, SBOMs and messages; Kavach reads them offline and reports. It never calls a cloud API, scans a host or fetches a link. |
| **Finance and sectors** | Banks, insurance, public fleets, industry, space and eBPF. Observe only. [Finance](docs/finance.md) · [Sectors](docs/sectors.md) |
| **SIEM export** | OCSF, ECS, CEF, LEEF, Splunk HEC, STIX and Navigator. [Export](docs/siem-export.md) |

## How it works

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

## Honest limits

- Observation only: findings, ledgers and exports. Containment, RTR and similar APIs append request ledgers; nothing is enforced.
- Detection and similarity numbers come from **synthetic corpora** and heuristics; they are not a guarantee against real attacks.
- Reporting-regime clocks, compliance scores and framework catalogs are informational evidence, not legal advice or a certification; some items remain unverified ([verification-log.md](docs/verification-log.md)).
- The embedded advisory set used for exposure is a small SAMPLE. SIEM mappings and syslog parsers were tested with fixtures, not live vendor systems. The eBPF programs all compile and pass the kernel verifier, and the exit sensor was run on one Linux 7.0 x86-64 kernel; the exec, file, privilege and network programs were each attached once on that kernel by the opt-in `-ebpf-sensors` loaders, but not on other kernels or architectures, under load, or inside a full agent run ([ebpf.md](docs/ebpf.md)).
- Single controller replica with file-backed state. Console users have two roles (analyst, viewer); single sign-on and the other built-in roles are not done. See [ROADMAP](docs/ROADMAP.md) for planned improvements.

## Documentation

| Topic | Pages |
|---|---|
| Start | [Tutorial](docs/tutorial.md) · [Install, deploy and surfaces](docs/guide.md) · [Docs index](docs/index.md) |
| Operate | [Console](docs/console.md) · [kavachctl](docs/kavachctl.md) · [MCP](docs/mcp-integration.md) · [eBPF](docs/ebpf.md) |
| Trust | [Security review](docs/security-review.md) · [Testing](docs/testing.md) · [OpenAPI](docs/openapi.yaml) |
| Background | [Roadmap](docs/ROADMAP.md) · [Client overview (PDF)](docs/Kavach-Client-Overview.pdf) |

## Pricing

Kavach is free to evaluate for 60 days (no production use), and free for your own internal operations on up to 3 nodes, production included, under the [Free Use Addendum](FREE-USE-ADDENDUM.md). Beyond that, a commercial licence is required. A production licence is priced per endpoint per year: INR including 18% GST in India, US dollars excluding tax elsewhere:

| Plan | India (INR incl. 18% GST) | Worldwide (USD excl. tax) | Minimum |
|---|---|---|---|
| Kavach Pro | INR 3,999 per endpoint per year | USD 40 per endpoint per year | 25 endpoints (INR 99,975 / USD 1,009) |
| Kavach Enterprise | INR 6,499 per endpoint per year | USD 66 per endpoint per year | 100 endpoints (INR 649,900 / USD 6,557) |

A server counts as 3 endpoints. Volume: 256-499 endpoints -10%, 500-999 -15%, 1,000+ -20%. Multi-year: 2 years -5%, 3 years -10%. Volume and multi-year together are capped at 25%. Kavach detects and reports only; it never contains or blocks. After payment you receive a GST invoice (India) or a US-dollar invoice, and the Zyvor team issues your licence and onboarding help. A 30-day trial key is available for production evaluation. Buy or get a quote: [zyvor.dev/buy](https://zyvor.dev/buy#kavach) (online payment opens shortly). Prices: INR incl. 18% GST in India; US dollars excl. tax elsewhere (VAT, GST or sales tax added where applicable). Pay online by UPI, card or netbanking where a buy page exists; international cards work (charged in rupees). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo. Custom pricing: contact [sales@zyvor.dev](mailto:sales@zyvor.dev).

## Licence key (30-day trial)

**Free, with no order** ([Kavach Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

Kavach verifies a signed licence key (`ZYV1.`) offline against a public key built into the binary; nothing is sent to Zyvor. A 30-day trial key from [sales@zyvor.dev](mailto:sales@zyvor.dev) applies to the paid production licence and support. Enforcement is soft: nothing is disabled when a trial or licence ends or when there is no key. Set `KAVACH_LICENCE_KEY` or put the key in `./data/licence.key` (or the file named by `KAVACH_LICENCE_FILE`). The status (`licensed`, `trial`, `licence_expired`, `unlicensed`, `invalid`) is logged at server start and returned as `licence` by `GET /v1/sensor`.

## License

Zyvor Production Licence v2.0. Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

**Repo:** https://github.com/zyvorai/zyvor-kavach
