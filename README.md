<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="Kavach: detect and report first. Endpoint, cloud and AI security.">

<p align="center"><b>Security you can deploy without fearing it: it observes and reports, and never kills, isolates or contains.</b></p>

[![CI](https://github.com/zyvorai/zyvor-kavach/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-kavach/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-kavach?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-kavach/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](docs/index.md) &nbsp;·&nbsp; [Tutorial](docs/tutorial.md) &nbsp;·&nbsp; [Website](https://zyvorai.github.io/zyvor-kavach/) &nbsp;·&nbsp; [Pricing](#licence)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.jpg">
  <img src="docs/screenshots/overview-light.jpg" alt="Kavach console overview: findings, fleet, detections per hour and severity split (synthetic data)." width="100%">
</picture>

*The console, on synthetic data. [More screenshots](docs/screenshots.md).*

Observation-first endpoint, cloud and AI security, sister to [Netra](https://github.com/zyvorai/zyvor-netra). Out of the box nothing is blocked, killed or isolated. A host's operator can turn on two things there: [response actions](docs/response.md), which kill a process or isolate the host on an approved order, and [blocking risky AI agent actions](docs/agent-tool-blocking.md), by a tool-call hook (a guardrail against mistakes, not a security boundary) or by kernel rules that keep agent sessions away from credential and agent settings files.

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
cat ~/.kavach/api-key         # prints the token
```

Open <http://127.0.0.1:8099/> and sign in as `admin` with the token as the password (or as a [console user](docs/auth.md)). Check the setup with `./bin/kavachctl doctor`.

No container image or chart is published yet: for Kubernetes you build the image from source. Kubernetes (Helm), console passwords per install type and remote deploy: [docs/guide.md](docs/guide.md#install-on-kubernetes-helm).

<a id="operator-surfaces"></a>

## What you get

<table>
<tr>
<td width="50%" valign="top">

**Observation only**<br>
Findings, fleet, hunt and AI assist. [Use cases](docs/use-cases.md)

</td>
<td width="50%" valign="top">

**Console, CLI and agents**<br>
A quiet investigate console, `kavachctl`, and an MCP server for agents. Shared token, or a login and role per person. [Auth](docs/auth.md)

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Linux agent**<br>
Opt-in signals including process exits, unusual libraries, connection five-tuples, and AI agents and MCP servers on the host. [Telemetry](docs/telemetry-types.md). macOS and Windows have much less: [platforms](docs/platforms.md)

</td>
<td width="50%" valign="top">

**Cloud, exposure, e-mail**<br>
You send audit logs, SBOMs and messages; Kavach reads them offline and reports. It never calls a cloud API, scans a host or fetches a link.

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Finance and sectors**<br>
Banks, insurance, public fleets, industry, space and eBPF. Observe only. [Finance](docs/finance.md) · [Sectors](docs/sectors.md)

</td>
<td width="50%" valign="top">

**SIEM export**<br>
OCSF, ECS, CEF, LEEF, Splunk HEC, STIX and Navigator. [Export](docs/siem-export.md)

</td>
</tr>
</table>

## How it works

```mermaid
flowchart TB
  C["browser, kavachctl,<br/>MCP, SIEM"] <--> K["kavach controller<br/>findings, AI Hub, /v1/*"]
  A["kavach agent<br/>/proc, eBPF pins"] -- "bearer / session / optional mTLS" --> K
  N["Netra poller /<br/>netra-bridge"] --> K
  K --> R["reports, exports,<br/>containment request ledger"]
  K -. "approved orders,<br/>hosts that opted in" .-> A
```

The controller serves HTTPS on `:30899` (Setura `:30943`). [architecture.md](docs/architecture.md)

## Honest limits

- Observation first: findings, ledgers and exports. The containment, RTR and similar APIs append request ledgers that nothing enforces. [Response actions](docs/response.md) (kill a process, isolate a host) are off by default, ordered by a person, and do not defend against someone who already has root on the host. Other than them, what can refuse an action are the two opt-in forms of [AI agent blocking](docs/agent-tool-blocking.md): the tool-call hook, a guardrail against mistakes and not a security boundary, and kernel (BPF LSM) rules on agent sessions' access to credential and agent settings files, which is not a sandbox.
- Detection and similarity numbers come from **synthetic corpora** and heuristics; they are not a guarantee against real attacks.
- Reporting-regime clocks, compliance scores and framework catalogs are informational evidence, not legal advice or a certification; some items remain unverified ([verification-log.md](docs/verification-log.md)).
- The embedded advisory set used for exposure is a small SAMPLE. SIEM mappings and syslog parsers were tested with fixtures, not live vendor systems. The eBPF programs all compile and pass the kernel verifier, and the exit sensor was run on one Linux 7.0 x86-64 kernel; the exec, file, privilege and network programs were each attached once on that kernel by the opt-in `-ebpf-sensors` loaders, and the chart's agent loaded all of them on one Linux 6.8 arm64 kernel in a throwaway VM; other kernels can differ ([ebpf.md](docs/ebpf.md)).
- Single controller replica with file-backed state. Console users have two roles (analyst, viewer); single sign-on and the other built-in roles are not done. See [ROADMAP](docs/ROADMAP.md) for planned improvements.

## Documentation

| Topic | Pages |
|---|---|
| Start | [Tutorial](docs/tutorial.md) · [Install, deploy and surfaces](docs/guide.md) · [Docs index](docs/index.md) |
| Operate | [Console](docs/console.md) · [kavachctl](docs/kavachctl.md) · [MCP](docs/mcp-integration.md) · [eBPF](docs/ebpf.md) |
| Trust | [Security review](docs/security-review.md) · [Testing](docs/testing.md) · [OpenAPI](docs/openapi.yaml) |
| Background | [Roadmap](docs/ROADMAP.md) · [Client overview (PDF)](docs/Kavach-Client-Overview.pdf) |

## Licence key (30-day trial)

Kavach verifies a signed licence key (`ZYV1.`) offline against a public key built into the binary; nothing is sent to Zyvor. A 30-day trial key from [sales@zyvor.dev](mailto:sales@zyvor.dev) applies to the paid production licence and support. Enforcement is soft: nothing is disabled when a trial or licence ends or when there is no key. Set `KAVACH_LICENCE_KEY` or put the key in `./data/licence.key` (or the file named by `KAVACH_LICENCE_FILE`). The status (`licensed`, `trial`, `licence_expired`, `unlicensed`, `invalid`) is logged at server start and returned as `licence` by `GET /v1/sensor`.

## Licence

**Free** on up to 3 nodes for your own use, production included.\
**Free to evaluate** for 60 days on any number of nodes (not for production).\
**Anything else** needs a paid order: [pricing](https://zyvor.dev/pricing) · sales@zyvor.dev

Source-available under the [Zyvor Production Licence v2.0](LICENSE) with the
[Free Use Addendum](FREE-USE-ADDENDUM.md). Those files are the terms; this is a summary.
Earlier releases keep the licence they shipped with.

**Repo:** https://github.com/zyvorai/zyvor-kavach
