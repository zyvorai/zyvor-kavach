# Kavach: install, deploy and surfaces

Helm install, console sign-in, deployment, operator surfaces and tests.

[Back to the README](https://github.com/zyvorai/zyvor-kavach/blob/main/README.md)

## Install on Kubernetes (Helm)

**No Kavach container image or chart is published yet.** The chart's and the raw manifests' default image, `ghcr.io/zyvorai/kavach`, cannot be pulled, so build the image from source and name it in the install.

### On a single k3s node

Shown for Ubuntu, run on the node itself:

```bash
# Docker builds the image. The Dockerfile needs BuildKit, which Ubuntu's docker.io package gets from docker-buildx.
sudo apt-get update && sudo apt-get install -y git docker.io docker-buildx
git clone https://github.com/zyvorai/zyvor-kavach.git && cd zyvor-kavach
./scripts/install-deps.sh     # Go, Helm, kubectl, openssl

# k3s keeps its kubeconfig readable by root only, and Helm needs to be told where it is.
mkdir -p ~/.kube
(umask 077; sudo cat /etc/rancher/k3s/k3s.yaml > ~/.kube/k3s.yaml)
export KUBECONFIG="$HOME/.kube/k3s.yaml"     # add to ~/.bashrc to keep it

sudo docker build -t kavach:local .
sudo docker save kavach:local | sudo k3s ctr -n k8s.io images import -
helm upgrade --install kavach ./helm/kavach -n kavach-system --create-namespace \
  --set image.repository=docker.io/library/kavach --set image.tag=local \
  --set agentImage.repository=docker.io/library/kavach --set agentImage.tag=local \
  --wait
kubectl -n kavach-system rollout status daemonset/kavach-agent
```

This installs the controller and console on NodePort `30899` (`https://<node-ip>:30899/`, self-signed certificate) and the node agent as a DaemonSet. The agent is the same binary, so it uses the same image; add `--set agent.enabled=false` for a controller only.

With Podman instead of Docker (`sudo apt-get install -y podman`), replace the two `docker` lines:

```bash
sudo podman build -t docker.io/library/kavach:local .
sudo podman save docker.io/library/kavach:local | sudo k3s ctr -n k8s.io images import -
```

**Other clusters, or more than one node:** every node that runs a Kavach pod needs the image. Push it to a registry your cluster can pull from and set `image.*` and `agentImage.*` to match, or import it on each node.

### Rebuild and change settings

After rebuilding under the same `:local` tag, import it again and restart the pods; Helm sees no change and would leave the old ones running:

```bash
kubectl -n kavach-system rollout restart deployment/kavach daemonset/kavach-agent
```

To change a setting later, keep what you installed with: `helm upgrade kavach ./helm/kavach -n kavach-system --reuse-values --set ...`. Without `--reuse-values` the image goes back to the unpublished default.

## Console password

Sign in as `admin`. The password is the console token; there is no fixed default. Read it with the command for your install (default names; use yours if you changed them):

| Install | Command |
|---|---|
| Quick start above (from source) | `cat ~/.kavach/api-key` |
| Helm (random on the first install unless `auth.token` is set) | `kubectl -n kavach-system get secret kavach-auth -o jsonpath='{.data.token}' \| base64 -d; echo` |
| `scripts/deploy-remote.sh` (on the deployed host) | `cat ~/.kavach/admin-token` |

To give people their own sign-ins instead of sharing the token, create console users with `POST /v1/users` ([auth.md](auth.md)).

Check it end to end:

```bash
curl -s http://127.0.0.1:8099/readyz                                   # public probe
curl -s -H "Authorization: Bearer $KAVACH_TOKEN" http://127.0.0.1:8099/v1/summary
./bin/kavachctl doctor                                                 # URL, token, probes, auth, TLS hint
```

## Deploy

**Local**

```bash
export KAVACH_TOKEN="$(cat ~/.kavach/api-key)"
# a non-loopback listener needs TLS
go run ./cmd/kavach -mode server -listen 0.0.0.0:8099 -tls-cert tls.crt -tls-key tls.key
```

**Kubernetes lab** (run the test gates first, see [deploy-remote.md](deploy-remote.md); the script does not run tests itself)

```bash
go test -race -timeout 30m ./... && go test ./... && go vet ./...
KAVACH_ADMIN_TOKEN='use-a-real-secret' ./scripts/deploy-remote.sh user@host --k8s --setura-gateway
# NodePort  → https://HOST:30899/
# Setura    → https://kavach.HOST.sslip.io:30943/
```

→ [Tutorial](tutorial.md) · [Remote deploy](deploy-remote.md) · [Setura Gateway](setura-gateway.md) · [mTLS](agent-mtls.md)

## Operator surfaces

| Surface | |
|---------|--|
| **Console** | Sign in as `admin` with the controller token as password ([read it](#console-password)), or as a console user with their own password and an analyst or viewer role; every person has an Account page for their password and sign-ins — [console.md](console.md), [auth.md](auth.md) |
| **kavachctl** | `status` · `doctor` · `watch` · `findings` · `export` · `exposure` · `fleet slo` · `finance` · `sectors` · `ebpf` — [kavachctl.md](kavachctl.md), [cli-reference.md](cli-reference.md) |
| **Finance** | Banks, UPI, insurance, IRDAI — never freezes money — [finance.md](finance.md) |
| **Sectors** | Rail, fleets, industry, space — never immobilizes — [sectors.md](sectors.md) |
| **eBPF** | Observe-only CO-RE — [ebpf.md](ebpf.md) |
| **Observe** | ATT&CK matrix · compliance grade · live SSE · Prometheus — [observability.md](observability.md) |
| **MCP** | Agent tooling over stdio, or optionally HTTP with a bearer token: 437 read-only tools (512 with `KAVACH_MCP_ALLOW_MUTATIONS=true`, measured at this commit), toolsets and tool search, host and finding resources, and writes attributed to `KAVACH_MCP_ACTOR` — [mcp-integration.md](mcp-integration.md) |
| **AI** | `POST /v1/ai/investigate` gathers the evidence for one finding and keeps only claims that cite it; an optional model step cannot add an uncited claim — [ai-investigate.md](ai-investigate.md) |
| **Linux agent** | Opt-in signals: process exits, unusual libraries, connection five-tuples, and AI agents and MCP servers on the host (`-report-ai-agents`, the `ai-agents` rule pack). Undelivered signals survive a restart. Exit codes and short-lived processes from the kernel with `-ebpf-exits` (build tag `kavachbpf`) — [telemetry-types.md](telemetry-types.md), [ebpf.md](ebpf.md) |
| **Cloud** | CloudTrail, Azure, GCP, Okta, M365 audit-log detection from logs you POST — [cloud-audit.md](cloud-audit.md) |
| **Web / auth logs** | Offline access-log attack detection (49 `web-` rules), API discovery and shadow-API check against an OpenAPI JSON you send, flood and credential-stuffing summaries, impossible travel from your own geo fields — [web-detection.md](web-detection.md) |
| **Detection as code** | `kavachctl content test` runs fixture-driven rule tests (`kavach-content-tests/1`), `content selftest` requires every `web-` and built-in analytic rule to fire on its own positive example and stay quiet on its negative one, `content fp-report` replays benign logs you supply and flags noisy rules, `content tested-coverage` maps ATT&CK techniques to rules that pass their examples, all offline — [content-testing.md](content-testing.md) |
| **Identity / ransomware logs, exploit intel, tripwires** | Offline Okta and Entra log analytics (MFA fatigue, spray, role grants, session reuse), ransomware indicators from file-activity and backup-job logs, CISA KEV and EPSS file import that weights SBOM findings and attack paths, declared decoys matched against your logs — [identity-detection.md](identity-detection.md), [ransomware-logs.md](ransomware-logs.md), [exploit-intel.md](exploit-intel.md), [tripwires.md](tripwires.md) |
| **Exposure** | SBOM-based software exposure, offline, SAMPLE advisories until you import data — [exposure.md](exposure.md) |
| **E-mail / URL** | Parse-only analyzers, no fetching — [url-email-inspection.md](url-email-inspection.md) |
| **Telemetry / syslog** | Typed events and an opt-in agentless syslog listener — [telemetry-types.md](telemetry-types.md), [syslog-listener.md](syslog-listener.md) |
| **SIEM** | Pull export (OCSF, ECS, CEF, LEEF, Splunk HEC, STIX, Navigator) with cursors; optional push sink — [siem-export.md](siem-export.md) |
| **State** | Every on-disk file, reset and backup — [persistence-files.md](persistence-files.md) |

```bash
./bin/kavachctl finance summary
./bin/kavachctl sectors public-vehicles
./bin/kavachctl ebpf health
./bin/kavachctl exposure report                       # after PUT /v1/exposure/sboms/{host}
./bin/kavachctl export findings --format ocsf         # SIEM pull export with cursor paging
```

## Docs

| | |
|--|--|
| [Site](https://zyvorai.github.io/zyvor-kavach/) | Story + full guides |
| [Tutorial](tutorial.md) | First hour |
| [Use cases](use-cases.md) | SOC, hunt, XDR |
| [Auth](auth.md) | The shared token, console users and roles, personal API tokens |
| [Roadmap](ROADMAP.md) | Planned features (OIDC and full RBAC, Postgres, Netra XDR, GuestKit, K8s, India finance, AI/hunt) |
| [Testing](testing.md) | Unit, race, smoke, lab |
| [Security review](security-review.md) | What was reviewed, accepted risks, gaps |
| [OpenAPI](openapi.yaml) | HTTP contract |
| [Docs index](index.md) | Every document by area |

```bash
go test -race -timeout 30m ./...   # CI race job (the edr package needs more than the default 10m)
go test ./...                      # full corpora, no race detector
```
