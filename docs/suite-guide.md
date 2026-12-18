# The Zyvor suite: what to install and how the parts connect

For a platform or SRE operator who owns Linux hosts, KVM hypervisors or Kubernetes clusters and has to decide which Zyvor products to run and how they work together. Each product has its own install guide; this page is the map between them, and it says plainly which links exist today.

## Which product for which job

| Product | Watches | Runs on | Pick it when |
|---|---|---|---|
| **Kavach** | Processes, files and connections on a host (observation-first EDR/XDR) | Linux hosts; a server plus agents | You need host-level findings, a hunt console and an MCP/API surface |
| **Netra** | Network flows and drops with eBPF, own programs under `/sys/fs/bpf/netra` | Linux hosts and Kubernetes nodes, any CNI | You need CNI-independent network observation and a leased emergency deny |
| **Shukra** | Every QEMU/KVM guest from the hypervisor, no agent in the guest | KVM hypervisors | You run VMs and cannot or will not install agents inside them |
| **Paqtra** | Cilium clusters: Hubble flows, policy preview, read-only map inventory | Kubernetes with Cilium as the CNI | Cilium is already your CNI and policy stays in `CiliumNetworkPolicy` |
| **PacketWolf** | Commercial superset of Paqtra | Kubernetes with Cilium | You want Paqtra's scope plus the commercial features; its source is private, see its own docs |

Netra and Paqtra must not fight over the datapath: Paqtra only reads Cilium's maps, Netra only touches its own pins. The rules are in Paqtra's `docs/suite-placement.md`.

## Install order

1. **Netra** first if you want network data in Kavach. It is independent and has no dependency on the others.
2. **Kavach** server, then agents. Set the Netra URL and key if you installed Netra.
3. **Shukra** on each KVM hypervisor. It does not depend on Kavach or Netra.
4. **Paqtra** or **PacketWolf** in a Cilium cluster, last, so Cilium and Hubble are already healthy.

Each product's run modes (systemd, Docker Compose, Podman Quadlet, Kubernetes) are in its `docs/run-modes.md`; operations are in `docs/operations.md` for Kavach and Netra. Shukra's deploy tutorial `docs/tutorials/03-deploy.md` covers upgrade and rollback. Shukra has no backup or uninstall page yet.

## What is connected today

Only one link has working code: **Netra to Kavach**.

| Link | State | How to turn on | How to verify |
|---|---|---|---|
| Netra flows to Kavach | Works. Kavach polls Netra's `/api/v1/flows/history` and stores each flow that has a PID as a network event, with no verdict | In Kavach's env: `KAVACH_NETRA_URL`, `KAVACH_NETRA_API_KEY` (Netra's API key, not its agent key); see `deploy/env/suite.env.example` | `GET /v1/ebpf/netra/status` shows `last_error` empty, a `last_ok` time and a growing `ingested`. Measured: 384 flows ingested in about 90 s against a real Netra |
| Netra deny verdicts to Kavach | Manual. Netra's flow API carries no verdict, so `netra-denied-process` fires only for events with `"verdict":"deny"` posted by `netra-bridge` or `POST /v1/network-events` | Feed JSONL to `netra-bridge` | A finding with rule `netra-denied-process` for the same host and PID as a process event, within 5 minutes |

Two rules make the join work:

- **Same host name in both products.** Kavach's agent uses the machine hostname; Netra uses `NODE_NAME`. See [host-identity.md](host-identity.md).
- **Separate secrets.** Each product keeps its own; see [suite-ports.md](suite-ports.md) for ports and which key belongs where.

Verified together: Kavach after PR #92 with Netra 0.34.0, both built from source, on one Linux 7.0 host as plain processes. Other version pairs are **not tested**, and there is no compatibility matrix yet.

## Not connected yet

State these to your team so nobody assumes they work:

- **Kavach and Shukra.** No code on either side. Shukra can push signed webhooks, syslog and JSONL, and Kavach has no receiver for them.
- **Shukra and Netra.** Shukra's README says it pairs with Netra on Kubernetes nodes; there is no integration code in either product.
- **Netra and Paqtra/PacketWolf data sharing.** They coexist on a cluster by the placement rules; neither reads the other's data.
- **Kavach and Paqtra/PacketWolf.** No link.
- **Single sign-on, shared identity or one console.** Each product has its own login, keys and UI.
- **A deny verdict in Netra's flow API**, which is what would make `netra-denied-process` automatic.

## A sensible first deployment

On one Linux host: Netra controller and agent from `docs/run-modes.md`, a Kavach server and agent, `KAVACH_NETRA_URL` pointed at Netra, hostnames left at their defaults. Then check, in order: Netra `/readyz`, Netra `/api/v1/agents` lists the node, Kavach `/readyz`, Kavach `/v1/ebpf/netra/status`. If `ingested` grows but no finding ever joins a process, compare the three host names first.
