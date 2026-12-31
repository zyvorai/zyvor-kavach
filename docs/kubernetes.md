# Kubernetes, Cilium and KubeVirt observation

Everything here is observation only and works offline: Kavach reads files you export. It never contacts a cluster
and never reads, writes or applies a network policy.

## Cilium Hubble flows

```bash
hubble observe -o json --since 1h > flows.json
kavachctl k8s hubble -file flows.json          # POST /v1/k8s/hubble
kavachctl k8s flows                            # GET /v1/k8s/flows (?denied=1 for policy denials only)
```

One JSON object per line, up to 16 MiB per import. Reply packets are left out. Flows are summed per source,
destination, protocol and destination port (at most 5,000 such edges). Lines that are not flows are counted as
`skipped`. A policy denial is `DROPPED` with a `POLICY_DEN...` reason, or `AUDIT`. Findings:

| Rule | Severity | When |
|---|---|---|
| `k8s-hubble-policy-denied` | low | an edge was denied by policy (once per edge and day) |
| `k8s-hubble-denied-fanout` | medium | one source was denied to 10 or more destinations in one import |

At most 200 findings are stored per import; fan-out findings come first. Importing the same file again raises no
finding twice but does add to the edge counts, because the export carries no flow id the importer relies on.

## Cluster inventory and KubeVirt VM lifecycle

```bash
kubectl get nodes,pods,vm,vmi,events -A -o json > inventory.json
kavachctl k8s inventory -file inventory.json   # POST /v1/k8s/inventory
kavachctl k8s assets                           # GET /v1/k8s/assets (?kind=node|pod|vm)
```

The console **Fleet** page lists nodes, pods and VMs, and labels each enrolled agent node, VM or pod when its host
name equals a name in the inventory (otherwise "host"). A kind of asset present in an import replaces the stored
list of that kind. Events about VirtualMachines are kept (the last 1,000). Findings: `k8s-kubevirt-vm-warning`
(a Warning event, low) and `k8s-kubevirt-vm-failed` (phase `Failed` or `CrashLoopBackOff`, medium). Pod
specifications are not inspected here; see `inspect` for manifest checks.

## Process rules

`content/k8s.json`: virtctl console/SSH/VNC, deleting KubeVirt VMs, deleting network policies, and turning off
Hubble or Cilium policy enforcement. Each has positive and negative examples (`kavachctl content selftest`). The
`ux2-*` and `lx-k8s-*` rules in the Unix and Linux packs still apply.

## Limits

Tested with constructed fixtures in the Hubble and kubectl JSON shapes, not against a live cluster. An export is a
snapshot: there is no watch, and nothing expires until the next import. State is in `<events ledger>.k8s.json`.

## Node agent: server certificate and host name

The chart gives the agent the CA of the certificate the server serves and passes it as `-ca`; verification is never skipped.

| Install | Server Secret | Key the agent trusts |
|---|---|---|
| default | `kavach-server-tls`, minted on first install and kept | `ca.crt` |
| `seturaGateway.enabled` | `kavach-tls` | `ca.crt` |
| `tls.existingSecret` | yours; SANs must include `kavach.<namespace>.svc` | `tls.crt`, or `tls.caKey` |

With `mtls.mode` on and your own server Secret (or `agent.server`), the agent keeps using `ca.crt` of `mtls.secretName` unless `tls.caKey` is set. The agent reads the CA at start: after changing the certificate, restart both the Deployment and the DaemonSet. `helm template` and Argo CD cannot read the minted Secret and would replace it on each render, so set `tls.existingSecret` there.

The agent reports the node name (`NODE_NAME`), see [host-identity.md](host-identity.md). This needs an agent image that includes that change; one built from an older checkout reports the pod name.

**No host inventory from the DaemonSet.** An agent in a container sees its image's files, so it reports no packages, certificates, persistence entries, firewall rules, browser extensions or file baseline for the node, and does not watch its own `/etc` for file changes (`agent.watchFiles` still watches the path you name). Rows an earlier agent recorded that way are withdrawn when the new one starts. A node with nothing uploaded is not listed in `/v1/vulns/exposure`; that means not assessed, not clean. See [exposure.md](exposure.md) for uploading an SBOM.

The DaemonSet authenticates with the [ingest token](auth.md#the-ingest-token) (Secret `kavach-ingest`), which can send agent data and nothing else. It does not get the admin token. Heartbeats need a per-host credential: with `agent.selfEnroll` (the default) each agent enrolls its own node with the ingest token, so it shows as `online`. A revoked node stays revoked.

**Upgrading from a chart without the ingest token:**

- The server and agent images must both include it. Build or pull the new image before `helm upgrade`: an older server ignores `KAVACH_INGEST_TOKEN` and refuses the agents.
- The Secret is generated on the upgrade and kept from then on; `--reuse-values` works. While the pods roll, agents may be refused for a moment; they keep their queued events and retry.
- With `helm template` or Argo CD, set `ingest.token` or `ingest.existingSecret`, as for `auth.*`. Otherwise every render makes a new token.
- To change the token, update the Secret (or `ingest.token`), then restart both the Deployment and the DaemonSet.
