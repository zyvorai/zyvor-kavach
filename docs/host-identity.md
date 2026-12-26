# Host identity across Kavach and Netra

Kavach joins a Netra flow to a process by **host name and PID**. If the two products name the same machine differently, flows are stored but never line up with process events. Nothing fails loudly; the join is just empty.

## The rule

The host name the Kavach agent reports must equal the node name Netra reports.

| Product | Where the name comes from | Override |
|---|---|---|
| Kavach agent | `os.Hostname()` | none |
| Netra agent | `NODE_NAME`, default `os.Hostname()` | `NODE_NAME` |

So on a bare host or in a container started with `--network=host`, leave `NODE_NAME` unset and both agree. Change the machine's hostname, not one product's setting.

## Where it goes wrong

- **A pod on its own network namespace.** `os.Hostname()` is the pod name, so the host is the pod, not the node. The shipped Kavach DaemonSet sets `hostNetwork: true` for this reason (observed: without it the agent reported its pod name).
- **Kubernetes with Netra's DaemonSet.** `NODE_NAME` is the Kubernetes node name. That matches `os.Hostname()` only when the node's hostname equals its node name. Check both before relying on the join.
- **Bridge-networked containers**, where the hostname is the container id.

## Check it

```bash
# what Netra calls the host
curl -s -H "Authorization: Bearer $KAVACH_NETRA_API_KEY" "$NETRA_URL/api/v1/flows/history?limit=1" | grep -o '"node":"[^"]*"'
# what Kavach calls it
kavachctl hosts            # or GET /v1/hosts
hostname
```

The three names should be identical. `/v1/ebpf/netra/status` shows `ingested`, `skipped` and `unattributed`; many flows ingested while no `netra-denied-process` finding ever appears for a host you know is denied usually means a name mismatch.

## What is and is not joined today

- Netra observed flows (with a PID) are stored by the poller and appear in process provenance for the same host and PID.
- `netra-denied-process` needs an event with `verdict: deny`; Netra's flow API has no verdict, so only `netra-bridge` or a direct `POST /v1/network-events` can supply one.
- Kavach and Shukra share no host identity and no code path.
