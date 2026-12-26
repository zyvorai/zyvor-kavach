# Netra XDR correlation

Kavach reads [Netra](https://github.com/zyvorai/zyvor-netra)'s observed flows and shows them next to its own
host records. It never writes Netra BPF maps, never changes Netra's mode and never drops a packet.

## Setup

Set `KAVACH_NETRA_URL` and `KAVACH_NETRA_API_KEY` (optional: `KAVACH_NETRA_CA_FILE`,
`KAVACH_NETRA_POLL_INTERVAL`). The poller reads `GET /api/v1/flows/history`. Netra's node name must equal the
host name the Kavach agent reports ([host-identity.md](host-identity.md)). Air-gapped: both run on your own
network, or pipe normalized events in with `netra-bridge`.

## Fields taken from a Netra flow record

| Netra | Kavach network event |
|---|---|
| `observedAt`, `node`, `port`, `protocol` | `time`, `host`, `dst_port`, `proto` (TCP and UDP only) |
| `peer` | `destination`, `dst_ip` |
| `direction` | `direction`: `egress` is `outbound`, `ingress` is `inbound` |
| `pid`, `comm` | `pid` (0 when Netra has none), `comm` |
| `namespace`, `pod`, `workloadKind`, `workloadName` | `namespace`, `pod`, `workload` |
| `dnsName`, `tlsSni`, `appProtocol` | `dns_name`, `tls_sni`, `app_protocol` |
| `packets`, `bytes`, `blocked` | same names; `blocked > 0` also sets `verdict: deny` |

A denied flow with a PID that matches a process event within 5 minutes raises `netra-denied-process`.

## Timeline

`GET /v1/xdr/storyline?host=&pid=&kind=&source=&since=&until=&limit=` returns findings, processes, file events
and connections, oldest first, newest `limit` (default 500, at most 2000). The console page is **Browse > XDR (Netra)**. From the command line:

```bash
kavachctl xdr timeline --host web1 --since 2026-12-26T00:00:00Z   # one line per record; --json for the full response
kavachctl xdr edges --host web1
```

## Edges and attack paths

`GET /v1/xdr/edges?host=` lists connections between assets Kavach knows. An edge needs an outbound Netra flow
whose peer is an address the other host's agent reported for itself (`-report-connections`), or whose
`dnsName` equals the other host's name. An address reported by two hosts is ignored.

A node that runs Netra but no Kavach agent reporting connections is matched too: when its ingress records name the
same destination address, port and protocol as another node's outbound flow (`matched_by: netra inbound address`).
An address that two nodes recorded coming in is ignored, and if everything recorded coming in to that port was
dropped the edge is not marked reached.

`GET /v1/exposure/attack-paths` adds a `netra_reach` factor when a host that is exposed, vulnerable or showing
activity has such an edge, with at least one record not dropped, to an asset that has excess privilege,
sensitive data or vulnerable software the source lacks. It adds half that downstream factor plus one synergy
step, one hop only. The path lists the edge it used.

## Hunt

`kavach-seq` network queries can use the fields above:

```
network where source == "netra" and blocked > 0
network where namespace == "shop" and bytes > 1000000
sequence by host, pid [process where executable endswith "/nc"] [network where verdict == "deny"]
```

Flows without a PID never join a `by pid` sequence.

## MCP

`kavach_xdr_storyline` and `kavach_xdr_edges` (read only).

## Limits

- Tested with fixtures written to Netra's `flowlog.Record` format, not against a running Netra.
- Netra fills `pid` only for some TCP flows, so most flows are host-level.
- Netra's `peer` is the packet's destination address, for ingress flows too, and its flow history carries no source
  address. An inbound flow therefore never makes an edge by itself: a connection from something Netra does not watch
  (outside the cluster, or a node without Netra) is not shown. That needs Netra to add the source to
  `/api/v1/flows/history`.
- Edges need matching names or agent-reported addresses; NAT, service IPs and proxies hide the real peer.
- Records are held in bounded windows. Netra flows and other network events are capped separately.
- A finding or connection is a lead for review, not proof of an attack.
