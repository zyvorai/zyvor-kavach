# Response actions: kill a process, isolate a host

Kavach observes and reports. With response actions an operator can also **end one process** and **cut a host off the
network** from the console. Both are off by default, and both are for hosts you own or are authorised to administer.

Nothing triggers them automatically: no detection rule, playbook, scheduled job, AI feature or MCP tool creates an
order. The containment request ledger (`/v1/containment`) is a separate thing and still only records.

## Turning it on

It takes a change on the host itself. The server cannot turn it on.

1. **Server:** set `KAVACH_RESPONSE=1`.
2. **Host credential:** the agent's `KAVACH_TOKEN` must be that host's own credential, not the admin token:

   ```bash
   curl -sS -H "Authorization: Bearer $KAVACH_TOKEN" -d '{"host":"web-1"}' https://kavach.example:8099/v1/agents/enroll
   ```

   The host name must be the one the agent reports (`NODE_NAME`, else the hostname). A host that holds the admin
   token could approve its own orders, so the agent refuses to start response actions with it.
3. **Policy file** on the host, owned by root and writable by nobody else:

   ```bash
   sudo install -d -m 755 /etc/kavach
   sudo tee /etc/kavach/response.json >/dev/null <<'JSON'
   {
     "kill": true,
     "isolate": true,
     "management_allow": ["203.0.113.10", "10.20.0.0/24"],
     "protect": ["/usr/local/bin/payments-db"],
     "max_isolation_minutes": 60
   }
   JSON
   sudo chmod 600 /etc/kavach/response.json
   ```

4. **Agent:** add `-response-policy /etc/kavach/response.json`. It needs Linux, root, and `nft` (package `nftables`)
   for isolation. With the systemd unit, also install the drop-in that grants `CAP_KILL` and `CAP_NET_ADMIN`:

   ```bash
   sudo install -D -m 644 deploy/systemd/kavach-agent-response.conf /etc/systemd/system/kavach-agent.service.d/response.conf
   sudo systemctl daemon-reload && sudo systemctl restart kavach-agent
   ```

| Policy key | Meaning |
|------------|---------|
| `kill` | allow ending a process |
| `isolate` | allow network isolation; needs `management_allow` |
| `management_allow` | addresses or CIDR blocks that stay reachable, in both directions; `/0` is refused |
| `protect` | more executables never to kill, by full path or file name |
| `max_isolation_minutes` | longest single isolation, default 60, at most 240 |

The file is read again before every action, so turning something off takes effect within seconds and ends an
isolation that is in force. An unknown key, a file others can write, or invalid content turns everything off.

The Helm chart and the DaemonSet do not support response actions.

## Ordering

In the console, **Hosts**, or by API:

1. **Ask.** `POST /v1/response/commands` with `{"host","action":"kill","pid","process_start"}`,
   `{"host","action":"isolate","minutes"}` or `{"host","action":"release"}`. `process_start` is the value carried by
   the process's events and findings. This needs write permission (analyst or admin).
2. **Approve.** `POST /v1/response/commands/{id}/decision` with `{"decision":"approve","confirm":"<host name>"}`.
   Only an administrator: the admin token, or an admin role with `KAVACH_RBAC=1`. A person who is signed in by name
   cannot approve their own kill or isolate order. With only the shared admin token there is no second person to
   tell apart, so the typed host name is the confirmation; use `KAVACH_RBAC=1` and named users for two-person
   control.

An order nobody approves expires after an hour. An approved one the host does not collect within two minutes
expires. A server restart expires approved orders that were not yet collected.

## What kill will not do

The process is identified by pid **and** start time, held through a pidfd (Linux 5.3 or later), so a reused pid is
never signalled. The agent refuses:

- pid 1, kernel threads, itself, its ancestors, and any other copy of the Kavach binary;
- critical system programs (init and systemd services, sshd, logging, time, network and container runtime daemons),
  judged by the executable in a system directory and owned by root, not by the name a process gives itself;
- anything in the policy's `protect` list;
- a process whose executable it cannot read;
- more than 10 kills in a minute.

## What isolation does

The agent adds one nftables table, `inet kavach_isolate`, and changes no other table. Traffic is dropped on the
input, output and forward hooks except: loopback; the `management_allow` entries; the Kavach server's address and
port; DHCP; and IPv6 neighbour discovery. Established connections to other addresses are cut too. DNS is **not**
left open: the agent keeps using the server addresses it resolved when it isolated.

Think before isolating a host that routes for others (containers, VMs, a Kubernetes node, a gateway): forwarded
traffic is dropped as well. Add anything that must keep working to `management_allow` first.

### It ends by itself

| What happens | Result |
|--------------|--------|
| The approved time is up | the agent removes the rules |
| The server cannot be reached, or stops asking | lifted within 2 minutes |
| The agent crashes or is killed | the kernel stops dropping within 2 minutes |
| The rules cut the agent off from the server | rolled back at once, the order fails |
| The host reboots | gone; nothing is written to the firewall's configuration |

The drop rules apply only while an element of the table's `lease` set is alive. The kernel expires it after two
minutes, and the agent renews it only after a fresh signed reply from the server says to keep going.

### Removing it on the host

```bash
sudo kavach -response-release          # or: sudo nft delete table inet kavach_isolate
```

Either is enough, and the server is not needed. The agent does not put the table back: it reports the isolation as
lifted. A new order, separately approved, can isolate again; set `"isolate": false` in the policy to rule that out.

## Trust: the server, and someone pretending to be it

The agent accepts orders only as the reply to its own poll, over HTTPS with certificate verification (pin your CA
with `-ca`). Each reply is HMAC-signed with a key derived from the host's credential and covers a random value from
that poll, so a reply cannot be forged without the credential's hash, moved to another host, or replayed. An order
carries no command, path or firewall rule.

The signature does **not** protect you from a Kavach server that is itself compromised: it holds what is needed to
sign, and the approval steps run on the server. What still holds then is what the host enforces: response must have
been turned on there, the management allowlist and protected programs come from the host's file, kills are rate
limited, isolation is bounded in time, and the local release works without the server. Treat the server, its admin
token and its credential registry accordingly, and turn response on only where you need it.

Neither action defends a host against someone who already has root on it: they can stop the agent or change the
firewall.

## Audit

Every request, approval, rejection, collection and result is written to the server's hash-chained action log
(`GET /v1/audit/actions`, `/v1/audit/actions/verify`) with who did it, and kept with the order in
`<state>.response.json`. The host keeps its own list in `<queue>/response/response-audit.jsonl` and in the agent's
log.

With `KAVACH_STORE=postgres` and several server replicas, orders are held in each replica's memory: run one replica,
or keep response off.

## Testing

`sudo scripts/test-response.sh <kavach binary>` exercises the refusals, isolation, the local release and the kernel
expiry on a real Linux kernel inside throwaway network namespaces. CI runs it on every pull request.
