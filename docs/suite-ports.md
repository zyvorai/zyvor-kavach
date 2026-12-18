# Default ports across the Zyvor products

Run several products on one host without a clash. All defaults below were read from each product's shipped files.

| Product | Default listen | Where set | Notes |
|---|---|---|---|
| Kavach server | `127.0.0.1:8099` | `-listen` (systemd unit, compose, Quadlet) | Kubernetes chart exposes NodePort `30899` |
| Netra controller | `127.0.0.1:30870` | `NETRA_LISTEN` (`netrad.env`) | Agents reach it with `NETRA_SERVER` |
| Shukra | `127.0.0.1:30970` | `-listen` (compose, install.sh) | Loopback only by default |

All three bind loopback unless you change them. Reach a remote one with an SSH tunnel or put TLS in front of it.

## Secrets are separate

| Secret | Belongs to | Used by |
|---|---|---|
| `KAVACH_TOKEN` | Kavach server | Kavach agents, `kavachctl`, `netra-bridge` |
| `NETRA_API_KEY` | Netra controller | operators and Kavach (as `KAVACH_NETRA_API_KEY`) |
| `NETRA_AGENT_KEY` | Netra controller | Netra agents only; must differ from the API key |

`deploy/env/suite.env.example` has the lines that connect Kavach to Netra. See [host-identity.md](host-identity.md) for the host-name rule.
