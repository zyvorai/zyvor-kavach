# Netskope-inspired observation surfaces

Only the summary is implemented:

- `GET /v1/netskope/summary`: names the pillars (CASB, SWG, DLP, ZTNA, AI, SSPM). Needs the bearer token or a session.

The per-pillar routes (`/v1/netskope/casb`, `swg`, `dlp`, `ztna`, `ai`) do not exist yet. Nothing is proxied or blocked.
