# Kavach Roadmap

All work stays **observation-only**: detect, report, score, correlate, export. Nothing contains, kills, isolates, freezes money, immobilises assets, or commands systems.

Last updated: 2026-12-26.

## Status legend
- **Planned** — design + acceptance criteria ready; implementation not started
- **Partial** — some scaffolding or related capability already exists
- **Done** — shipped and documented

---

## 1. Multi-user auth / RBAC (or OIDC)

**Status:** Done (OIDC is tested against a test provider only, not a live Haven or Dex)

**Current state**
- Shared `KAVACH_TOKEN`, console users, personal API tokens and optional OpenID Connect. See [auth.md](auth.md).
- `KAVACH_RBAC=1` enforces `admin`, `analyst`, `mssp` and `viewer` on every route (`internal/edr/rbac.go`).
- Mutating requests are recorded with their actor in `<state>.audit.jsonl`.

**Goal**
Proper multi-user identity so multiple analysts can work without sharing the admin token. Required for real Enterprise deployments.

**Acceptance criteria**
- [x] User store (file-backed first, Postgres later) with hashed passwords or OIDC. (File-backed, salted PBKDF2.)
- [x] Roles enforced as a real boundary (not advisory) when `KAVACH_RBAC=1`.
- [x] Console login accepts real users; the session cookie carries the user id, and the role is read from the store on each request, so it applies at once. (For single sign-on the role is fixed at sign-in for the one-hour session.)
- [x] Audit journal records actor (user id) on every mutating action (cases, exceptions, content, retention, etc.).
- [x] Backward compatible: empty user store or missing `KAVACH_RBAC` falls back to current single-token behaviour.
- [x] Optional OIDC (Dex or any OIDC provider) for SSO; offline-capable when IdP is unreachable.
- [x] Docs: `docs/auth.md`, `docs/security-review.md` and `docs/architecture.md`.

---

## 2. External state store option (Postgres)

**Status:** Partial (state can live in Postgres; multi-replica is still not supported)

**Current state**
- `KAVACH_STORE=postgres` keeps the server's state in Postgres, with a single-writer lock and a one-time import of existing files. See [ha.md](ha.md).
- Without it, state is file-backed (`*.json` and `*.jsonl` sidecars). See `docs/persistence-files.md`.

**Goal**
Optional Postgres backend so the controller can run multi-replica / HA. File backend remains the default for air-gapped and simple labs.

**Acceptance criteria**
- [x] `KAVACH_STORE=file|postgres` (default `file`).
- [x] All current state files have a Postgres equivalent (findings, incidents, cases, content versions, exposure, etc.).
- [x] Schema migrations are versioned and automatic on start.
- [x] Helm chart gains optional Postgres values (external database).
- [x] No behaviour change when `KAVACH_STORE=file`.
- [x] Docs: `docs/ha.md`, update architecture and deploy docs.

**Next steps**
Multi-replica safety: leader election for background jobs and no replica-local state. The list is under "What remains" in [ha.md](ha.md).

---

## 3. Deeper Netra XDR correlation

**Status:** Done, checked with fixtures only (no live Netra); see [xdr.md](xdr.md)

**Current state**
- Poller, correlation, storyline, edges, attack-path reach, hunt fields, console page and MCP tools: [xdr.md](xdr.md).
- Open: a run against a live Netra, and remote-peer attribution for ingress flows (Netra reports the local side).

**Goal**
First-class XDR: Netra findings, flows, drops and process attribution appear natively in the Kavach console, hunts, attack paths and AI assist.

**Acceptance criteria**
- [x] Console “XDR” or “Netra” pane that shows correlated host + network timeline.
- [x] Hunt queries can reference Netra fields without manual export.
- [x] Attack-path scoring includes Netra-derived edges.
- [x] MCP tools for Netra correlation.
- [x] Still observation-only: Kavach never writes Netra BPF maps or issues drops.
- [x] Docs: expand `docs/architecture.md` and add `docs/xdr.md`.

---

## 4. GuestKit / offline VM inspection integration

**Status:** Done, checked with fixtures only; see [guestkit.md](guestkit.md)

**Current state**
- JSON ingest, findings, score, offline VM assets; HTML and PDF exports as inventory only: [guestkit.md](guestkit.md).
- Open: a run against a real disk image.

**Goal**
Ingest GuestKit reports (or raw disk metadata) so Kavach can score VM exposure, users, packages, SSH keys, services and persistence without ever booting the guest or installing an agent.

**Acceptance criteria**
- [x] `POST /v1/guestkit/report` (admin) accepts a GuestKit JSON/PDF/HTML report or a structured summary. (PDF and HTML give inventory, not findings.)
- [x] Findings and exposure scores are generated from the imported data.
- [x] Console shows “offline VM” assets alongside live agents.
- [x] Works fully air-gapped.
- [x] Docs: `docs/guestkit.md`.

---

## 5. Richer Kubernetes / Cilium / KubeVirt observation

**Status:** Partial (some container/K8s rules already exist)

**Current state**
- Unix content pack includes container and Kubernetes depth.
- Agent can run as a DaemonSet.
- eBPF CO-RE programs exist for process, file, net, priv.

**Goal**
Deeper, still observation-only coverage of pods, network policies, Cilium flows, KubeVirt VMs and node-level activity.

**Acceptance criteria**
- [ ] Additional eBPF or log-based detectors for pod-to-pod, policy denials (observe only), and KubeVirt VM lifecycle.
- [ ] Optional Cilium Hubble export ingestion (offline, operator-supplied).
- [ ] Console fleet view distinguishes nodes, pods and VMs.
- [ ] Docs: `docs/kubernetes.md`.

**Next steps**
1. Inventory existing `ux2-*` and container rules.
2. Add a small set of high-value new rules + tests in the content harness.
3. Document how to point the agent at Cilium Hubble or KubeVirt logs.

---

## 6. India-specific / finance deepening

**Status:** Partial (finance packs already exist)

**Current state**
- Dedicated finance rule sets for banks, UPI, insurance, IRDAI (`docs/finance.md`).
- Explicitly never freezes money.

**Goal**
Richer observation rules and reports tailored to Indian banking, UPI, GST-adjacent systems, RBI guidelines and public-sector fleets.

**Acceptance criteria**
- [ ] Additional `fin-in-*` rules covering common UPI, IMPS, NEFT/RTGS and banking application patterns (from logs the operator supplies).
- [ ] Optional RBI / IRDAI control-evidence mapping (informational only).
- [ ] Console finance summary gains an “India” filter.
- [ ] All new rules have positive/negative examples in the content harness.
- [ ] Docs: expand `docs/finance.md`.

**Next steps**
1. Review existing finance rules.
2. Add a new content pack with 10–15 high-signal, offline rules.
3. Wire them into the existing finance summary endpoints.

---

## 7. Console AI assist improvements + better hunt/query power

**Status:** Partial (AI Hub + kavach-seq already exist)

**Current state**
- AI Hub with heuristic scores and optional external LLM (`KAVACH_LLM_URL`).
- `kavach-seq` (EQL-inspired) sequence queries.
- Command palette, saved searches, hunt packs.

**Goal**
Make the quiet console more useful for analysts: better AI briefs, richer (still bounded) hunt language, and clearer “what should I look at next” guidance.

**Acceptance criteria**
- [ ] AI briefs include correlated Netra + GuestKit + exposure context when available.
- [ ] Hunt language gains safe, bounded aggregations or simple joins (still time/scan budgeted).
- [ ] Console AI pane suggests next queries or related findings.
- [ ] Still fails soft when no LLM is configured.
- [ ] Docs: update `docs/console.md` and AI sections.

**Next steps**
1. Inventory current AI routes and `kavach-seq` grammar.
2. Add one high-value improvement (e.g. multi-finding brief or better sequence operators).
3. Surface it in the console.

---

## Cross-cutting principles (apply to every item above)

- Observation first. Containment, RTR and prevention APIs remain request ledgers. The one way to act on a host is the opt-in [response actions](response.md), off by default and never triggered automatically.
- Offline-first. Prefer operator-supplied logs, SBOMs, reports and exports over live API calls.
- Air-gap capable. Every new feature must work with no outbound network.
- Detection-as-code. New rules ship with positive and negative examples and are covered by `kavachctl content selftest`.
- Honest limits. Document what is synthetic, unverified or fixture-only.
- Backward compatible. New flags default to current behaviour.

## How to contribute

1. Pick an item above.
2. Open a short design note (or expand the relevant section here).
3. Implement behind a feature flag or new route so the default path is unchanged.
4. Add tests + docs + a CHANGELOG entry under Unreleased.
5. Keep the observation-only invariant.

Related docs: [architecture.md](architecture.md), [security-review.md](security-review.md), [persistence-files.md](persistence-files.md), [content-testing.md](content-testing.md).
