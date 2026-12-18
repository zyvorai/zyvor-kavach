# Evidence-bound investigation

`POST /v1/ai/investigate {"finding_id": "...", "model": true|false}` investigates one finding from what Kavach has retained. It reads only and changes nothing in Kavach. The console shows it as an "Investigation" section in the finding drawer (a button, so nothing is sent anywhere until it is selected), and MCP exposes it as `kavach_ai_investigate` (a POST, so it needs `KAVACH_MCP_ALLOW_MUTATIONS=true`).

## What it returns

- `evidence[]`: the facts it rests on, each with an id: `finding:<id>` (the finding), `story:<n>` (an entry of the finding's process story, see `/v1/prov/process`) and `related:<id>` (another finding on the same host within an hour, on another process; at most 10). Text is shortened to 240 characters and values that look like credentials (`password=`, `token:`, `Bearer ...`, `api_key`) are replaced with `[redacted]`.
- `observations[]`: statements the server makes itself, without a model (the rule that fired, connections, mapped libraries, children, attributed files, whether the process stopped, nearby findings). Each lists the evidence ids behind it.
- `heuristic_score`: today's heuristic score, labelled as such.
- `model`: see below.
- `not_available[]`: what could not be looked at (no process event, no exit recorded, file attribution, fleet prevalence, caps hit).

## The model step

Set `KAVACH_LLM_URL` (and optionally `KAVACH_LLM_API_KEY`, sent as a bearer token). The contract is the one the other `/v1/ai` routes use: Kavach POSTs `{"prompt": "..."}` and expects `{"text": "..."}` back, so an OpenAI-style gateway needs a small adapter in front of it. The call is made once, with a 30 second limit, with the evidence list only (the same redacted text shown in `evidence[]`), and asks for JSON: a verdict (`malicious`, `suspicious`, `benign` or `unknown`), a confidence, claims and next steps.

What Kavach keeps of the answer:

- A claim is kept only if it cites at least one evidence id and every id it cites is in `evidence[]`. Other claims are dropped and counted in `dropped_claims`, with up to five reasons.
- A verdict with no surviving claim is reported as `unknown`, with no confidence.
- A next step that mentions isolating, killing, blocking, quarantining or containing is not offered: Kavach observes.
- `model.status` is `ok`, `not_configured`, `skipped` (`"model": false`), `unreachable` or `unparseable`. With no model, or a failed one, the observations still come back.

It makes one model call and no tool calls, so it cannot reach anything beyond the evidence it was given.

## Limits

- Evidence is polled telemetry: short-lived processes and activity between polls are not seen, and most file events name no writing process.
- A model verdict is a lead, not a determination, and the check only proves a claim cites evidence that exists, not that the model read it correctly.
- Sending the evidence to a model sends it outside Kavach to wherever `KAVACH_LLM_URL` points; leave it unset to keep everything local.
- No journal entry is written for a run.
