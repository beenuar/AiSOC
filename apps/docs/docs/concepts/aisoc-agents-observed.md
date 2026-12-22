---
title: AiSOC watching its own agents
description: AiSOC's triage and investigation agents report every model and tool call as AI runtime telemetry, and the same rules that watch your agents watch them.
---

# AiSOC watching its own agents

AiSOC runs AI agents of its own: triage, investigation, the copilot. They read
untrusted alert text, call models, and call tools. If AiSOC asks you to watch
your agents, it should be watched the same way. It is.

## What is reported

Every model call that goes through the agents service's single LLM chokepoint,
and every tool call that goes through its tool registry, becomes one
`ai_runtime` event, pushed to ingest under the tenant the work was done for.
From there it takes the path any customer's AI telemetry takes: normalised to
OCSF class 6003 (API Activity), recorded in the [AI estate](./ai-estate.md)
inventory, and run through the AI runtime rule pack.

| Field | Model call | Tool call |
| --- | --- | --- |
| `agent_id` | `aisoc-agents/<agent>` | `aisoc-agents/<agent>` |
| `tool_name` | `chat` | the tool's name |
| `outcome` | `success` or `error` | `success`, `error`, or `denied` |
| `model`, `provider` | as configured | not sent |
| `prompt_sha256` | hash of what was sent | not sent |
| `prompt_secret_kinds` | kinds of secret found in what was sent | not sent |
| `prompt_tokens`, `completion_tokens` | when the provider reported them | not sent |

Prompt text is never sent. The secret check runs on the prompt **after** AiSOC's
egress pseudonymisation, so it describes what actually left for the provider: a
key the pseudonymiser replaced is not reported as sent, and a key that went out
because pseudonymisation was off for that tenant, or because the model is local,
is.

Token counts the provider did not report are left out, not sent as zero.

## What fires

Two rules in the shipped pack apply directly:

- **Credential Material Present in an AI Prompt** fires when a model call sent
  an AWS key, a GitHub token, an OpenAI key, a Slack token or a private key.
- **AI Agent Tool Call Denied** fires when an agent asked for a tool outside its
  scope, a tool that does not exist, or a call its identity could not support.
  For an AiSOC agent that usually means an alert told it to try something.

The chain is tested end to end: the agents' builders produce the fixtures, the
ingest normaliser turns them into OCSF through the real `ai_runtime` profile,
and the real detection engine fires both rules on them, with a twin that must
not fire for each.

## Where to see it

The **AI estate** page has an *AiSOC's own agents* panel: each agent seen, the
models and tools it called, the rules that fired on it, and the recent alerts.
The same view is `GET /api/v1/ai-security/aisoc-agents` (needs
`ai_estate:read`) and the MCP tool `aisoc_aisoc_agents_observed`.

Until an agent has run for a tenant, the panel says nothing has been seen and
how reporting is switched on. It does not show an empty list as a healthy one.

## Switching it

| Variable | Default | Meaning |
| --- | --- | --- |
| `AISOC_AGENT_SELF_OBSERVATION` | `1` | `0` stops reporting. |
| `AISOC_INGEST_BASE_URL` | `http://ingest-worker:8080` | Where events are pushed. Unset means nothing is sent. |
| `AISOC_INGEST_SERVICE_TOKEN` or `AISOC_SERVICE_TOKEN` | none | The token ingest accepts for batch pushes. |

Reporting is buffered and pushed in the background. A push that fails is
counted and dropped; it never slows or fails the agent's own work.
