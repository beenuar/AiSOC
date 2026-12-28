---
id: agentic-containment
title: Containment for AI attack agents
sidebar_label: Agentic containment
---

# Containment for AI attack agents

An AI attack agent moves from one stage of an intrusion to the next in
minutes. A response that waits for someone to read the alert, open a ticket
and then revoke a session arrives after the agent has moved on. AiSOC can
answer an agentic intrusion at the same speed, and it does so only where you
chose that, for that kind of intrusion.

The controls are on the **Agentic actors** page, under **Containment at
machine speed**, and in the API under `/api/v1/agentic/containment`.

## Scenarios

Each kind of agentic intrusion that AiSOC detects is a scenario. A scenario
has a fixed set of actions it may take. You choose which of them to use.

| Scenario | Detected by | Actions it may take |
| --- | --- | --- |
| An AI agent's tempo against your services | `agentic-tempo` | Block the source address |
| Web shell upgrade chain | `agentic-web-shell-chain`, `det-endpoint-297` | Isolate the host, block the source |
| Credentials and privileges changed in a burst | `weak-signal-credential-and-privilege` | Revoke sessions, disable the identity |
| Rotating webhook and callback endpoints | `agentic-callback-rotation` | Block the source, isolate the host |
| First model API call from a host | `agentic-llm-egress-first` | Isolate the host |
| A decoy's credentials or hostname used | `agentic-decoy-marker-used` | Block the source, isolate the host |

The actions are checked against this table whenever a policy is saved and
whenever it is read. A credential burst cannot isolate a host, even if
someone edits the stored row.

## Off, preview, live

Every scenario starts **off**, and nothing runs.

- **Preview** runs the shipped `agentic-intrusion-containment-v1` playbook
  as a dry run. Its plan, with each step it would have taken, is attached
  to the alert. Nothing is touched.
- **Live** runs the actions you ticked.

The deployment's switch for alert-triggered playbooks
(`AISOC_ALERT_PLAYBOOKS_ENABLED`) must also be on. Each action is still
dispatched through the governed path and graded against its capability
contract, exactly as any other response action is.

For this playbook, the scenario's mode replaces the deployment's
`AISOC_ALERT_PLAYBOOKS_LIVE` list. The tenant's policy is stored, audited
and changed in the console, so a change takes effect on the next alert
without a redeploy.

If the policy cannot be read (the API is unreachable or answers with an
error), nothing is contained. The alert says why.

## The approval

A live scenario can require an approval before it acts, and does so by
default.

- **Approval waits** sets how long the approval stays open. An approval
  nobody answers stays paused and does not act.
- **Escalate to admins after** puts an unanswered approval in front of the
  tenant's active tenant admins and SOC leads, as a push to the responder
  app, once. It must be shorter than the wait. An approval that was decided
  before the escalation time is not escalated.

## Authorised tests

A red-team or purple-team exercise looks exactly like the intrusion it
rehearses. Register it under **Authorised tests** with:

- the networks it runs from,
- the targets it may touch (hostnames, domains or addresses; `*` and `?`
  wildcards are allowed, but a pattern that matches everything is not), and
- its window, at most 31 days long.

Containment stands down for an alert from inside those networks against one
of those targets during that window. The decision records which test stood
it down.

The scope is signed when the test is registered. A test edited in the
database afterwards no longer verifies, stands nothing down, and shows as
**edited after signing**. A test can be ended early, and that is audited.

An alert that names no source address, or no target, is never treated as
inside a test.

## API

| Method and path | Permission | What it does |
| --- | --- | --- |
| `GET /api/v1/agentic/containment` | `settings:read` | Every scenario, its mode, actions and approval timing |
| `PUT /api/v1/agentic/containment/{scenario}` | `settings:write` | Sets one scenario; audited |
| `POST /api/v1/agentic/containment/decide` | `alerts:read` | What containment may do about one alert, and why |
| `GET /api/v1/agentic/authorised-tests` | `settings:read` | Registered tests, with state and whether each still verifies |
| `POST /api/v1/agentic/authorised-tests` | `settings:write` | Registers a signed test window; audited |
| `DELETE /api/v1/agentic/authorised-tests/{id}` | `settings:write` | Ends a test early; audited |
| `POST /api/v1/approvals/{id}/escalate` | `approvals:write` | Escalates an unanswered approval once (called by the playbook sweeper) |

Both SDKs expose these calls as `agentic.containment`, `agentic.set_containment`
/ `setContainment`, `agentic.authorised_tests` / `authorisedTests`,
`agentic.register_test` / `registerTest` and `agentic.end_test` / `endTest`.
The MCP server's `aisoc_agentic_containment` tool reads the policies and the
tests. It cannot change either: turning containment on, or standing it down,
is an operator's decision.
