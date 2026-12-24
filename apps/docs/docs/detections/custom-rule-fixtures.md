---
title: Custom rule fixtures
description: True-positive and benign events a custom rule must pass before it runs, and on every edit.
---

# Custom rule fixtures

A custom detection rule carries its own tests: **true-positive fixtures**
(events it must fire on) and **benign fixtures** (events that look like the
attack and must not fire it). They are evaluated with the same rule engine
the rule runs under.

## The two rules

- **No fixtures, not active.** A custom rule can only be made `active` with at
  least one true-positive and one benign fixture, and with its body passing
  all of them. A rule nobody has shown to fire is a rule nobody knows works.
- **No breaking changes.** Changing the body or language of a rule that has
  fixtures is checked against all of them first. A body that stops firing on
  a stored true positive, or starts firing on a stored benign event, is
  refused with the fixture it broke. To change what a rule is meant to catch,
  change its fixtures, deliberately.

On an active rule, a new fixture must already pass, and the last fixture of
either kind cannot be removed. Take the rule out of `active` to change its
intent.

Built-in rules are not gated here: their body comes from the compiled corpus,
which carries its own tests, and cannot be edited in the console.

## Where it is enforced

Every door that can switch a custom rule on or rewrite it:

| Door | What happens |
| --- | --- |
| `PATCH /api/v1/rules/{id}` | `409` with the reason and the per-fixture evaluation |
| `POST /api/v1/detection/rules` with `enabled: true` | `409` unless `fixtures` are supplied and pass |
| `PATCH /api/v1/detection/rules/{id}` | `409`, as above |
| `POST /api/v1/detection/rules/bulk-toggle` | rules that may not be enabled are listed in `refused` with their reason; the rest are enabled |
| Proposal promotion | the proposal's fixtures become the rule's own; an edit must pass the rule's stored fixtures and the proposal's |

## Managing fixtures

In the console, a custom rule's page has a **Fixtures** section: add an event
as a true positive or as benign, see whether the saved rule passes each one,
and remove one. Through the API:

| Route | Permission |
| --- | --- |
| `GET /api/v1/rules/{id}/fixtures` | `rules:read` |
| `POST /api/v1/rules/{id}/fixtures` (a list of `{kind, label, event}`) | `rules:write` |
| `DELETE /api/v1/rules/{id}/fixtures/{fixture_id}` | `rules:write` |

The MCP tool `aisoc_get_rule_fixtures` returns the same view to an agent.

Rules that were already active before fixtures existed keep running. The gate
applies to the next change: enabling one again, or editing its body.
