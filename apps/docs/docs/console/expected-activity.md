---
title: Expected activity
sidebar_label: Expected activity
---

# Expected activity

Some findings describe work that somebody is employed to do. The finance IT
administrator adds people to finance groups; the backup service account reads
every share at 02:00. Without that context the triage agent sees a privileged
change and an analyst spends ten minutes establishing what the organisation
already knew.

Expected activity is how you write that down: **who** is expected to do
**what**, to **which targets**, from **where**. Triage reads it before the
model runs, records what it concluded with the verdict, and uses it for one
thing only: to move a corroborated match lower in the review queue.

## What it can and cannot do

| A match can | A match can never |
|---|---|
| Add a context block to the triage prompt | Close a finding. Auto-close is blocked whenever a duty matched, because a matching duty is exactly what a compromised administrator account produces |
| Lower the alert's review priority by one bounded factor (×0.8), shown with its reason in the queue | Change severity, status or the priority the vendor reported |
| Be cited in the verdict by duty id and version | Apply to another tenant, a look-alike identity or a whole domain |

The factor is applied only when the match is **corroborated and not
contradicted**:

- **Supports:** the source address is inside the duty's `source_networks`; the
  source has a known reputation of 20 or lower.
- **Contradicts:** the source address is outside the duty's networks; ingest
  classified the address as Tor, a public proxy or a residential proxy; the
  source has a known reputation of 70 or higher.

A match with no corroboration, or with any contradiction, is still recorded and
still shown to the model and the analyst, but it moves nothing.

## Recording a duty

In the console, administrators record, edit and delete duties under
**Settings > Expected activity**, which also runs the preview below. Duties live
under **`/api/v1/expected-activity`**. Reading them needs
`settings:read` and changing them needs `settings:write`; by default only the
`admin` and `tenant_admin` roles hold both. A worked example:

```bash
curl -X POST "$AISOC_URL/api/v1/expected-activity" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "actor": "jordan.lee@example.com",
    "actions": ["group.member.add", "group.member.remove"],
    "target_patterns": ["finance-*"],
    "target_exclude": ["finance-admins"],
    "source_networks": ["203.0.113.0/24"],
    "reason": "Finance IT administrator; maintains the finance access groups",
    "expires_at": "2027-06-30T00:00:00Z"
  }'
```

| Field | Rules |
|---|---|
| `actor` | One exact identity as ingest projects it (an email, user id or name). A leading `@` or any wildcard is refused: "anyone at this company" is the match this feature must never reward |
| `actions` | Required, 1 to 50 exact action names as ingest normalises them (for example `group.member.add`) |
| `target_patterns` | Required, 1 to 50 glob patterns over the target's name or id. A pattern that matches everything (`*`) is refused |
| `target_exclude` | Optional globs that take a target back out of scope |
| `source_networks` | Optional CIDRs the work is done from. `0.0.0.0/0` is refused because it corroborates nothing |
| `reason` | Free text for the analyst, shown to the model as quoted data. It decides nothing |
| `expires_at` | Optional. An expired duty is reported as expired and moves nothing |

`PUT /{id}` replaces a duty and increments its `version`; `DELETE /{id}` removes
it. Every create, update and delete is written to the audit log. Because each
verdict records the duty's id **and version**, editing a duty never rewrites
the explanation of an earlier verdict.

## Previewing before you rely on it

```bash
curl "$AISOC_URL/api/v1/expected-activity/preview?alert_id=$ALERT_ID" \
  -H "Authorization: Bearer $TOKEN"
```

The preview runs the same evaluator the triage worker runs over one of your
stored findings, with your duties as they are now, and returns what triage
would record:

```json
{
  "status": "match",
  "effect": "lower_review_priority",
  "observed": {"actor": "jordan.lee@example.com", "action": "group.member.add", "target": "finance-payroll"},
  "duty": {"id": "…", "version": 1},
  "supporting": [{"fact": "source_in_expected_network", "source": "duty.source_networks"}],
  "contradicting": [],
  "missing": []
}
```

## Reading the status

| `status` | Meaning |
|---|---|
| `match` | Actor, action and target all match an enabled, unexpired duty. `effect` says whether it moved anything |
| `target_out_of_scope` / `action_out_of_scope` | The actor has a duty, but not for this target or action |
| `expired` | The only duty that matched has expired |
| `actor_is_target` | Someone else changed the identity a duty belongs to (for example, added the finance administrator to a group). That person's duty never covers changes made to them |
| `no_duty` | The tenant has duties, none for this actor |
| `not_configured` | The tenant has recorded no duties |
| `missing_fields` | Ingest did not project an actor, action or target for this event; `missing` names which |
| `lookup_failed` | Triage could not read the duties table. This is named rather than treated as "nothing configured", and is never evidence of legitimacy |

### When context is missing

`missing_fields` means the connector's events do not carry the activity
projection the evaluator reads (`raw_event.activity.actor`, `.action`,
`.resource`, `.location`). That is decided at ingest, by the activity
projection for that connector type (`services/ingest/internal/activity`), not by
anything on this page. Preview a few of that
connector's alerts: if `observed` is empty for all of them, the connector has
no projection yet and expected activity cannot apply to it.

`lookup_failed` in a verdict means the triage worker could not reach Postgres
at the time; the worker logs `expected_activity.load_failed` with the error.

## Where it shows up

- **The verdict.** The investigation's verdict event carries the full
  assessment under `expected_activity`.
- **The investigation rail.** The alert's details show which duty and version
  matched, what supported or contradicted it, and any fields the event did not
  carry. Nothing is shown when triage recorded nothing or the tenant has no
  duties.
- **The alert.** `GET /api/v1/alerts/{id}` returns the recorded assessment as
  `expected_activity`; it is `null` until a live triage run records one. Shadow
  and replay runs never write it.
- **The queue.** A corroborated match appears in the row's priority basis as
  `matches expected activity <id> (version <n>)` beside its ×0.8 factor.

See [What triage reads](./triage-context.md) for the other sources triage
consults before a verdict.
