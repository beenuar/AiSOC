---
title: Training mode
description: Work one of your own closed incidents again from the alerts alone, then see your call scored against what the case recorded.
---

# Training mode

The best training material a SOC has is its own history. Training mode replays
a closed incident to an analyst blind and scores their call against what the
case actually recorded.

## What counts as a scenario

A case the team resolved or closed, with a decided disposition (true positive,
benign true positive, false positive, benign or duplicate) on at least one of
its alerts. Open cases and cases nobody reached a conclusion on are not offered.

## What the analyst sees

What the first responder saw: the case's title and its alerts, with their
descriptions, entities, times and a raw evidence excerpt. Nothing that gives the
ending away: no dispositions, no agent verdicts or summaries, no case summary or
resolution, no comments, no recorded techniques, no actions.

## The four questions, and the score

| Question | Answer key, read from the case | Weight |
| --- | --- | --- |
| Verdict | True positive if any alert was dispositioned one; false positive if every decided alert was false positive, benign or a duplicate | 40 |
| Severity | The case's severity. One tier off earns half. | 20 |
| ATT&CK techniques | The techniques recorded on the case, compared as overlap | 25 |
| Response actions | The verbs whose approvals on the case were approved, compared as overlap | 15 |

A part the case did not record (no techniques, no approved action) is shown as
not scored and left out, and the score is taken over the parts that were. An
analyst is never marked down against an answer nobody wrote.

After submitting, the analyst sees the score, the per-part breakdown and what
the case recorded. An attempt is submitted once; another try is a new attempt.

## Who sees what

Anyone with `cases:read` can train. Attempts are personal: only the analyst who
started one can read or submit it. A lead with `reports:read` can list the
team's attempts and scores, without the answers of attempts still in progress.
Training never writes to the case.

| Route | Permission |
| --- | --- |
| `GET /api/v1/training/scenarios` | `cases:read` |
| `POST /api/v1/training/attempts` | `cases:read` |
| `GET /api/v1/training/attempts/{id}` | `cases:read`, own attempt |
| `POST /api/v1/training/attempts/{id}/submit` | `cases:read`, own attempt |
| `GET /api/v1/training/attempts?scope=team` | `reports:read` |

The MCP tool `aisoc_training_scores` lists scenarios and attempts. It cannot
take a drill.

## AI attack agent drills

Training mode can only replay what the tenant has closed. Most tenants have
not yet closed a case on an agent that rewrote its payload after a block, a
test window edited after it was signed, or an assistant acting beyond the
person it acts for. The training lab at `/agentic/lab` ships drills for
those. They are synthetic, written to teach, and every drill says so.

Each drill gives a briefing and the evidence, and asks four things: is it an
AI agent (the five answers the product gives), which containment scenario it
falls under, the first action (including standing down for an authorised test,
or watching), and which evidence decided it. Scoring is 40 for the verdict,
20 each for the scenario and the action, and up to 20 for the evidence by
overlap. The answer key and the reason come back with the score.

Every key is held by a test to the product's own verdict rules and
containment catalogue, so a drill cannot teach an answer the product would not
give, or an action a scenario may not take. Attempts are personal and stay in
the tenant.

| Route | Permission |
| --- | --- |
| `GET /api/v1/agentic/lab` | `alerts:read` |
| `GET /api/v1/agentic/lab/{drill_id}` | `alerts:read` |
| `POST /api/v1/agentic/lab/{drill_id}/attempts` | `alerts:read` |

Both SDKs expose `agentic.lab()`, `lab_drill()` / `labDrill()` and
`lab_attempt()` / `labAttempt()`. As with training mode, no MCP tool takes a
drill: the score is meant to say what a person knows.
