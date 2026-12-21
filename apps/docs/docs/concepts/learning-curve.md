---
id: learning-curve
title: Learning curve
sidebar_label: Learning curve
---

# Learning curve

AiSOC learns from analysts in two ways: an analyst's corrected verdict is
remembered for similar alerts, and a reason that several analysts give
becomes a context statement the agent reads on later alerts. The learning
curve shows whether that is working for your tenant.

It is on **SOC Insights**, and from the API at
`GET /api/v1/feedback/learning-curve?months=6` (permission `alerts:read`).

## Per month

| Field | Meaning |
| --- | --- |
| `ai_triaged` | Alerts raised that month that the triage agent decided or annotated, on the model path or the deterministic path. |
| `analyst_replaced` | Of those, alerts whose verdict an analyst set afterwards. |
| `replaced_share` | `analyst_replaced / ai_triaged`, or `null` below 20 triaged alerts. |
| `context_statements_written` | Context statements created from corroborated analyst feedback. |
| `overrides_remembered` | Corrected verdicts written to the agent's memory. |

## Reading it

A falling share alongside memory being written is what learning looks like.

The share is an upper bound on the agent's error rate, not the rate itself.
The alert keeps only its latest verdict, so an analyst deciding an alert the
agent declined to decide (`needs_review`) counts the same as an analyst
correcting a wrong verdict.
