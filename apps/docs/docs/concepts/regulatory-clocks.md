---
title: Regulatory reporting clocks
---

# Regulatory reporting clocks

When an incident triggers a reporting duty, the deadline runs from a moment
the regulator defines, and it is short. A case can carry one clock per
regime: AiSOC computes the deadline, keeps it on the case, records the filing
and drafts the report from what the case holds.

## What AiSOC decides, and what it does not

AiSOC does **not** decide whether a duty applies. Whether an entity is in
scope, whether an incident is "significant" or "material" is a legal
judgement, so the reporting officer (or an analyst on their behalf) starts
the clocks that apply and says from when.

AiSOC computes each deadline from that time, shows what is left or how far
past due it is, records when the report was filed with the authority's
reference, or records that it was not required with the reason, and builds a
draft.

## Regimes

| Regime | Deadline | Clock starts | Source |
| --- | --- | --- | --- |
| CERT-In incident report | 6 hours | when the incident was noticed or brought to notice | [Global Law Experts](https://globallawexperts.com/news/what-is-the-certin-breach-reporting-in-india) |
| NIS2 early warning | 24 hours | awareness of a significant incident | [Opsio](https://opsiocloud.com/in/blogs/cert-in-vs-nis2-incident-reporting/) |
| NIS2 incident notification | 72 hours | awareness of a significant incident | [Opsio](https://opsiocloud.com/in/blogs/cert-in-vs-nis2-incident-reporting/) |
| NIS2 final report | one month | awareness (Article 23 counts from the notification; awareness is never later) | [Opsio](https://opsiocloud.com/in/blogs/cert-in-vs-nis2-incident-reporting/) |
| GDPR Article 33 | 72 hours | awareness of the personal data breach | [GDPR Article 33](https://www.legislation.gov.uk/eur/2016/679/article/33/adopted) |
| SEC Form 8-K Item 1.05 | 4 business days | the materiality determination | [PwC Viewpoint](https://viewpoint.pwc.com/dt/us/en/sec/cdis/cdis_US/exchange_act_form_8k__1_US/questions_and_answer__15_US/section104b.html) |

All times are UTC. SEC business days are counted Monday to Friday and US
federal holidays are not subtracted, so the computed deadline can be a day
earlier than the legal one and is never later. Wherever a regime is
ambiguous, AiSOC takes the reading that gives the earlier deadline.

## The draft

`GET /api/v1/cases/{id}/regulatory-clocks/{regime}/draft` builds a draft from
the case and its linked alerts: the case reference, summary, description,
severity and status, when the clock started, first and last related activity,
the affected systems and ATT&CK techniques recorded on the linked alerts, and
the alert count.

Everything the case does not hold (the reporting entity's details, the
services and people affected, cross-border impact, containment taken, the
suspected cause) is written as `[to be completed by the reporting officer]`.
None of it is estimated.

## API

| Method | Path | Permission |
| --- | --- | --- |
| `GET` | `/api/v1/regulatory-regimes` | `cases:read` |
| `GET` | `/api/v1/cases/{id}/regulatory-clocks` | `cases:read` |
| `POST` | `/api/v1/cases/{id}/regulatory-clocks` | `cases:write` |
| `POST` | `/api/v1/cases/{id}/regulatory-clocks/{clock_id}/close` | `cases:write` |
| `GET` | `/api/v1/cases/{id}/regulatory-clocks/{regime}/draft` | `cases:read` |

Starting a clock that is already running on the case keeps the original
start time. A start time must carry a timezone and cannot be in the future.
Closing a clock as not required needs a reason. The console shows all of
this as the **Regulatory reporting** panel on the case page.
