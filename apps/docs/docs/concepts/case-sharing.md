---
title: Sharing a case with outside responders
description: Give an incident-response firm, a partner's SOC or a regulator a scoped, expiring, audited view of one case, without an AiSOC account.
---

# Sharing a case with outside responders

Incidents pull in people who are not in your tenant: a retained IR firm, a
partner whose systems are involved, a regulator. A case can be shared with one
named person through a link. The link shows them what you chose, until a time
you chose, and every time it is used is recorded.

## Make a link

On a case, open **Outside responders** and choose **Share this case**. Give the
recipient's email, optionally their organisation, how long the link lasts (24
hours to 30 days) and what they see. They always see the case's title,
severity, status and description. Add any of:

| Scope | What it shows |
| --- | --- |
| `alerts` | The case's alerts: title, severity, time, and the hosts, users and IPs they name. |
| `iocs` | The indicators recorded on those alerts. |
| `comments` | The case's comment thread, including internal comments. |
| `comment` | Lets them add comments, marked `external:<their email>`. |

The link is shown once. AiSOC keeps only a SHA-256 of its token, so a lost link
is revoked and a new one made. The token sits after the `#` in the link, which
browsers do not send to servers or put in access logs; the page sends it in a
header instead.

## What the recipient sees

A page outside the console, with no sign-in, showing what the grant allows and
when it ends. If it allows commenting, they can write to your team in the case.

An expired, revoked or wrong link gets one answer, so the page does not reveal
whether a token ever existed.

## Who saw what

Each grant shows whether it is active, revoked or expired, and how many times
it was used. The audit log records the grant, its revocation, and every view and
comment under `case_share.*`, with the recipient named as
`external:<their email>`.

| Route | Permission |
| --- | --- |
| `POST /api/v1/cases/{id}/shares` | `cases:write` |
| `GET /api/v1/cases/{id}/shares` | `cases:read` |
| `DELETE /api/v1/cases/{id}/shares/{share_id}` | `cases:write` |
| `GET /api/v1/shared/case` | the link's token in `X-AiSOC-Share-Token` |
| `POST /api/v1/shared/case/comments` | the link's token, with the `comment` scope |

The MCP tool `aisoc_case_shares` lists a case's grants. It never returns a link
or token.
