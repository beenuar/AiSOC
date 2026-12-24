---
title: Intelligence to action
description: Exposed credentials become a password reset waiting for approval, and a domain imitating your brand becomes a takedown case.
---

# Intelligence to action

Threat intelligence that only decorates an alert still needs someone to act on
it. AiSOC turns two kinds of intelligence into the next step for you:

| What the alert's intelligence says | What AiSOC does |
| --- | --- |
| A user's credentials are exposed | Proposes a password reset for that user. It waits in the approval queue; nothing is reset until someone approves it. |
| A domain or URL imitates your brand (lookalike, phishing or defacement) | Opens a case of type `takedown`, linked to the alert, with the domain it imitates and the providers that reported it. |

## Where the signals come from

AiSOC reads each alert's `enrichment_data`, which fusion writes from the
enrichment service, plus the rule that raised it:

- **Brand impersonation**: the `brand_risk` context an enrichment provider
  returns for a domain or URL. Cyble Vision reports lookalikes, phishing and
  defacement for the domains and URLs it looks up.
- **Exposed credentials**: an alert from the Entra leaked-credentials rule
  (`entra-signin-leaked-credentials`), with the user taken from the alert's
  affected users; or `dark_web` context for an email address whose categories
  name credentials (a credential dump, for example). A dark-web mention of a
  domain, such as a ransomware leak-site listing, is not a credential leak and
  starts nothing.

The Cyble enrichment client looks up IPs, domains, URLs and hashes. It does
not look up email addresses yet, so Cyble's own credential-exposure data does
not reach this path until that lookup is added.

## How it runs

A worker in the API checks new alerts every five minutes
(`INTEL_ACTIONS_INTERVAL_SECONDS`, default 300; `INTEL_ACTIONS_ENABLED`
switches it off). It is idempotent: an alert is acted on once per subject, and
a second alert about the same user or domain within seven days links to the
open proposal or case instead of opening another.

Each tenant can switch either response off. The proposal carries the
intelligence that led to it, so the approver sees why.

## API

| Method | Path | Permission |
| --- | --- | --- |
| `GET` | `/api/v1/intel-actions/settings` | `alerts:read` |
| `PUT` | `/api/v1/intel-actions/settings` | `settings:write` |
| `GET` | `/api/v1/intel-actions` | `alerts:read` |
| `POST` | `/api/v1/intel-actions/evaluate/{alert_id}` | `alerts:write` |

The MCP tool `aisoc_intel_actions` returns the settings and what intelligence
led to. In the console it is the **Intelligence to action** panel on the Threat
Intelligence page.

## Proof

`services/api/tests/test_intel_actions_live.py` seeds alerts on PostgreSQL in
the shape fusion writes, runs the sweep and the routes, and checks the pending
reset proposals, the takedown case, the link to an open proposal, the switches
and tenant permissions. `services/fusion/tests/test_alert_enricher_intel_context.py`
proves that brand and dark-web context reaches `enrichment_data` from a real
enrichment service.
