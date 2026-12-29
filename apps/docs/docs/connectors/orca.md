---
sidebar_position: 20
title: Orca Security
description: Orca Security CNAPP alerts across workload, container, cloud configuration, identity, and data risk surfaces into AiSOC through the serving layer query API.
---

# Orca Security

The Orca Security connector pulls **security alerts** from an Orca
tenant into AiSOC. One connector instance covers every Orca surface —
**workload**, **container**, **cloud configuration (CSPM)**, **identity
(CIEM)**, and **data risk (DSPM)** — because the serving layer's `Alert`
model aggregates findings across all of them. There is no per-product
configuration to babysit.

## What you get

| Source | Orca endpoint | Notes |
|---|---|---|
| Alerts | `POST /api/serving-layer/query` | `Alert` model, alerts created in the poll window, paged by offset |

Events are normalized with `source: orca` and the original Orca alert
envelope is preserved on `raw_event` so playbooks can target specific
finding categories (e.g. `IAM`, `Vulnerability`, `Misconfiguration`).

## Prerequisites

- An **Orca Security tenant** with an admin or auditor-class user.
- An Orca **API token** scoped to read alerts. Tokens are minted in the
  Orca console under **Settings → Users & Permissions → API Tokens →
  Create Token**.

API tokens are long-lived; copy the secret immediately — Orca only
shows it once.

## Setup walkthrough

### 1. Create the API token

1. In the Orca console, **Settings → Users & Permissions → API Tokens →
   Create Token**.
2. Name the token `aisoc-prod` (or similar) and set an expiry — match it
   to your secrets-rotation policy.
3. Assign the role **Auditor** (read-only) or higher. Auditor is
   sufficient for alert ingestion.
4. Copy the token value to a password manager.

### 2. Add the connector in AiSOC

1. **Connectors → Add connector → Orca Security**.
2. **API Token** — paste the token from step 1.
3. **API URL** — leave blank unless you're on a region-specific
   endpoint. The default `https://api.orcasecurity.io` works for the
   standard commercial cloud.
4. **Test connection** — AiSOC sends a one-row serving layer query to
   confirm the token is valid and live.
5. **Save**.

## Polling details

- Default interval: **300 seconds**.
- Each poll queries the `Alert` model for alerts created at or after the
  start of the window (`CreatedAt >= <ISO-8601 time>`), oldest first, 200
  alerts per request. The connector pages with `start_at_index` and keeps
  requesting pages until one comes back shorter than the page size, so a
  window with more than 200 alerts is read in full.
- The window is two poll intervals wide, so a poll the scheduler skipped is
  re-read by the next one. After a failed or empty poll it opens at the last
  alert AiSOC ingested (up to seven days back) instead of sliding forward,
  and alerts already ingested are dropped by the checkpoint.
- A single poll reads at most 25 pages (5,000 alerts). If that limit is
  reached AiSOC logs a warning (`connector.paging.page_cap_reached`) with the
  page and alert counts, and the next poll continues from the last ingested
  alert.
- The query does not filter on alert status. Alerts are selected by
  creation time only, so a later status change of an alert already ingested
  is not re-posted.

## Severity mapping

Orca uses a 5-tier severity ladder. AiSOC's canonical ladder is 4-tier:

| Orca severity | AiSOC severity |
|---|---|
| `hazardous` | `high` |
| `imminent_compromise` | `high` |
| `critical` | `high` |
| `high` | `high` |
| `medium` | `medium` |
| `low` | `low` |
| `informational` | `info` |

`hazardous` is Orca-internal terminology for "actively exploited" and is
unambiguously high-impact, so it collapses into `high`. The original
tier is preserved under `raw_event.state.severity` so playbooks that
need to distinguish `hazardous` vs `critical` vs `high` still can.

## Coverage breakdown

The serving layer `Alert` model includes findings from every Orca
module you license:

| Module | What you'll see in AiSOC |
|---|---|
| **Workload** | Vulnerable packages, malware, runtime drift, exposed secrets in workloads |
| **Container / Kubernetes** | Image vulnerabilities, runtime risks, K8s misconfig |
| **CSPM** | Misconfigured S3 buckets, public DBs, IAM drift, network exposure |
| **CIEM** | Over-privileged identities, unused permissions, role-chain risks |
| **DSPM** | Sensitive data exposure, data-flow risks, compliance breaches |

If a module isn't licensed on the tenant, no alerts of that type appear
— there is nothing to disable in AiSOC.

## Live actions

The Orca connector is **read-only** as of v7.3.1. Containment for cloud
findings flows through the
[AWS Security Hub](/docs/connectors/aws-security-hub),
[AWS GuardDuty](/docs/connectors/aws-guardduty),
[Cloudflare](/docs/connectors/cloudflare), or
[GCP Cloud Audit](/docs/connectors/gcp-cloud-audit) connectors.

## Troubleshooting

**`orca auth failed: HTTP 401`** — the API token is wrong, expired, or
revoked. Test directly:

```bash
curl -X POST https://api.orcasecurity.io/api/serving-layer/query \
  -H "Authorization: Token $ORCA_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query": {"models": ["Alert"], "type": "object_set"}, "limit": 1}'
```

A 200 response with a JSON body confirms the token is good — the issue is
then in the AiSOC field value.

**`orca auth failed: HTTP 403`** — the token's role does not have
permission to read alerts. Reassign the token to **Auditor** or higher
in **Settings → Users & Permissions → API Tokens → Edit**.

**`events_added: 0` between polls** — the tenant created no new alerts
since the last ingested one. That is the expected steady state for a quiet
tenant.

**`orca.fetch_failed` with `reason=rate_limited`** — Orca answered HTTP 429.
The poll is recorded as failed and the next one re-reads the window; if it
persists, lengthen the polling interval.

**The connector turns unhealthy after a poll** — the first request of the poll
failed, so nothing was read and the last sync time did not move. The
`orca.fetch_failed` log line carries the HTTP `status`, or a `reason` of
`html_response`, `invalid_json` or `rate_limited`; `orca.fetch_exception` names
a connection error or timeout. `html_response` means **API URL** points at the
Orca web console: use the API address described below. The connector returns to
healthy on the next successful poll, including one that finds no new alerts.

**Tenant on a region-specific endpoint** — set the **API URL** field to
the regional value (e.g. `https://api.eu.orcasecurity.io`). The console
URL is **not** the API URL.

## Related

- [Wiz](/docs/connectors/wiz) — alternative CNAPP path with broader
  cloud-graph context.
- [Prisma Cloud](/docs/connectors/prisma-cloud) — alternative CNAPP from
  Palo Alto Networks.
- [Lacework](/docs/connectors/lacework) — alternative CNAPP focused on
  workload + compliance.
- [AWS Security Hub](/docs/connectors/aws-security-hub) — native AWS
  finding aggregation for AWS-only deployments.

<!-- BEGIN GENERATED FIELD REFERENCE -->

## Configuration reference

{/* Generated by scripts/generate_connector_docs.py from the connector's
    schema(). Edit the schema, not this table. */}

| Field | Label | Type | Required | Default | Notes |
|-------|-------|------|----------|---------|-------|
| `api_token` | API Token | secret | yes | — | **encrypted at rest** |
| `api_url` | API URL | string | no | `https://api.orcasecurity.io` | Override only if your tenant lives on a region-specific Orca endpoint. The default works for the standard commercial cloud. Use the API address (https://api.{region}.orcasecurity.io), not the web console address. |

:::note Credential handling
`api_token` is encrypted at rest by the credential vault before the row is written, and decrypted only at poll time. The value is never logged and never returned by the API. See [credential vault](../operations/credentials.md).
:::

<!-- END GENERATED FIELD REFERENCE -->
