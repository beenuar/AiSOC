---
title: Amazon Security Lake
description: Deliver AiSOC findings into your Security Lake as OCSF Detection Findings in Parquet.
---

# Amazon Security Lake

AiSOC can write its findings into your Amazon Security Lake as a custom
source, so they sit beside the rest of your security data and every tool that
reads the lake sees them.

## What is written

Each alert becomes an OCSF 1.3.0 **Detection Finding** (`class_uid` 2004,
category Findings). The first time an alert is delivered it is a `Create`
(`type_uid` 200401). When it changes afterwards it is delivered again as an
`Update` (200402), or as a `Close` (200403) once it is resolved.

| OCSF field | From the alert |
| --- | --- |
| `finding_info.uid`, `metadata.uid` | alert id |
| `finding_info.title`, `message` | title |
| `finding_info.desc` | AI summary, else description |
| `finding_info.analytic` | the detection rule (id and name) |
| `finding_info.attacks` | MITRE ATT&CK techniques and tactic |
| `severity_id` | `info` 1, `low` 2, `medium` 3, `high` 4, `critical` 5 |
| `status_id` | New 1, In Progress 2, Suppressed 3, Resolved 4 |
| `observables` | affected IPs, hosts, users and email addresses, and indicators |
| `resources` | affected hosts and assets |
| `metadata.tenant_uid` | the AiSOC tenant |
| `time` | when the finding was created, or for an update when it changed (milliseconds, UTC) |

Objects follow what Security Lake asks of a custom source: Parquet with
Zstandard compression, one OCSF class per object, records sorted by time, and
the path

```
<source location>/region=<region>/accountId=<account>/eventDay=<YYYYMMDD>/aisoc-<run>.parquet
```

with the event day in UTC. Delivery runs every 15 minutes by default, inside
the five-minute-to-one-day window Security Lake asks for.

## Setting it up

1. In Security Lake, register a custom source with the event class
   **Detection Finding**. Security Lake returns the source's S3 location, a
   provider role and an external ID.
2. In AiSOC, open **Settings → Integrations → Amazon Security Lake** and enter
   the location (for example `s3://aws-security-data-lake-us-east-1-…/ext/aisoc/`),
   the region, the provider role ARN and the external ID. Leave the account as
   `external` unless you want the partition to carry an AWS account ID.
3. Save. The first run delivers the last day of findings, and each run after
   delivers what changed since the last one.

Running AiSOC in AWS, give no keys: the API assumes the provider role using
its own AWS credentials. Running outside AWS, give an access key and secret
for an identity that may assume the role (or write to the location
directly). Keys are encrypted at rest and never returned by the API.

## Checking delivery

The settings panel and `GET /api/v1/security-lake/deliveries` list every
object written, with its event day, finding count, S3 path and SHA-256, and
every failure with its reason. A failed run leaves the watermark where it was,
so the same window is delivered on the next run.

| Method | Path | Permission |
| --- | --- | --- |
| `GET` | `/api/v1/security-lake/settings` | `settings:read` |
| `PUT` | `/api/v1/security-lake/settings` | `settings:write` |
| `GET` | `/api/v1/security-lake/deliveries` | `settings:read` |
| `POST` | `/api/v1/security-lake/deliveries/run` | `settings:write` |

The MCP tool `aisoc_security_lake_deliveries` returns the same view.
`SECURITY_LAKE_EXPORT_ENABLED` and `SECURITY_LAKE_EXPORT_INTERVAL_SECONDS`
control the worker for the whole deployment.

## How it is tested

`services/api/tests/test_security_lake_live.py` runs on PostgreSQL against an
S3-compatible server over HTTP, through the same client used against AWS. It
reads each object back and checks the partition path, compression, sort
order, one class per object, the Detection Finding fields, updates delivered
as `Close`, the provider-role path, a failed write holding the watermark, and
tenant isolation. It does not run against an AWS account, so Security Lake's
own ingestion of the objects is not exercised in CI.

AWS's requirements for custom sources:
[Collecting data from custom sources in Security Lake](https://docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html).
