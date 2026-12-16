# Runbook: `AisocWindowedDetectionSkipping`

> **Severity:** warning (ticket)
> **Alert source:** [`aisoc-pipeline-kpis` group](../../infra/docker/alerts/aisoc.rules.yml)

## What the alert means

`aisoc_fusion_consumer_windowed_rule_errors_total` rose in the last 10 minutes.
Fusion evaluates threshold rules (brute force, password spray, scans) and
sequence rules against state held in Redis. When a Redis call raises, the
rule is skipped for that event so the rest of the pipeline keeps moving,
and the skip is counted. Every counted skip is an event that no windowed
rule looked at.

The stateless rules keep firing during this, so alert volume alone will not
show the problem.

## First five minutes

1. Check Redis from a fusion pod or container:
   `redis-cli -u "$REDIS_URL" ping`. A timeout or `NOAUTH` is the usual cause.
2. Read fusion's logs for `windowed_detection.rule_error` and
   `windowed_detection.sequence_error`. The `error` field names the failure;
   a single `rule` value across every line means one rule is broken rather
   than Redis.
3. If Redis is down or failing over, restore it first. Skipped events are not
   re-evaluated afterwards; replay the window from the lake if the gap
   matters for an open investigation.

## Prevention

Run Redis with a replica and automatic failover (Sentinel or a managed
service) in any deployment that relies on windowed rules. The bundled
single Redis is a single point of failure for this rule family.
