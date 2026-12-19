# Runbook: `AisocKafkaConsumerLagHigh`

> **Severity:** warning (ticket)
> **Alert source:** [`aisoc-kafka` group](../../infra/docker/alerts/aisoc.rules.yml)

## What the alert means

A fusion replica (`{{ $labels.instance }}`) has fallen more than
**10,000 messages behind** on the partitions it holds for **10 minutes**.
Either the consumer is slow (per-message processing time too high), the
partition count is too low for the current throughput, or the consumer is
stuck (deadlocked, crashing on the head message and retrying forever).

Fusion is the only service that reports its lag today
(`aisoc_fusion_consumer_lag`, absent rather than zero when it cannot be
read). It consumes `aisoc.raw_events`. For any other consumer, read the
lag from the broker with step 1 below.

## First five minutes

```bash
# 1. Per-partition lag breakdown.
docker compose exec kafka kafka-consumer-groups \
  --bootstrap-server kafka:29092 \
  --describe --group <consumer-group>

# 2. Lag per fusion replica, and whether the consumer is still moving.
docker compose --profile monitoring exec prometheus \
  wget -qO- 'http://localhost:9090/api/v1/query?query=aisoc_fusion_consumer_lag'
docker compose --profile monitoring exec prometheus \
  wget -qO- 'http://localhost:9090/api/v1/query?query=rate(aisoc_fusion_consumer_events_total[5m])'

# 3. Is the consumer stuck on a poison message?
docker compose logs <service> --tail 200 \
  | grep -E '"event":"kafka.*(error|retry|skip)"' \
  | tail -20

# 4. Ingest rate, to compare against the consume rate above.
docker compose --profile monitoring exec prometheus \
  wget -qO- 'http://localhost:9090/api/v1/query?query=sum(rate(aisoc_http_requests_total{job="aisoc-ingest"}[5m]))'
```

## Mitigation

- **Slow per-message processing:** the consumer needs more
  parallelism. The fusion service uses one `aiokafka` consumer
  per partition; increasing the partition count for the topic
  (without losing ordering guarantees) is the right knob.
  `kafka-topics --alter --topic aisoc.alerts.raw --partitions
  <N>` — but check the downstream consumer first; the fusion
  worker is the consumer here.
- **Poison message:** the consumer is retrying the head message
  forever. Skip with a one-off offset commit:
  `kafka-consumer-groups --reset-offsets --group <g> --topic
  <t>:<partition> --to-offset <offset+1> --execute`. ALWAYS
  capture the message body first so the post-mortem can replay
  it offline.
- **Consumer dead:** `docker compose restart <service>`. If it
  doesn't recover, the consumer config is at fault — check
  `KAFKA_BOOTSTRAP_SERVERS` env var resolves and the broker has
  the consumer's group in `kafka-consumer-groups --list`.

## Root cause

- Producer rate sustained 2x consumer rate means partition count
  is undersized for the current load. Quote the rate from step 4
  in the follow-up ticket so capacity planning has a number.
- Slow processing usually traces to an external call (HTTP API,
  DB query). Find the slow span in the consumer's structlog
  output filtered by `"event":"process_record"`.

## References

- Source rule: [`infra/docker/alerts/aisoc.rules.yml`](../../infra/docker/alerts/aisoc.rules.yml)
- Consumer code: `services/<svc>/app/workers/consumer.py`
- Kafka broker config: [`docker-compose.yml`](../../docker-compose.yml) (`kafka` service)

Updated: **2026-06-28** (Phase 2.5).
