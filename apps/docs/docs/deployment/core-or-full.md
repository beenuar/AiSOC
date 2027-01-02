---
id: core-or-full
title: Core or full
sidebar_label: Core or full
description: Which Compose profile to run, what the full profile adds, and what fits on a 16 GB host.
---

# Core or full

AiSOC ships two Compose profiles. **Start with core.** Move to full when you
need the event lake, the entity graph or behavioural baselining, and have the
memory for it.

| | Core (`make up`) | Full (`make up-full`) |
|---|---|---|
| What it does | Every step that turns events into triaged alerts: ingest, normalization, detection, correlation, triage, response, the console | Everything in core, plus long-range search, the entity graph and baselining |
| Docker memory | 8 GB | about 12 GB |
| Suggested host | 4 vCPU, 16 GB | 8 vCPU, 32 GB |

The memory figures are what Docker needs, from the
[installation requirements](../installation.md). The host sizes are the ones
the [cloud templates](./cloud.md) use, which leave room for the operating
system and for load. Core's figures come from measured
runs on the [performance page](../operations/performance.md); full has not been
measured under event load the same way, so treat its figure as a floor.

## On a 4 vCPU, 16 GB host, run core

Core fits with headroom. Full also starts in that space, but the lake, the
graph and the search index compete with the event pipeline for the same four
cores, and everything gets slower, including pages in the console.

Two things help on a small host:

- **If every tenant uses its own model provider**, start with
  `make up-own-provider` instead of `make up`. The bundled model is not
  started, which frees about 3 GB once it would have been serving requests.
  See [where the model runs](../operations/where-the-model-runs.md).
- **Keep chatty sources filtered at the forwarder.** A Windows workstation
  with Sysmon sends far more events than a server with the Security channel
  alone. Detection does not need every event type.

## What full adds

| Service | What it gives you | What happens without it |
|---|---|---|
| ClickHouse | The event lake: SQL over every normalized event, and the hunt surface | Alerts still fire; alerting never reads the lake. Hunts over raw history are unavailable |
| Neo4j | The entity graph: traversals and blast radius in investigations | Investigations run without graph context; the graph tools report that it is not part of the deployment |
| OpenSearch | Full-text search over archived events | Nothing in core queries it |
| Enrichment | Threat-intel and vulnerability context added at correlation time | Alerts fire without that context |
| UEBA | Behavioural baselines per user and host | No baseline-deviation signals |
| Kafka UI | A browser view of the event topics | Use `docker compose exec kafka` instead |

`make up-full` also switches on the lake writer and the entity graph, so the
services above receive data from the first event.

## Changing profile later

Moving from core to full keeps everything core already stored. Run
`make up-full`; the extra services start and the lake fills from that point
on. It does not backfill events that arrived while you were on core.
