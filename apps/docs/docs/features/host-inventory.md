---
sidebar_position: 2
title: Hosts and telemetry health
description: Every host that sends telemetry, whether or not it alerts; the collectors that relay them; and the hosts and collectors you expect that went quiet.
---

# Hosts and telemetry health

The alert view lists the hosts that alerted. A machine that sends telemetry
and never alerts does not appear there, so it was hard to tell a quiet,
healthy estate from one where half the machines stopped logging. The
**Hosts and telemetry** page (`/hosts`) answers that from the event lake.

## What it shows

- **Hosts** that sent an event in the window (the last hour, 24 hours or 7
  days), whether or not they alerted. Each has its event count, first and
  last event, the sources and collectors it came through, the alerts that
  name it, and a link that opens its events in Explore. Names are compared
  without regard to case inside a tenant, because the same Windows machine
  arrives as `WS-01` from one source and `ws-01` from another.
- **Collectors**: the forwarders that relayed events, such as a Fluent Bit
  agent relaying Windows Event Forwarding or a syslog relay in front of a
  site's firewalls, with how many hosts each relayed for. A collector is
  never listed as one of its own hosts.
- **Events naming no host**, counted rather than hidden, so a source that
  never fills the host field is visible.

## Expected hosts and collectors

A host with no alerts is not healthy by default. Register the hosts and
collectors that should always report, each with a threshold in minutes, and
each one gets a status:

| Status | Meaning |
| --- | --- |
| **reporting** | Its last event is within the threshold. |
| **quiet** | Past the threshold, but within three times its own usual gap. A printer that logs every six hours is quiet, not stale, two hours after its last line. |
| **stale** | Past both its threshold and its usual rhythm. |
| **silent** | Nothing in the last seven days. |

The usual gap is the seven-day look-back divided by the number of hours the
source logged in, so a low-volume source is judged against itself rather than
against a busy one.

## How collectors are named

Events sent through an ingest token (`/v1/inbox/...`) or the syslog listener
carry the token's **label** as their collector, recorded on ingest as
`metadata.collector`. The label is set when the token is minted, so it names
the forwarder the way you think of it, and nothing on the other end of the
connection can change it. Give each forwarder its own token to tell them
apart.

For Windows events relayed as JSON, the generic template files an event under
the machine named in `Computer` (or `winlog.computer_name`), not under the
shipper's own `hostname`, so a Fluent Bit or NXLog collector does not appear
as the source of every event it relays.

## Managed service providers

On the managed-portfolio page, **Hosts sending telemetry, per customer** shows
each customer's host count, collectors, expected sources and how many are
stale or silent. A customer with no telemetry at all is marked as such. Host
names are counted per customer and never merged: `WS-01` in two customers is
two machines. Only customers in your own portfolio scope are read.

## API

| Route | Permission |
| --- | --- |
| `GET /api/v1/hosts/inventory?hours=&q=&limit=` | `lake:query` |
| `POST /api/v1/hosts/expected` | `connectors:write` |
| `DELETE /api/v1/hosts/expected/{id}` | `connectors:write` |
| `GET /api/v1/mssp/portfolio/hosts?hours=` | membership of an operator organisation |

Both SDKs expose `hosts.inventory()`, `hosts.add_expected()` /
`addExpected()` and `hosts.remove_expected()` / `removeExpected()`. The MCP
tool `aisoc_host_inventory` reads the inventory and is read-only.
