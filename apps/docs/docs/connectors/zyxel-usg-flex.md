---
title: Zyxel USG FLEX (syslog)
description: Send Zyxel USG FLEX H series and earlier Zyxel firewall logs to AiSOC over syslog.
---

# Zyxel USG FLEX (syslog)

Zyxel firewalls send their logs to the [syslog listener](./syslog-listener.md).
There is nothing to install and no separate token: a line in either of
Zyxel's remote log formats is recognised and normalised with the
`zyxel-usg-flex` template. This covers the USG FLEX H series (uOS), whether
managed locally or from Nebula, and the USG FLEX, ATP and USG firewalls
before it.

## Setting up the firewall

1. Set up the syslog listener and its token first, as described in
   [Syslog listener](./syslog-listener.md). For an MSP this is usually a site
   collector per customer, each with that customer's token.
2. On the firewall, go to **Log & Report > Log Settings > Remote Syslog
   Server**, turn the server on, and enter the listener's address and port.
3. Choose the **Log Format**. Both work:
   - **CEF/Syslog** (recommended). Carries the model and firmware in the CEF
     header, which AiSOC records.
   - **Syslog**, Zyxel's own key="value" format.
4. Under **Log Category Setting**, choose the categories to send. Security
   services (IDP, Anti-Malware, Sandbox, reputation and threat filters),
   Security Policy, VPN and User are the ones most worth having.

On a Nebula-managed device the same settings are under the site's firewall
syslog configuration in Nebula.

## What AiSOC keeps

| From the firewall | Where it goes |
| --- | --- |
| Hostname in the syslog header | `device.hostname` |
| `dvchost` | `device.name` |
| `devID` (the device's MAC-based ID) | `device.uid` |
| Model and firmware (CEF header) | `metadata.product.name`, `metadata.product.version` |
| `src`, `dst` and their ports | `src_endpoint`, `dst_endpoint`; in the Syslog format `src="192.0.2.5:443"` is split into address and port |
| `user`, `suser` | `actor.user.name` |
| `cat` (the Zyxel category), `class`, `note`, `ZYnote`, `ZYlevel` | `metadata.labels.zyxel_*` |
| Syslog priority and the CEF header severity | `metadata.labels.syslog_severity`, `metadata.labels.cef_severity` |
| The line exactly as it arrived | `raw_data` |

Severity comes from the syslog priority, which the firewall sets from its own
levels (emerg, alert, crit, error, warn, notice, info). The CEF header
severity is kept as a label but not used: Zyxel fills it with its own scale,
not CEF's 0 to 10.

Firmware that writes the year after the timestamp
(`Jan 26 16:54:41 2024 usgflex100 ...`) is read with the device's year, and
the hostname after it.

## Classes

| Zyxel category (`cat`) | OCSF class |
| --- | --- |
| IDP, ADP, Anti-Malware, Sandbox, IP Reputation, URL Threat Filter, DNS Threat Filter, Email Security | 2001 Security Finding, promoted to an alert |
| User | 3002 Authentication |
| Content Filter | 4002 HTTP Activity |
| Everything else: Security Policy, traffic, IKE, IPSec, SSL VPN, interfaces, system | 4001 Network Activity |

The category names are the ones Zyxel documents for its CEF logs. A category
not in the table, or named differently by a firmware, falls to Network
Activity rather than being lost; detection rules still see every event.

## Checking your device and firmware

The fixtures the parser is tested against are lines Zyxel firewalls were
published emitting, with addresses and IDs replaced. They are in
`services/ingest/internal/syslog/testdata/zyxel`, with the model, firmware
and source of each line. None is from a USG FLEX H (uOS) device yet; Zyxel's
uOS guide offers the same two formats, fields and priority names, and the
parser follows them.

To check a device:

1. Send its logs to the listener for a few minutes.
2. In **Explore**, run

   ```sql
   SELECT event_time, severity, src_hostname, connector_type, ocsf_json
   FROM raw_events
   WHERE connector_type LIKE 'USG FLEX%'
   ORDER BY event_time DESC
   LIMIT 100
   ```

   (`connector_type` is the model from the CEF header, or `USG FLEX` for the
   Syslog format) and check that the device, addresses, ports and
   `zyxel_category` are filled in.
3. If a line is misread, its original is in `raw_data`. Open an issue with
   the line (replace addresses, the device ID and user names), the model and
   the firmware version, and it can be added to the fixtures.

## Limits

- Zyxel's `msg` text is kept as the message. Its contents (for example
  `cpu:2,memory:39`) are not split further.
- Administrative events are filed by their Zyxel category like any other;
  there is no separate class for configuration changes.
