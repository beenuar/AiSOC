---
id: remote-ingest
title: Sending events from other machines
sidebar_label: Events from other machines
---

# Sending events from other machines

A workstation, server or appliance that is not the AiSOC host can send events
to AiSOC through the console's address. Nothing in `docker-compose.yml` needs
editing, and the databases stay on loopback.

## Where to send them

| Path on the console origin | What it takes |
| --- | --- |
| `/v1/ingest/batch` | A batch of events: `{"connector_type": "...", "events": [...]}` with an ingest token |
| `/v1/ingest` | The same, for one request at a time |
| `/v1/inbox/hec` | Splunk HEC-compatible posts (Fluent Bit, Vector, Winlogbeat via Logstash) |
| `/v1/inbox/cef` | CEF over HTTP |
| `/v1/inbox/<token>` | A generic JSON or NDJSON webhook |

So if people open the console at `https://aisoc.example.com`, a forwarder posts
to `https://aisoc.example.com/v1/ingest/batch`. The console passes the request
to ingest, which checks the token before it reads the body. Put the console
behind HTTPS first ([Install address](./public-url.md) covers the setting and
the bundled HTTPS front door): tokens travel in the `Authorization` header.

The console has to be reachable from the sending machine. On a server that is
`AISOC_CONSOLE_BIND_ADDR=0.0.0.0` in `.env`, which publishes the console alone.

### Publishing the ingest port instead

If you would rather forwarders reach ingest directly, set
`AISOC_INGEST_BIND_ADDR=0.0.0.0` in `.env` and run `make up`. That publishes the
ingest API on port 8081 and nothing else. Do not use `AISOC_BIND_ADDR` for this:
it moves every binding, including Postgres, Redis and Kafka with their
development passwords.

## Tokens

On the AiSOC host:

```bash
make ingest-token
```

prints a token for `/v1/ingest`. Give each forwarder its own, so one can be
revoked without touching the rest (`make ingest-token ARGS=--rotate`).
Universal-capture paths (`/v1/inbox/...`) use an inbox token instead, which the
console mints when you pick a universal-capture template; it is shown once.

## Windows: the AiSOC forwarder

`scripts/forwarders/windows/aisoc-forwarder.ps1` in the AiSOC repository
forwards the Security and Sysmon channels. It needs Windows PowerShell 5.1,
which every supported Windows version has, and nothing else.

What it does:

- reads each channel in record order and posts batches of up to 200 events;
- keeps a bookmark per channel and moves it only after AiSOC has accounted for
  every event in a batch, so a reboot neither loses events nor sends them twice;
- retries a failed batch with backoff and honours `Retry-After`;
- starts from the newest event on its first run rather than replaying the whole log;
- sends each event in the shape the `windows_event` connector produces, which is
  the shape the shipped Windows detection rules were tested against.

Install it from an elevated PowerShell on the machine:

```powershell
.\aisoc-forwarder.ps1 -Url https://aisoc.example.com -Token '<ingest token>' -Install
```

That registers a scheduled task, **AiSOC Event Forwarder**, which runs as
SYSTEM at startup and restarts if it stops. The token is stored encrypted for
the machine in `C:\ProgramData\AiSOC\forwarder\token.bin`, readable by SYSTEM
and Administrators only.

To try it once before installing, run it in the foreground and stop after one pass:

```powershell
.\aisoc-forwarder.ps1 -Url https://aisoc.example.com -Token '<ingest token>' -Once
```

Other options: `-Channels` to forward different channels (for example
`-Channels Security,Microsoft-Windows-Sysmon/Operational,System`),
`-BatchSize`, `-IntervalSeconds`, and `-Uninstall` to remove the task.

Sysmon has to be installed separately. Its configuration decides how much it
records; a published community configuration is a reasonable start, and every
event it writes becomes ingest and detection work on the AiSOC host.

## Other shippers

Any shipper that can post HTTP works. Fluent Bit and Vector can send to
`/v1/inbox/hec` with an inbox token; see [universal
capture](../connectors/universal-capture.md) for the formats each path accepts.
