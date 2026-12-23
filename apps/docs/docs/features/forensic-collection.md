---
title: Forensic collection
description: Collect evidence from a host with Velociraptor, planned from what the investigation found.
---

# Forensic collection

When an investigation finds a command-and-control or exfiltration stage, the
investigator proposes `capture_forensics` against the host. With a
[Velociraptor](../connectors/velociraptor.md) integration configured, that
collection is planned from what the investigation found rather than being a
fixed package: persistence calls for scheduled tasks, services, Run keys and
WMI subscriptions; command and control calls for the process tree, live
connections and the DNS cache. A baseline (client info, processes,
connections) is always included.

## How a collection runs

1. **Proposed or requested.** The investigator proposes it with the
   investigation's ATT&CK stages, or an analyst requests it from the
   **Forensic collection** panel on a case, which plans from the case's
   tactics and shows each artifact with its reason before anything is asked.
2. **Approved by someone else.** `capture_forensics` is analyst-approved. The
   request is an approval; the requester cannot approve their own.
3. **Run with the tenant's integration.** When it is approved, the tenant's
   stored credentials are resolved from the vault for that one execution. The
   approval row never holds them. The executor resolves the hostname to
   exactly one Velociraptor client (two enrolled clients with the same name is
   a refusal), plans with the OS the client reports, and schedules the
   collection with `collect_client`.
4. **Read back.** **Read results** asks Velociraptor for the collection's
   state and a page of each artifact's rows. A collection still running is
   reconciled first: `FINISHED` with rows or uploaded files completes it,
   `FINISHED` with nothing and `ERROR` fail it, and every other state leaves
   it running. The last read is kept on the case.

## What it will not collect

Only artifacts that read host state are ever scheduled. Each one on the
allow-list was checked against its definition: none declares tools or runs a
command. `Windows.Sysinternals.Autoruns` (downloads and runs a binary) and
`Linux.Sys.Services` (runs `systemctl`) are left out for that reason. A request
naming any artifact off the list is refused whole, in the console and again in
the executor; a collection with one artifact quietly dropped is one an analyst
would believe was complete.

`GET /api/v1/forensics/artifacts` lists the allow-list.

## API and MCP

| Route | Permission | |
| --- | --- | --- |
| `GET /api/v1/cases/{case_id}/forensics/plan?os=` | `cases:read` | The plan for this case |
| `GET /api/v1/cases/{case_id}/forensics/collections` | `cases:read` | Collections on this case |
| `POST /api/v1/cases/{case_id}/forensics/collections` | `cases:write` | Request one (creates an approval) |
| `GET /api/v1/forensics/collections/{id}` | `cases:read` | State and a page of results |

The read side is also available to agents as the MCP tools
`aisoc_forensic_collection_plan`, `aisoc_list_forensic_collections` and
`aisoc_read_forensic_collection`. There is no MCP tool that starts a
collection.

## What was not verified

No live Velociraptor server was exercised. The client was tested against a
real gRPC server speaking Velociraptor's published API stubs over mutual TLS,
with the VQL answers scripted from Velociraptor's own source: the
`collect_client` return value, the flow record's field and state names, and
the alert record's fields.
