---
title: Detection exceptions
sidebar_label: Detection exceptions
description: Suppress a known, expected pattern on one built-in rule for your tenant, with a preview of what it would have hidden and a count of what it does hide.
---

# Detection exceptions

Some built-in detections fire on activity your organisation does on purpose:
a backup account that reads every share, a scanner that touches every host.
Disabling the rule hides everything it would ever catch. Editing the shared
rule corpus changes it for everyone. An exception does neither: it suppresses
one exact pattern on one rule, for your tenant only.

## What an exception is

An exception belongs to one built-in **single-event** rule and holds:

| Field | Rules |
|---|---|
| `conditions` | 1 to 16 field and value pairs. Every one must match, and the value's type must match too: the string `"443"` does not match the number `443`. Values are text, whole numbers or true/false. |
| `name` | Unique within the rule. |
| `reason` | Why the pattern is expected. Required. |
| `expires_at` | Optional, and must be in the future. After it, the exception no longer suppresses anything. |

A rule holds at most 50 exceptions. Rules that correlate several events cannot
take exceptions, and the API answers 409 for them.

## In the console

Open a built-in rule in the detection rule editor and use **Exceptions**,
then **Add exception**. The editor suggests field names, and their types, from
your tenant's recent alerts for that rule; it never shows another tenant's data
or the alert values themselves.

Before you save, **preview** counts how many of your tenant's alerts for that
rule, from the last 30 days and up to 500 of them, the exception would have
suppressed. Each saved exception then shows how many hits it has suppressed.
Creating and removing an exception are both recorded in the audit log.

## Permissions

Listing exceptions needs `rules:read`, and creating or removing them needs
`rules:write`. The field suggestions and the preview read your alerts, so they
also need `alerts:read`.

## API

All under `/api/v1/rules/{rule_id}/exceptions`:

| Call | What it does |
|---|---|
| `GET ""` | The rule's exceptions, each with `suppressed_count`. |
| `POST ""` | Creates one: `name`, `reason`, `conditions`, optional `expires_at`. |
| `DELETE /{exception_id}` | Removes one. |
| `GET /fields` | Field names and types seen on recent alerts for the rule. |
| `POST /preview` | `{"scanned": n, "matched": m}` for a set of `conditions`. |

## When not to use one

An exception suppresses detections; it does not explain them to triage. For
privileged work that should still be seen, but with context, record it as
[expected activity](./expected-activity.md) instead: the alert is raised,
triage is told whose duty it matches, and it is never closed for that reason
alone.
