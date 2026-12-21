---
id: campaigns
title: Campaigns
sidebar_label: Campaigns
---

# Campaigns

Fusion links alerts that share an entity into an ordered attack story and
marks each alert with the story it belongs to, its position, and the stage it
represents (for example `initial-access` or `lateral-movement`). A story that
runs over several days usually spans several cases, or none. The **Campaigns**
page reads each story whole.

## The list

`GET /api/v1/campaigns?days=30` (permission `alerts:read`) returns every story
with at least two alerts whose activity falls in the window, newest first,
with its alert count, how many are still open, first and last activity,
the stages seen, the highest severity, and whether it spans a day or more.

## One campaign

`GET /api/v1/campaigns/{chain_id}` returns the story's alerts in the order
they were observed, the first time each stage was reached, the hosts and
users involved, the cases that hold any of its alerts, and a narrative.

The narrative is built from those same fields with fixed wording; no model
writes it, so every sentence can be checked against the rows below it. It is
a chronology of what was observed, not a confirmed account of what caused
what.
