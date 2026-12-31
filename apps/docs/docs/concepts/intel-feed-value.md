---
id: intel-feed-value
title: Intel feed value
sidebar_label: Intel feed value
---

# Intel feed value

Every intelligence feed costs something: a subscription, ingest, storage, and
analyst time on the alerts it raises. The feed value report shows, for each
feed in this deployment, what its indicators actually did.

It is on the **Threat Intelligence** page, and from the API at
`GET /api/v1/threat-intel/feed-value?days=30` (permission `threat_intel:read`).

## What is counted

For each feed the tenant subscribes to, or holds indicators from:

| Field | Meaning |
| --- | --- |
| `indicators` | Active indicators from this feed in the tenant's store. |
| `indicators_marked_false_positive` | Indicators from this feed an analyst marked false positive. |
| `alerts_matched` | Alerts in the window that matched at least one of its indicators. An alert matching three of its indicators counts once. |
| `alerts_confirmed` | Matched alerts decided `true_positive`. |
| `alerts_noise` | Matched alerts decided `false_positive`, `benign` or `benign_true_positive`. |
| `precision` | Confirmed over confirmed plus noise, once at least 5 were decided; otherwise `null`, with `precision_note` saying how many were decided. |

## Freshness

A feed that stopped delivering looks the same as one with nothing to report,
until someone checks the dates. Each feed also carries:

| Field | Meaning |
| --- | --- |
| `last_indicator_at` | The newest time any of its indicators was added, updated or seen again. `null` when it has none. |
| `days_since_last_indicator` | Whole days since then. |
| `freshness` | `fresh`, `stale` once that is more than `stale_after_days` (7 by default, set with `?stale_after_days=`), or `no_indicators`. |
| `last_polled_at` | The feed's own last poll time, as recorded on the feed. `null` when nothing has recorded one. |

A stale feed that is still matching alerts is worth a look at its source; a
stale feed with no matches is usually the first one to retire.

The match is read from what fusion stored on the alert when it was raised
(`ti_hits` in the alert's enrichment data, each hit carrying its feed), not
re-derived from today's indicator list. Hits from external enrichment carry no
feed and are not counted.

## Suggestions

| Suggestion | When |
| --- | --- |
| `keep` | Precision of 50% or more. |
| `watch` | Matches, but too few decided to score, or precision between 10% and 50%. |
| `retire_candidate` | Indicators that matched no alert in the window, or precision under 10%. |
| `check_ingest` | A subscribed feed with no indicators in the store. |

Each suggestion carries its reason. Nothing is retired automatically; the
report says where to look.
