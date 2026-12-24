---
title: Threat-informed coverage gaps
description: Coverage gaps ranked by the threat groups that target your sectors and countries.
---

# Threat-informed coverage gaps

The coverage matrix answers "which ATT&CK techniques does AiSOC have a rule
for". This page answers a narrower question: **of the techniques used by the
groups that target organisations like yours, which have no executable rule,
and which matter most?**

## Where the data comes from

- **Groups and their techniques**: every MITRE ATT&CK group (intrusion set)
  that is not revoked or deprecated, with the techniques ATT&CK records it
  using, from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data).
- **Who they target**: the sectors and victim countries recorded for each
  group in the [MISP galaxy](https://github.com/MISP/misp-galaxy) threat-actor
  cluster, joined by ATT&CK group id where the galaxy names it, otherwise by
  name or alias. Sector spellings are folded onto a fixed vocabulary, and
  victims are resolved to countries through the galaxy's country cluster;
  victims that are organisations are dropped rather than guessed.
- **Executable rules**: the rules the engine loads, the same set the
  "executable" figure counts. A sub-technique counts only its own rules.

Both sources are pinned by commit in
`services/api/app/data/threat_actor_profiles.json` and rebuilt with
`scripts/build_threat_informed_coverage.py --refresh-sources`. The executable
rule counts are rebuilt from the tree, and CI fails when they are stale.

## The profile

Set your sectors and countries on the page (or `PUT /api/v1/threat-profile`,
`settings:write`). Without a profile nothing is ranked, and the page says so.

## How a technique is scored

A group is relevant when it targets one of your sectors (1) or one of your
countries (1), or both (2). A technique's score is the sum of those weights
over the relevant groups that use it. Gaps are listed first, highest score
first. The score orders work; it is not a likelihood.

## What it cannot see

Groups with no recorded sector or country are never relevant to anyone; the
page states how many there are. An executable rule mapped to a technique is
not proof that every form of the technique is detected.

## API and MCP

| Route | Permission |
| --- | --- |
| `GET /api/v1/threat-profile` | `rules:read` |
| `PUT /api/v1/threat-profile` | `settings:write` |
| `GET /api/v1/detection/coverage/threat-informed?limit=&include_covered=` | `rules:read` |

The MCP tool `aisoc_threat_informed_gaps` returns the same ranking.
