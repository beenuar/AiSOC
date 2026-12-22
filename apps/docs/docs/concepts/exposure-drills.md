---
title: Exposure-aimed purple-team drills
description: Drill the ATT&CK techniques your own incidents, alerts and external exposure point at.
---

# Exposure-aimed purple-team drills

A purple-team drill that runs whatever is in the Atomic Red Team catalogue
validates detections nobody is relying on. An exposure-aimed drill starts
from this tenant's evidence and exercises those techniques first.

## Where the targets come from

`GET /api/v1/exposure/drill-targets` (`cases:read`) ranks ATT&CK techniques
from three sources the API holds for the tenant:

| Source | Window | Contribution |
| --- | --- | --- |
| Techniques on cases | 90 days | severity weight per case (critical 4, high 3, medium 2, low 1, info 0) |
| Techniques on alerts | 30 days | severity weight per alert |
| Internet-facing web services and API endpoints | current inventory | 1 per asset to `T1190` |
| Hosts answering on SSH, Telnet, RDP, VNC or WinRM | current inventory | 1 per host to `T1133` |

Every point keeps its reason. The score orders the drill and is not a risk
rating. With no evidence nothing is ranked: that is an absence of evidence,
not a statement that nothing is exposed.

## Planning and queuing

On the **Purple Team** page, the **Exposure drill** tab shows the ranked
techniques and plans a drill from them:

- For each technique, one synced atomic test the lab can run is chosen
  (exact technique, optionally one platform, deterministically), up to eight
  steps, ordered along the kill chain.
- A ranked technique with no runnable test is listed as **exposed but not
  drillable**. That is a finding, not a gap to hide.
- **Queue** creates pending executions under one `drill_id`. Nothing runs at
  that point; the tests run out of band against lab targets only, behind the
  same scope guard as every other purple-team execution.

| Route (purple-team service) | |
| --- | --- |
| `POST /api/v1/purple-team/drills/plan` | the plan, executes nothing |
| `POST /api/v1/purple-team/drills` | queue the plan as pending executions |
| `GET /api/v1/purple-team/drills/{drill_id}` | the drill's executions, and how many ran and were detected |

The MCP tool `aisoc_drill_targets` returns the ranking to an agent. There is
no MCP tool that queues a drill.
