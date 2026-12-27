---
title: Connector credential roles
sidebar_label: Connector credential roles
description: Keep the credential that reads telemetry apart from the one that takes response actions, and what AiSOC says when a response needs more than it was given.
---

# Connector credential roles

A connector holds one vendor credential. Before v25 every action the vendor's
executor implemented could be sent with it, so the account an operator created
to pull alerts was also the account that isolated hosts. Each connector now says
what its credential is for.

| `credential_role` | What it may do |
|---|---|
| `telemetry` | Read-only actions only. A response action is refused, with a diagnostic. |
| `response` | Every action the connector's executor implements. This is the default, and every connector that existed before the upgrade is set to it (migration 204), so nothing changes until you change it. |

## Separate credentials for one vendor

To keep the two apart for a vendor, create two connectors:

1. a `telemetry` connector holding the read-only account, which does the
   polling;
2. a `response` connector holding the account with response permissions.

When a playbook, a case fan-out or a SIEM write-back needs a response action,
AiSOC skips the telemetry connector and uses the response one. With only a
telemetry connector configured, the action is refused rather than attempted
with an account that was never meant to make changes.

Set the role when creating a connector, or change it later:

```bash
curl -X PATCH "$AISOC_URL/api/v1/connectors/$CONNECTOR_ID" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"credential_role": "telemetry"}'
```

## What decides "read-only"

Which actions are read-only is the action registry's own classification, asked
of the actions service each time, never a copy kept in the API. If the actions
service cannot be reached, a telemetry credential is refused for every action
rather than guessed about.

## The refusal

A refused action says which connector refused it, why, and what a response
credential for that vendor needs. The vendor permissions come from
`services/api/app/data/connector_permission_contracts.json`, the
machine-readable part of `docs/security/connector-least-privilege.md`; a test
keeps the two in agreement.

## Related

- [Credential vault and secret management](./credentials.md): how connector
  secrets are encrypted and rotated.
- [Action approvals](./action-approvals.md): which response actions need a
  person's approval before they run.
