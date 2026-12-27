---
title: Workload identities
sidebar_label: Workload identities
description: How internal services authenticate to the API with their own credentials, which tenants each may act for, and how the shared service token is retired.
---

# Workload identities

A workload identity is the credential an internal AiSOC service presents when
it calls the API. Unlike the shared service token every service used to
present, each one is attributed to a service, carries its own scopes, names the
tenants it may act for, and is rotated or revoked on its own.

## What an install starts with

`make up` generates the agents worker's credential on the host, hands the
secret only to the agents service, and gives the API just its public half in
`AISOC_WORKLOAD_IDENTITIES`, one declaration per service:

```text
agents:aisoc_wl_1a2b3c4:<sha256 hex of the secret>
```

When the API starts it records an identity for each declaration, with the
minimum scopes listed for that service and deployment-wide reach, because the
agents worker serves every tenant. Recording is idempotent and conservative:

- a declaration that is already recorded, current or superseded, is left alone;
- a declaration whose credential was **revoked** is never brought back by a
  restart, and the log says how to issue a replacement;
- a service that already has an active identity with a different secret is left
  alone and logged, because that is a `.env` out of step with a rotation.

The agents service is the one service that calls the API with the shared
token for nearly everything, so it is the one provisioned in this release. The
actions service still reads the shared token, for a timeline call to a route
that does not exist yet.

## The shared service token

`AISOC_SHARED_SERVICE_TOKEN` sets what the old shared token may still do:

| Value | Meaning |
|---|---|
| `refuse` | The API refuses the shared token. New installs set this. |
| `accept` | The API accepts it. An upgrade leaves the variable unset, which reads as `accept`, so a running stack is never locked out of its own API. A production API says so in its startup log. |

Any other value reads as `refuse`. After an upgrade, once the agents service
is running on its own credential, set `AISOC_SHARED_SERVICE_TOKEN=refuse` and
restart the API.

## Which tenants an identity may act for

Every request from a workload identity names the tenant it is acting for in
the `X-AiSOC-Tenant-ID` header. The identity must be allowed that tenant,
whatever its scopes:

- `tenant_ids`: a list of tenants. A request naming any other tenant is refused
  with 403 and logged against the identity, never its credential.
- `all_tenants: true`: every tenant, granted explicitly. Deployment-wide
  authority is never the absence of a list.

Creating an identity requires exactly one of the two, and answers 422 with
neither or both. A tenant list can only narrow what the person minting it can
reach: a tenant outside that reach, or one that does not exist, is refused with
the same 403 before anything is stored.

## Managing identities

Only the platform administrator roles hold `workload_identities:read` and
`workload_identities:write`. Tenant administrators do not, because a
credential minted from a tenant-scoped session would carry authority beyond
that tenant.

| Call | What it does |
|---|---|
| `GET /api/v1/workload-identities` | Lists identities, without secrets. |
| `POST /api/v1/workload-identities` | Mints one: `service`, `scopes`, optional `expires_in_days`, and `tenant_ids` or `all_tenants`. The secret is returned once. |
| `POST /api/v1/workload-identities/{id}/rotate` | Issues a new secret; the previous one keeps working for 24 hours, so callers move over without downtime. |
| `DELETE /api/v1/workload-identities/{id}` | Revokes it immediately. |

To narrow an identity that is already deployment-wide, mint a replacement with
`tenant_ids`, move the service to it, and revoke the old one. To replace a
revoked provisioned credential, empty `AISOC_AGENTS_API_CREDENTIAL` in `.env`
and run `make up` again.

## Related

- [Encrypted transport](./encrypted-transport.md): the TLS profile, which
  completes the same hardening on the datastore connections.
- [Upgrades](./upgrades.md): what changes for an existing deployment.
