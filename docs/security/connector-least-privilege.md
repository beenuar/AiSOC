# Connector Least-Privilege Scopes

Phase 1.6 of the world-class program. Because a vault compromise pivots into every connected system, each connector credential must be granted the **minimum** scope it needs — read/telemetry for detection, plus only the specific write scopes for any SOAR action the operator enables.

Principle: grant read/audit scopes by default; add a containment scope only when the matching autonomous action is enabled for that connector, and prefer resource-scoped policies over account-wide ones.

This is the living reference; a representative set of the highest-impact connectors is documented below. Contributions adding a connector must include its minimum-scope row. The permissions below are also kept as data in [`connector_permission_contracts.json`](../../services/api/app/data/connector_permission_contracts.json), which a refused response action quotes back to the operator; `tests/test_connector_permission_contracts.py` fails if the two disagree or a contract names a connector that does not exist.

## Telemetry and response credentials are separate

Every connector carries a `credential_role`:

- `telemetry`: the credential performs read-only verbs only. A response verb (isolate a host, suspend a user, push a ticket, write a disposition back to a SIEM) is refused before the credential is decrypted, with a diagnostic naming the connector, the verb and, where documented below, the vendor permissions a response credential needs.
- `response`: every verb the connector's executor implements.

To keep the read account and the containment account apart, configure the vendor twice: one connector holding the read-only credential with `credential_role: telemetry`, and one holding the response credential with `credential_role: response`. Selection skips the first for a response verb and uses the second. Which verbs are read-only is the action registry's own classification, asked of the actions service at dispatch; if the registry cannot be reached, a telemetry credential is refused rather than guessed at.

Existing connectors are `response`, which is what every connector could do before the role existed, so an upgrade changes no running automation. Narrow one with `PATCH /api/v1/connectors/{id}` and `{"credential_role": "telemetry"}`.

## AWS (CloudTrail / GuardDuty / Security Hub)

- Read/detect: `cloudtrail:LookupEvents`, `guardduty:GetFindings`, `guardduty:ListFindings`, `securityhub:GetFindings`.
- Contain (only if enabled): `ec2:AuthorizeSecurityGroupIngress`/`RevokeSecurityGroupIngress` scoped to a quarantine SG; `iam:UpdateAccessKey` scoped to the target user path.
- Do NOT grant: `*:*`, `iam:CreateUser`, org-wide admin.

## Okta

- Read/detect: `okta.logs.read`, `okta.users.read`, `okta.sessions.read`.
- Contain (only if enabled): `okta.users.manage` limited to session-revocation / suspend; scope to a non-admin group where possible.
- Do NOT grant: super-admin API token.

## CrowdStrike Falcon

- Read/detect: Detections `READ`, Hosts `READ`, Event streams `READ`.
- Contain (only if enabled): Host containment `WRITE` (network-contain), Real Time Response only if host-isolation playbooks are enabled.
- Do NOT grant: Falcon administrator, API client management.

## GitHub

- Read/detect: `read:audit_log` (org), `repo:read` metadata, `read:org`.
- Contain (only if enabled): `admin:org` is over-scoped — prefer fine-grained tokens limited to the specific repos/actions (e.g. revoke a compromised deploy key).
- Do NOT grant: classic PAT with full `repo` + `admin:org` unless a specific action requires it.

## Splunk / Elastic (SIEM)

- Read/detect: search/query role on the relevant indexes only.
- Contain: SIEM connectors are read-oriented; no write scope unless a notable-update action is enabled.
- Do NOT grant: admin/`sc_admin`.

## Audit

Review every connector PR against this principle and record the connector's minimum scope in its docs page under `apps/docs/docs/connectors/<id>.md`. The enforcement above is proven through the production app against live Postgres in `services/api/tests/test_connector_credential_roles_live.py`: a telemetry credential is refused a response verb, still performs reads, loses to a response credential for the same vendor, and fails an approved action with the diagnostic instead of simulating it. It does not contact a vendor, so it does not prove a given vendor account holds only the permissions listed here; that remains the operator's configuration. The vault threat model that motivates this is in [`platform-threat-model.md`](platform-threat-model.md).
