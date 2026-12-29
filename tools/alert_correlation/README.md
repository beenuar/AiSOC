# Project alerts into the investigation graph

This optional command links stored alerts to incidents and cloud accounts. It can also
read Orca cloud resources from structured `raw_event.raw_data.soc` and Coralogix dimensions from
`raw_event.raw_data.vendor.caseIndicators.alertIndicators[].permutations[].permutation`. Both JSON objects and
JSON-encoded payloads work. The helper returns a single unambiguous actor, source IP and AWS account for feeder
integrations. Use those values as `username`, `src_ip` and `soc.cloud_account_id` with `soc.cloud_provider=aws`
when the account is present. A session issuer role ARN supplies account context only. It cannot identify the session actor or join incidents. No free-text description parsing is involved.

AiSOC has no built-in `coralogix` connector. That branch only runs for a custom feeder setting
`connector_type=coralogix` and supplying the vendor envelope above.

The alert payload lacks authoritative host, user and resolved identity IDs. Hostnames, actor names, source IPs
and resource references therefore stay on the Alert as `observed_*` properties. This leaves canonical Host,
User and Identity nodes and their existing links untouched. CloudAccount uses the same tenant, provider and
account ID key as the context importer, and alerts reach it through the existing `IN_ACCOUNT` relationship.
Alerts are merged on `id`, the property the product's constraint covers, so an Alert that a case created first
is completed in place. An Alert already held by another tenant is left alone and counted in `skipped_alerts`.

`Incident` nodes and their `PART_OF` and `SHARED_AWS_PRINCIPAL` relationships belong to this tool. The console
and the incident context queries do not read them. The read-only transaction sets `app.current_tenant_id` locally for
row-level security and retains the explicit tenant filter.

## Run

Use Python 3.11 or later with the API service's asyncpg and Neo4j drivers. Set `DATABASE_URL`, `NEO4J_URI`,
`NEO4J_USER`, `NEO4J_PASSWORD` and `TENANT_ID` from a trusted deployment. The SQL connection needs read access
to that tenant's alerts. The graph writer needs access to merge nodes and relationships. Apply the optional
`indexes.cypher` once with a schema administrator and use the standard Alert id constraint.

From the repository root, preview a two-hour window with

```sh
python -m tools.alert_correlation.project_alerts "$TENANT_ID" --hours 2 --limit 15000
```

Preview reads PostgreSQL and asks Neo4j to explain both queries. Only aggregate counts are printed on success.
Add `--apply` to write. For continuous use, run the command every five minutes with a single writer per tenant.
For example, in a checkout with credentials injected by the scheduler and the API environment on PATH, use

```cron
*/5 * * * * cd /opt/aisoc && flock -n /run/aisoc/projection.lock python -m tools.alert_correlation.project_alerts "$TENANT_ID" --hours 2 --limit 15000 --apply
```

Ensure the lock directory is writable by the job. On Kubernetes use a CronJob with concurrencyPolicy Forbid,
an active deadline of 240 seconds and a read-only checkout. Inspect nonzero exits. A truncated window, timeout
or failed transaction may leave earlier batches committed. Replay a smaller window or extend the lookback after
downtime, up to 168 hours. More than 15,000 alerts in a window requires partitioning outside this tool.
Windows select by creation time. Late arrivals outside the overlap can miss a match. Writes are additive and
do not retract old observations or edit PostgreSQL records.

## Interpret links

Each eligible alert takes the closest earlier observation of its exact AWS principal from a different connector
type and incident within one hour of event time. A SHARED_AWS_PRINCIPAL edge holds both alert UUIDs and the time
gap. This is evidence for review. A shared account, IP, short name or hostname alone cannot join incidents.
The command does not merge incidents, assign ownership or trigger response actions. Review the retention and
access controls for identity and IP data before enabling writes.

Run `python -m pytest -q tests/tools/test_alert_correlation.py` for projection and candidate tests.

### Interpreting projection gaps

`local_actor_only` counts alerts whose only entity evidence is one or more actor values in
Coralogix permutations. These observations are stored on the alert and cannot join incidents.
`vendor_references` counts alerts carrying a service and vendor alert ID. These references can
overlap with `unlinked` because they identify a finding without identifying an affected resource.
`committed_alerts` and `committed_candidates` count what the graph wrote, not what was sent.
Each alert retains up to 64 distinct sorted values per list. JumpCloud resource observations
require an organization, resource type and ID in the nested `raw_data.raw_event` payload.

The projection also checks Coralogix case groupings for explicit actor and address
fields. Conflicting values stay ambiguous. For unlinked Coralogix alerts, the
`unlinked_coralogix_*` counters distinguish vendor alert references, session
references, detection rules and missing entity fields, in that order. Session IDs
are never copied to the graph. The Alert property `observed_coralogix_rule_ids`
can help identify which detections need richer grouping fields. A rule ID alone
cannot identify a resource or join two incidents.
