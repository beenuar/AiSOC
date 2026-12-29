"""Tenant-scoped alert graph projection. Run as python -m tools.alert_correlation.project_alerts."""

import argparse
import asyncio
import ipaddress
import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from uuid import UUID

from .coralogix_entities import case_entities

# Keep raw events inside the worker. Only aggregate counts leave it.
READ = """
SELECT id, incident_id, event_time, raw_event#>>'{src_endpoint,ip}' AS src_ip,
       connector_type, severity, raw_event->'raw_data' AS payload,
       raw_event#>>'{actor,user,name}' AS actor, raw_event#>>'{device,name}' AS host
FROM alerts WHERE tenant_id=$1 AND created_at >= now() - $2 * interval '1 hour'
ORDER BY created_at DESC, id LIMIT $3
"""

# Alert.id alone is unique, and opening a case creates an Alert that has only an id.
# Merge on the id so that node is adopted. A node held by another tenant is skipped.
WRITE = """
UNWIND $rows AS row
MERGE (a:Alert {id:row.id})
WITH a, row WHERE coalesce(a.tenant_id, $tenant) = $tenant
SET a.tenant_id=$tenant, a.connector_type=row.source, a.severity=row.severity
FOREACH (incident IN row.incidents |
  MERGE (i:Incident {tenant_id:$tenant, id:incident})
  MERGE (a)-[:PART_OF]->(i)
)
SET a.observed_hostname = head([x IN row.hosts | x.name]),
    a.observed_coralogix_rule_ids = row.rule_ids,
    a.observed_local_actors = row.local_actors,
    a.observed_vendor_alerts = row.vendor_refs,
    a.observed_actor = head([x IN row.identities | x.name]),
    a.observed_source_ip = head([x IN row.ips | x.name]),
    a.observed_resource_keys = [x IN row.resources | x.key],
    a.observed_resource_names = [x IN row.resources | x.name]
FOREACH (c IN row.accounts |
  MERGE (ca:CloudAccount {id:c.key})
  SET ca.tenant_id=$tenant, ca.provider=c.provider, ca.account_id=c.name
  MERGE (a)-[:IN_ACCOUNT]->(ca)
)
RETURN count(a) AS written
"""


EVIDENCE = """
UNWIND $rows AS row
MATCH (a:Incident {tenant_id:$tenant, id:row.left})
MATCH (b:Incident {tenant_id:$tenant, id:row.right})
MERGE (a)-[e:SHARED_AWS_PRINCIPAL {
  principal:row.principal, left_alert:row.left_alert, right_alert:row.right_alert
}]->(b)
SET e.seconds_apart=row.seconds
RETURN count(e) AS written
"""

AWS_ACTOR = re.compile(
    r"arn:aws(?:-us-gov|-cn)?:(?:iam::[0-9]{12}:(?:root|(?:user|role)/(?:[^/\s:]+/)*[A-Za-z0-9_+=,.@-]+)"
    r"|sts::[0-9]{12}:(?:assumed-role/[A-Za-z0-9_+=,.@-]+/|federated-user/)[A-Za-z0-9_+=,.@-]+)"
)


def obj(value):
    return value if isinstance(value, dict) else {}


def field(value):
    if isinstance(value, str) and value.isprintable() and len(value) <= 512:
        return value.strip() or None
    return None


def case_context(vendor, indicators):
    """Return evidence from typed Coralogix fields only, without interpreting rule text."""
    rule_ids, groupings = set(), []
    has_session = False
    for indicator in indicators if isinstance(indicators, list) else []:
        if rule_id := field(obj(indicator).get("alertId")):
            rule_ids.add(rule_id)
        entries = obj(indicator).get("permutations")
        for entry in entries if isinstance(entries, list) else []:
            if field(obj(obj(entry).get("permutation")).get("properties.sessionId")):
                has_session = True
    pairs = vendor.get("groupings")
    for pair in pairs if isinstance(pairs, list) else []:
        key, value = field(obj(pair).get("key")), field(obj(pair).get("value"))
        if key and value:
            # Keep repeated keys separate so conflicting values stay ambiguous.
            groupings.append({"permutation": {key: value}})
            if key == "properties.sessionId":
                has_session = True
    return sorted(rule_ids)[:64], groupings, has_session


def gap_reason(row):
    if row["vendor_refs"]:
        return "vendor_alert_reference"
    if row["has_session"]:
        return "session_reference"
    if row["rule_ids"]:
        return "detection_rule_only"
    return "missing_entity_fields"


def case_observations(indicators):
    """Keep case-local evidence separate from canonical actors and incident joins."""
    actors, refs = set(), set()
    for indicator in indicators if isinstance(indicators, list) else []:
        entries = obj(indicator).get("permutations")
        for entry in entries if isinstance(entries, list) else []:
            dims = obj(obj(entry).get("permutation"))
            for name in ("actor", "userIdentity.userName", "userIdentity.principalId", "protoPayload.authenticationInfo.principalEmail"):
                value = field(dims.get(name))
                if value and value.casefold() not in {"unknown", "none", "null", "-", "n/a", "anonymous"}:
                    actors.add(f"{name}={value}")
            service = field(dims.get("properties.ServiceSource"))
            alert = field(dims.get("properties.AlertId"))
            if service and alert:
                refs.add(json.dumps([service, alert], separators=(",", ":")))
    return sorted(actors)[:64], sorted(refs)[:64]


def project(tenant, record):
    source = record["connector_type"]
    payload = record["payload"]
    for _ in range(2):  # asyncpg JSONB, then ingest's JSON-encoded raw_data
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (ValueError, RecursionError):
                payload = None
    soc = obj(obj(payload).get("soc"))
    actor = field(record["actor"])
    src_ip = field(record.get("src_ip"))
    provider, account = None, None
    rule_ids, has_session = [], False
    if source == "coralogix":
        vendor = obj(obj(payload).get("vendor"))
        indicators = obj(vendor.get("caseIndicators")).get("alertIndicators")
        rule_ids, groupings, has_session = case_context(vendor, indicators)
        indicators = [x for x in indicators if isinstance(x, dict)] if isinstance(indicators, list) else []
        if groupings:
            indicators.append({"permutations": groupings})
        if indicators:
            principal, address, account = case_entities(indicators)
            actor = actor or principal
            src_ip = src_ip or address
            provider = "aws" if account else None
    elif source == "orca":
        provider, account = field(soc.get("cloud_provider")), field(soc.get("cloud_account_id"))

    row = {
        "id": str(record["id"]) if record["id"] else None,
        "incidents": [str(record["incident_id"])] if record.get("incident_id") else [],
        "event_time": record.get("event_time"),
        "ips": [],
        "source": source,
        "severity": record["severity"],
        "identities": [],
        "hosts": [],
        "resources": [],
        "accounts": [],
    }

    def key(*parts):
        return json.dumps([tenant, *parts], separators=(",", ":"))

    if src_ip and "%" not in src_ip:
        try:
            address = str(ipaddress.ip_address(src_ip))
        except ValueError:
            pass
        else:
            row["ips"].append({"key": key("ip", address), "name": address})
    if actor:
        # Only an exact ARN is portable. A local login or email alone is not proof of shared identity.
        authority = "aws" if AWS_ACTOR.fullmatch(actor) else source
        row["identities"].append({"key": key("identity", authority, actor), "name": actor, "provider": authority})
    if host := field(record["host"]):
        row["hosts"].append({"key": key("host", source, account, host), "name": host})
    if provider in ("aws", "gcp", "azure", "oci") and account and (provider != "aws" or re.fullmatch("[0-9]{12}", account)):
        row["accounts"].append({"key": f"{tenant}:{provider}:{account}", "name": account, "provider": provider})
    row["rule_ids"], row["has_session"] = rule_ids, has_session
    row["local_actors"], row["vendor_refs"] = case_observations(indicators) if source == "coralogix" else ([], [])
    if source == "jumpcloud":
        event = obj(obj(payload).get("raw_event"))
        resource = obj(event.get("resource"))
        org = field(event.get("organization"))
        kind, rid = field(resource.get("type")), field(resource.get("id"))
        if org and kind and rid:
            row["resources"].append({"key": key(source, org, kind, rid), "name": rid, "kind": kind})
    if source == "orca" and account:
        kind, rid, region = (field(soc.get(k)) for k in ("resource_type", "resource_id", "region"))
        if kind and rid:
            row["resources"].append(
                {
                    "key": key("orca", provider, account, region, kind, rid),
                    "name": field(soc.get("resource_name")) or rid,
                    "kind": kind,
                }
            )
        cluster = field(obj(soc.get("k8s")).get("cluster"))
        if cluster and region and row["accounts"]:
            row["resources"].append(
                {"key": key("cluster", provider, account, region, cluster), "name": cluster, "kind": "KubernetesCluster"}
            )
    return row


KINDS = ("accounts", "resources", "identities", "hosts", "ips")


def candidates(rows):
    """Pick the closest prior qualifying observation per alert, with stable ties."""
    history = defaultdict(dict)
    results = []
    eligible = [
        row
        for row in rows
        if row["id"]
        and row["incidents"]
        and row["source"]
        and isinstance(row["event_time"], datetime)
        and row["identities"]
        and AWS_ACTOR.fullmatch(row["identities"][0]["name"])
    ]
    for row in sorted(eligible, key=lambda r: (r["event_time"], r["id"])):
        identity = row["identities"][0]
        # This key includes tenant, authority and exact ARN.
        by_source = history[identity["key"]]
        source = row["source"]
        prior = max(
            (
                other
                for connector, recent in by_source.items()
                if connector != source
                for other in recent
                if other["incidents"] != row["incidents"] and other["id"] != row["id"]
            ),
            key=lambda r: (r["event_time"], r["id"]),
            default=None,
        )
        if prior:
            gap = row["event_time"] - prior["event_time"]
            if gap <= timedelta(hours=1):
                left, right = sorted((prior, row), key=lambda r: r["incidents"][0])
                results.append(
                    {
                        "left": left["incidents"][0],
                        "right": right["incidents"][0],
                        "left_alert": left["id"],
                        "right_alert": right["id"],
                        "principal": identity["name"],
                        "seconds": int(gap.total_seconds()),
                    }
                )
        # Two distinct incidents suffice because the current incident excludes at most one.
        recent = by_source.get(source, [])
        by_source[source] = [row] + [r for r in recent if r["incidents"] != row["incidents"]][:1]
        if len(by_source) > 64:
            raise RuntimeError("Too many connectors for one principal")
    return results


async def alert_cursor(db, tenant, hours, limit):
    # The caller holds the read-only transaction. Local settings expire at transaction end.
    await db.execute("SELECT set_config('app.current_tenant_id', $1, true)", str(tenant))
    return await db.cursor(READ, tenant, hours, limit + 1)


async def write(graph, query, tenant, rows):
    """Return the rows the graph wrote, which can be fewer than the rows sent."""
    import neo4j

    result = await graph.execute_query(neo4j.Query(query, timeout=20), tenant=tenant, rows=rows)
    return result.records[0]["written"]


async def run(args):
    import asyncpg
    import neo4j

    tenant = str(args.tenant)
    counts = Counter()
    sources = defaultdict(set)
    gaps = Counter()
    observations = []
    db = await asyncpg.connect(os.environ["DATABASE_URL"].replace("+asyncpg", ""), timeout=8)
    try:
        async with (
            neo4j.AsyncGraphDatabase.driver(
                os.environ["NEO4J_URI"],
                auth=(os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"]),
                connection_timeout=5,
                max_transaction_retry_time=10,
            ) as graph,
            db.transaction(readonly=True),
        ):
            await db.execute("SET LOCAL statement_timeout='45s'")
            await graph.execute_query("EXPLAIN " + WRITE, tenant=tenant, rows=[])
            await graph.execute_query("EXPLAIN " + EVIDENCE, tenant=tenant, rows=[])
            cursor = await alert_cursor(db, args.tenant, args.hours, args.limit)
            while records := await cursor.fetch(100):
                batch = []
                for record in records:
                    if counts["scanned"] == args.limit:
                        counts["truncated"] = 1
                        break
                    counts["scanned"] += 1
                    row = project(tenant, record)
                    if row["vendor_refs"]:
                        counts["vendor_references"] += 1
                    if row["local_actors"] and not any(row[k] for k in KINDS):
                        counts["local_actor_only"] += 1
                    elif not any(row[k] for k in KINDS):
                        counts["unlinked"] += 1
                        gaps[row["source"] or "unknown"] += 1
                        if row["source"] == "coralogix":
                            counts["unlinked_coralogix_" + gap_reason(row)] += 1
                        if not row["incidents"] and not row["vendor_refs"] and not row["rule_ids"]:
                            continue
                    if row["incidents"]:
                        counts["incident_links"] += 1
                    if row["identities"]:
                        observations.append(row)
                    batch.append(row)
                    for kind in KINDS:
                        for entity in row[kind]:
                            sources[kind, entity["key"]].add(row["source"])
                            counts[kind] += 1
                if batch and args.apply:
                    written = await write(graph, WRITE, tenant, batch)
                    counts["committed_alerts"] += written
                    counts["skipped_alerts"] += len(batch) - written
            evidence = candidates(observations)
            counts["incident_candidates"] = len(evidence)
            if args.apply:
                for start in range(0, len(evidence), 100):
                    batch = evidence[start : start + 100]
                    counts["committed_candidates"] += await write(graph, EVIDENCE, tenant, batch)
            for (kind, _), connectors in sources.items():
                if len(connectors) > 1:
                    counts["shared_" + kind] += 1
            print(json.dumps(dict(apply=args.apply, unlinked_by_source=gaps, **counts), sort_keys=True))
            if counts["truncated"]:
                raise RuntimeError("Projection truncated at alert limit")
    finally:
        await db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tenant", type=UUID)
    parser.add_argument("--hours", type=int, default=24)
    parser.add_argument("--limit", type=int, default=2000)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not (1 <= args.hours <= 168 and 1 <= args.limit <= 15000):
        parser.error("hours must be 1..168 and limit 1..15000")
    asyncio.run(asyncio.wait_for(run(args), timeout=180))
