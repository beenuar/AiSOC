import argparse
import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import pytest

from tools.alert_correlation.project_alerts import candidates, project, run

ACCOUNT = "123456789012"


def record(source="orca", **kwargs):
    return {
        "connector_type": source,
        "id": "alert-1",
        "severity": "high",
        "host": None,
        "actor": None,
        "payload": None,
    } | kwargs


def test_cloud_account_links_sources_but_is_scoped_by_tenant():
    soc = {"cloud_provider": "aws", "cloud_account_id": ACCOUNT, "resource_id": "role-7", "resource_type": "AwsIamRole"}
    orca = record(payload=json.dumps(json.dumps({"soc": soc})))
    dims = {"userIdentity.arn": f"arn:aws:iam::{ACCOUNT}:role/ops"}
    vendor = {"caseIndicators": {"alertIndicators": [{"permutations": [{"permutation": dims}]}]}}
    case = record("coralogix", payload={"vendor": vendor})
    cloud = project("a", orca)
    log = project("a", case)
    assert cloud["accounts"] == log["accounts"] == [{"key": f"a:aws:{ACCOUNT}", "name": ACCOUNT, "provider": "aws"}]
    assert log["identities"][0]["name"] == dims["userIdentity.arn"]
    assert cloud["accounts"] != project("b", case)["accounts"]
    assert cloud["resources"] != project("b", orca)["resources"]
    assert cloud["resources"] == project("a", orca | {"id": "alert-2"})["resources"]


def test_local_names_are_not_portable_and_bad_payload_does_not_hide_host():
    a = record("jumpcloud", actor="admin", host="web", payload="not-json")
    b = a | {"connector_type": "azure_defender"}
    for kind in ("hosts", "identities"):
        assert project("t", a)[kind]
        assert project("t", a)[kind] != project("t", b)[kind]
        assert project("t", a)[kind] != project("other", a)[kind]


def test_cluster_needs_region_and_account_and_never_uses_a_pod_name():
    soc = {"cloud_provider": "aws", "cloud_account_id": ACCOUNT, "k8s": {"cluster": "prod", "pod": "pod-1"}}
    event = record(payload={"soc": soc})
    assert not project("t", event)["resources"]
    soc["region"] = "us-east-1"
    first = project("t", event)["resources"]
    assert [x["name"] for x in first] == ["prod"]
    soc["region"] = "us-west-2"
    assert project("t", event)["resources"] != first
    soc["cloud_account_id"] = "unknown"
    assert not project("t", event)["resources"]
    assert not project("t", event)["accounts"]


NOW = datetime(2026, 1, 1, tzinfo=UTC)
ARN = f"arn:aws:sts::{ACCOUNT}:assumed-role/ops/session"
FIRST = record(actor=ARN, incident_id="i1", event_time=NOW)
SECOND = record("coralogix", actor=ARN, id="alert-2", incident_id="i2", event_time=NOW + timedelta(hours=1))


def test_incident_evidence_is_deterministic_and_inclusive():
    rows = [project("t", event) for event in (FIRST, SECOND)]
    expected = [{"left": "i1", "right": "i2", "left_alert": "alert-1", "right_alert": "alert-2", "principal": ARN, "seconds": 3600}]
    assert candidates(rows) == expected
    assert candidates(rows[::-1]) == expected
    assert candidates([rows[0], project("other", SECOND)]) == []


def test_reject_weak_or_missing_evidence():
    for changes in [
        {"incident_id": None},
        {"incident_id": "i1"},
        {"id": None},
        {"id": "alert-1"},
        {"event_time": None},
        {"event_time": NOW + timedelta(seconds=3601)},
        {"connector_type": "orca"},
        {"connector_type": None},
        {"actor": ARN + "2"},
    ]:
        assert candidates([project("t", FIRST), project("t", SECOND | changes)]) == []
    for actor in [None, "admin", ACCOUNT, f"arn:aws:iam::{ACCOUNT}:policy/ops"]:
        payload = {"soc": {"cloud_provider": "aws", "cloud_account_id": ACCOUNT}}
        rows = [project("t", row | {"actor": actor, "payload": payload}) for row in (FIRST, SECOND)]
        assert candidates(rows) == []


def test_dense_principal_bounds_work_and_skips_same_incident():
    rows = [project("t", FIRST | {"id": str(i), "incident_id": str(i)}) for i in range(1000)]
    rows.append(project("t", SECOND | {"incident_id": "999"}))
    assert len(candidates(rows)) == 1
    assert candidates(rows)[0]["left"] == "998"


def test_source_addresses_are_observations_only():
    row = project("t", record(src_ip="2001:db8::0001"))
    assert row["ips"][0]["name"] == "2001:db8::1"
    assert row["ips"] != project("other", record(src_ip="2001:db8::1"))["ips"]
    assert not row["identities"]
    for bad in ["not an ip", "fe80::1%lo0", None, 42]:
        assert not project("t", record(src_ip=bad))["ips"]


def test_case_permutations_keep_account_when_actor_is_ambiguous():
    def mapped(*arns):
        vendor = {
            "caseIndicators": {
                "alertIndicators": [
                    {"permutations": [{"permutation": {"userIdentity.arn": arn, "cx_security.source_ip": "2001:db8:0::1"}} for arn in arns]}
                ]
            }
        }
        return project("t", record("coralogix", payload={"vendor": vendor}))

    same = mapped(ARN, ARN)
    assert same["identities"][0]["name"] == ARN
    assert same["ips"][0]["name"] == "2001:db8::1"
    ambiguous = mapped(ARN, ARN + "2")
    assert ambiguous["accounts"] == same["accounts"]
    assert not ambiguous["identities"]
    assert not mapped(ARN, ARN.replace(ACCOUNT, "234567890123"))["accounts"]


def test_unresolved_observations_do_not_create_competing_entity_ids():
    from tools.alert_correlation.project_alerts import WRITE

    for label in ("Host", "User", "Identity", "Resource", "IPAddress"):
        assert f":{label} " not in WRITE
    assert "a.observed_hostname" in WRITE
    assert "a.observed_actor" in WRITE
    assert "a.observed_resource_keys" in WRITE


def test_writes_merge_on_the_constrained_key_and_guard_the_tenant():
    """`Alert.id` and `CloudAccount.id` are unique on their own, and a case creates an Alert with only an id.

    Merging on `{tenant_id, id}` misses that node and then violates the constraint.
    """
    from tools.alert_correlation.project_alerts import WRITE

    assert "MERGE (a:Alert {id:row.id})" in WRITE
    assert "WHERE coalesce(a.tenant_id, $tenant) = $tenant" in WRITE
    assert "MERGE (ca:CloudAccount {id:c.key})" in WRITE
    # The incident context queries walk INVOLVES two hops, so an account must not become a hub on it.
    assert "INVOLVES" not in WRITE


@pytest.mark.parametrize("apply", [False, True])
def test_run_reports_what_the_graph_wrote_and_preview_writes_nothing(monkeypatch, capsys, apply):
    queries = []

    class Graph:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def execute_query(self, query, **params):
            queries.append(query)
            return SimpleNamespace(records=[{"written": 1}])

    cursor = SimpleNamespace(fetch=AsyncMock(side_effect=[[FIRST, FIRST | {"id": "alert-9"}], []]))
    db = MagicMock(execute=AsyncMock(), close=AsyncMock(), cursor=AsyncMock(return_value=cursor))
    db.transaction.return_value = Graph()
    neo4j = SimpleNamespace(
        AsyncGraphDatabase=SimpleNamespace(driver=lambda *a, **k: Graph()),
        Query=lambda text, timeout: text,
    )
    monkeypatch.setitem(sys.modules, "asyncpg", SimpleNamespace(connect=AsyncMock(return_value=db)))
    monkeypatch.setitem(sys.modules, "neo4j", neo4j)
    for name in ("DATABASE_URL", "NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"):
        monkeypatch.setenv(name, "unused")

    asyncio.run(run(argparse.Namespace(tenant=UUID(int=1), hours=2, limit=100, apply=apply)))
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 2
    if apply:
        assert (report["committed_alerts"], report["skipped_alerts"]) == (1, 1)
    else:
        assert "committed_alerts" not in report
        assert all(q.startswith("EXPLAIN ") for q in queries)
    db.close.assert_awaited_once()


def test_tenant_is_set_locally_before_opening_the_alert_cursor():
    from tools.alert_correlation.project_alerts import READ, alert_cursor

    db = AsyncMock()
    tenant = UUID(int=1)
    asyncio.run(alert_cursor(db, tenant, 2, 100))
    db.execute.assert_awaited_once_with("SELECT set_config('app.current_tenant_id', $1, true)", str(tenant))
    db.cursor.assert_awaited_once_with(READ, tenant, 2, 101)
    assert db.mock_calls[0][0] == "execute"


def test_session_issuer_provides_account_context_only():
    def mapped(*issuers):
        key = "userIdentity.sessionContext.sessionIssuer.arn"
        indicator = {"permutations": [{"permutation": {key: issuer}} for issuer in issuers]}
        vendor = {"caseIndicators": {"alertIndicators": [indicator]}}
        return project("t", record("coralogix", payload={"vendor": vendor}))

    role = f"arn:aws:iam::{ACCOUNT}:role/service-role/ops"
    row = mapped(role)
    assert row["accounts"][0]["name"] == ACCOUNT
    assert not row["identities"]
    assert not mapped(role, role.replace(ACCOUNT, "234567890123"))["accounts"]
    assert not mapped(role.replace("role/", "user/"))["accounts"]
    assert not mapped(None, "invalid")["accounts"]


def test_case_local_evidence_never_becomes_an_incident_key():
    dims = [
        {"actor": ARN},
        {"userIdentity.userName": "ops"},
        {"actor": "unknown"},
        {"actor": "ops"},
        {"properties.ServiceSource": "service", "properties.AlertId": "a"},
        {"user": "target"},
    ]
    indicator = {"permutations": [None, *({"permutation": d} for d in dims)]}
    vendor = {"caseIndicators": {"alertIndicators": [indicator]}}
    row = project("t", record("coralogix", payload={"vendor": vendor}))
    assert set(row["local_actors"]) == {"actor=" + ARN, "actor=ops", "userIdentity.userName=ops"}
    assert row["vendor_refs"] == ['["service","a"]']
    assert not row["identities"]


def test_jumpcloud_resource_requires_organization_and_type():
    event = {"resource": {"type": "system", "id": "42"}}

    def resources(**extra):
        return project("t", record("jumpcloud", payload={"raw_event": event | extra}))["resources"]

    assert resources() == []
    assert resources(organization="one")[0]["name"] == "42"
    assert resources(organization="one") != resources(organization="two")


def test_coralogix_case_grouping_preserves_conflicts_and_gap_provenance():
    from tools.alert_correlation.project_alerts import gap_reason

    def mapped(*pairs):
        vendor = {
            "groupings": [{"key": key, "value": value} for key, value in pairs],
            "caseIndicators": {"alertIndicators": [{"alertId": "rule-1", "renderedTitle": ARN}]},
        }
        return project("t", record("coralogix", payload={"vendor": vendor}))

    rule = mapped()
    assert gap_reason(rule) == "detection_rule_only"
    assert rule["rule_ids"] == ["rule-1"]
    assert not rule["identities"]
    session = mapped(("properties.sessionId", "private-session"))
    assert gap_reason(session) == "session_reference"
    assert "private-session" not in str(session)
    assert mapped(("cx_security.source_ip", "192.0.2.1"))["ips"]
    assert not mapped(("cx_security.source_ip", "192.0.2.1"), ("cx_security.source_ip", "192.0.2.2"))["ips"]
    assert mapped(("userIdentity.arn", ARN))["identities"][0]["name"] == ARN
