"""Unit tests for the aisoc-sdk Python client.

Uses pytest-httpx to intercept outgoing requests — no real server needed.
"""

from __future__ import annotations

import json

import pytest
from pytest_httpx import HTTPXMock

from aisoc_sdk import AiSOCClient, AiSOCError
from aisoc_sdk.models import AlertSeverity, AlertStatus

BASE_URL = "https://aisoc.test"
TOKEN = "aisoc_test_token"


# ─── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
async def client():
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as c:
        yield c


# ─── Alert tests ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_alerts_list(httpx_mock: HTTPXMock):
    page_data = {
        "items": [
            {
                "id": "a1",
                "tenant_id": "t1",
                "title": "Test Alert",
                "severity": "critical",
                "status": "open",
                "source": "siem",
                "mitre_tactics": [],
                "created_at": "2024-01-01T00:00:00Z",
                "updated_at": "2024-01-01T00:00:00Z",
            }
        ],
        "total": 1,
        "page": 1,
        "page_size": 20,
    }
    httpx_mock.add_response(json=page_data)

    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        page = await client.alerts.list()

    assert page.total == 1
    assert page.items[0].id == "a1"
    assert page.items[0].severity == AlertSeverity.CRITICAL


@pytest.mark.asyncio
async def test_alerts_get(httpx_mock: HTTPXMock):
    alert_data = {
        "id": "a42",
        "tenant_id": "t1",
        "title": "Critical Alert",
        "severity": "high",
        "status": "in_progress",
        "source": "edr",
        "mitre_tactics": ["TA0001"],
        "created_at": "2024-01-01T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
    }
    httpx_mock.add_response(json=alert_data)

    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        alert = await client.alerts.get("a42")

    assert alert.id == "a42"
    assert alert.status == AlertStatus.IN_PROGRESS


# ─── Case tests ───────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_cases_create(httpx_mock: HTTPXMock):
    case_data = {
        "id": "c1",
        "tenant_id": "t1",
        "case_number": "CASE-001",
        "title": "Incident",
        "status": "open",
        "priority": "high",
        "mitre_tactics": [],
        "alert_ids": [],
        "created_at": "2024-01-01T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
    }
    httpx_mock.add_response(status_code=201, json=case_data)

    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        case = await client.cases.create(title="Incident", priority="high")

    assert case.id == "c1"
    assert case.case_number == "CASE-001"


@pytest.mark.asyncio
async def test_a_204_delete_resolves_to_none(httpx_mock: HTTPXMock):
    """This used to exercise ``cases.delete``.

    That method called a DELETE route the API has never declared, and this
    test passed anyway because ``httpx_mock`` answers whatever the client
    asks. Repointed at ``playbooks.delete``, which is a real 204.
    """
    httpx_mock.add_response(status_code=204)

    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        result = await client.playbooks.delete("p1")

    assert result is None
    assert httpx_mock.get_requests()[0].url.path == "/api/v1/playbooks/p1"


# ─── Error handling ───────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_raises_aisoc_error_on_404(httpx_mock: HTTPXMock):
    httpx_mock.add_response(status_code=404, json={"detail": "Not found"})

    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        with pytest.raises(AiSOCError) as exc_info:
            await client.alerts.get("missing")

    assert exc_info.value.status_code == 404
    assert "Not found" in exc_info.value.detail


@pytest.mark.asyncio
async def test_raises_aisoc_error_on_403(httpx_mock: HTTPXMock):
    httpx_mock.add_response(status_code=403, json={"detail": "Forbidden"})

    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        with pytest.raises(AiSOCError) as exc_info:
            await client.cases.list()

    assert exc_info.value.status_code == 403


# ─── Auth header ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_bearer_token_is_sent(httpx_mock: HTTPXMock):
    httpx_mock.add_response(json={"items": [], "total": 0, "page": 1, "page_size": 20})

    async with AiSOCClient(base_url=BASE_URL, token="aisoc_my_secret") as client:
        await client.alerts.list()

    request = httpx_mock.get_requests()[0]
    assert request.headers["Authorization"] == "Bearer aisoc_my_secret"


# ─── Context manager ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_context_manager_required():
    client = AiSOCClient(base_url=BASE_URL, token=TOKEN)
    with pytest.raises(RuntimeError):
        await client.graphql("{ __typename }")


# ─── GraphQL ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_graphql_query(httpx_mock: HTTPXMock):
    httpx_mock.add_response(json={"data": {"__typename": "Query"}})

    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        result = await client.graphql("{ __typename }")

    assert result["data"]["__typename"] == "Query"


# ─── Rule exceptions and expected activity (v25) ──────────────────────────────


async def test_rule_exception_create_sends_what_the_api_requires(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE_URL}/api/v1/rules/r-1/exceptions",
        json={"id": "e-1", "name": "backup host", "suppressed_count": 0},
        status_code=201,
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        created = await client.rule_exceptions.create(
            "r-1",
            name="backup host",
            reason="nightly backup",
            conditions={"src_host": "bk-01", "port": 445},
        )
    sent = httpx_mock.get_request()
    assert sent is not None
    assert (
        sent.read()
        == b'{"name":"backup host","reason":"nightly backup","conditions":{"src_host":"bk-01","port":445}}'
    )
    assert created["suppressed_count"] == 0


async def test_rule_exception_preview_and_delete(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE_URL}/api/v1/rules/r-1/exceptions/preview",
        json={"scanned": 12, "matched": 3},
    )
    httpx_mock.add_response(
        method="DELETE", url=f"{BASE_URL}/api/v1/rules/r-1/exceptions/e-1", status_code=204
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert await client.rule_exceptions.preview("r-1", {"port": 445}) == {
            "scanned": 12,
            "matched": 3,
        }
        await client.rule_exceptions.delete("r-1", "e-1")


async def test_expected_activity_update_is_a_put_and_preview_names_the_alert(
    httpx_mock: HTTPXMock,
) -> None:
    httpx_mock.add_response(
        method="PUT",
        url=f"{BASE_URL}/api/v1/expected-activity/d-1",
        json={"id": "d-1", "version": 2},
    )
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/expected-activity/preview?alert_id=a-9",
        json={"status": "match", "effect": "none"},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        updated = await client.expected_activity.update(
            "d-1", actor="jordan@example.com", actions=["a"], target_patterns=["t-*"], reason="r"
        )
        preview = await client.expected_activity.preview("a-9")
    assert updated["version"] == 2
    assert preview["status"] == "match"


async def test_agentic_actors_and_one_actors_alerts(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/actors?hours=168&mode=agentic",
        json={"window_hours": 168, "totals": {"agentic": 1}, "actors": [{"actor_key": "fp:ab12"}]},
    )
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/actors/ip%3A2001%3Adb8%3A%3A7/alerts?hours=24",
        json={"actor_key": "ip:2001:db8::7", "alerts": []},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        overview = await client.agentic.actors(hours=168, mode="agentic")
        alerts = await client.agentic.actor_alerts("ip:2001:db8::7")
    assert overview["actors"][0]["actor_key"] == "fp:ab12"
    assert alerts["actor_key"] == "ip:2001:db8::7"


async def test_agentic_actor_timeline(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/actors/fp%3Aab12/timeline?hours=72",
        json={"actor_key": "fp:ab12", "summary": {"verdict": "not_contained"}, "entries": []},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        body = await client.agentic.timeline("fp:ab12")
    assert body["summary"]["verdict"] == "not_contained"


async def test_agentic_verdicts(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/actors/fp%3Aab12/verdict?hours=72",
        json={"actor_key": "fp:ab12", "verdict": "ai_agent"},
    )
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/alerts/a-1/verdict",
        json={"actor_key": None, "verdict": "inconclusive"},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        actor = await client.agentic.verdict("fp:ab12")
        alert = await client.agentic.alert_verdict("a-1")
    assert actor["verdict"] == "ai_agent"
    assert alert["verdict"] == "inconclusive"


async def test_agentic_portfolio_clusters(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/mssp/portfolio/agentic-clusters?hours=168&min_tenants=2",
        json={"totals": {"clusters": 1}, "clusters": [{"cluster_id": "c1"}]},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        body = await client.agentic.portfolio_clusters()
    assert body["clusters"][0]["cluster_id"] == "c1"


async def test_agentic_briefing(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/briefing?days=30",
        json={"headline": "h", "decisions": [], "markdown": "# x"},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        body = await client.agentic.briefing(days=30)
    assert body["markdown"] == "# x"


async def test_agentic_lab(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET", url=f"{BASE_URL}/api/v1/agentic/lab", json={"drills": [{"id": "too-little"}]}
    )
    httpx_mock.add_response(
        method="GET", url=f"{BASE_URL}/api/v1/agentic/lab/too-little", json={"id": "too-little"}
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE_URL}/api/v1/agentic/lab/too-little/attempts",
        json={"score": 100},
        status_code=201,
    )
    answers = {
        "verdict": "inconclusive",
        "scenario": "none",
        "action": "watch",
        "evidence": ["few_requests"],
    }
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.lab())["drills"][0]["id"] == "too-little"
        assert (await client.agentic.lab_drill("too-little"))["id"] == "too-little"
        assert (await client.agentic.lab_attempt("too-little", answers))["score"] == 100
    sent = httpx_mock.get_requests()[-1]
    assert json.loads(sent.content) == answers


async def test_agentic_maturity(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/maturity",
        json={"score": 43, "dimensions": []},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.maturity())["score"] == 43


async def test_hosts_inventory_and_expected_sources(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/hosts/inventory?hours=168&limit=200&q=WS",
        json={"hosts": [{"host": "WS-01"}]},
    )
    httpx_mock.add_response(
        method="POST", url=f"{BASE_URL}/api/v1/hosts/expected", json={"id": "e1"}, status_code=201
    )
    httpx_mock.add_response(
        method="DELETE", url=f"{BASE_URL}/api/v1/hosts/expected/e1", status_code=204
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.hosts.inventory(hours=168, q="WS"))["hosts"][0]["host"] == "WS-01"
        assert (
            await client.hosts.add_expected("collector", "fluentbit-site-a", stale_after_minutes=30)
        )["id"] == "e1"
        await client.hosts.remove_expected("e1")
    sent = json.loads(httpx_mock.get_requests()[1].content)
    assert sent == {
        "kind": "collector",
        "name": "fluentbit-site-a",
        "stale_after_minutes": 30,
        "note": "",
    }


async def test_agentic_behaviours(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/behaviours?hours=48",
        json={
            "window_hours": 48,
            "behaviours": [{"rule_id": "agentic-web-shell-chain", "alerts": 1}],
        },
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        body = await client.agentic.behaviours(hours=48)
    assert body["behaviours"][0]["rule_id"] == "agentic-web-shell-chain"


async def test_agentic_coverage_and_promotion(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/coverage",
        json={"frameworks": [{"id": "S9069", "totals": {"gap": 8}}]},
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE_URL}/api/v1/agentic/actors/fp%3Aab12/indicators?hours=72",
        json={"actor_key": "fp:ab12", "indicators": [{"value": "192.0.2.44", "created": True}]},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        cov = await client.agentic.coverage()
        promoted = await client.agentic.promote("fp:ab12", hours=72)
    assert cov["frameworks"][0]["id"] == "S9069"
    assert promoted["indicators"][0]["created"] is True


async def test_agentic_decoys(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/decoys?days=7",
        json={"deployed": True, "totals": {"covered": 1}, "assets": [], "decoys": []},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        body = await client.agentic.decoys(days=7)
    assert body["totals"]["covered"] == 1


async def test_agentic_containment_round_trip(httpx_mock: HTTPXMock) -> None:
    import json as _json

    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/containment",
        json={"actions": {}, "scenarios": []},
    )
    httpx_mock.add_response(
        method="PUT",
        url=f"{BASE_URL}/api/v1/agentic/containment/web_shell_chain",
        json={"mode": "live", "version": 1},
    )
    httpx_mock.add_response(
        method="GET", url=f"{BASE_URL}/api/v1/agentic/authorised-tests", json={"tests": []}
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE_URL}/api/v1/agentic/authorised-tests",
        json={"id": "t-1"},
        status_code=201,
    )
    httpx_mock.add_response(
        method="DELETE", url=f"{BASE_URL}/api/v1/agentic/authorised-tests/t-1", status_code=204
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.containment())["scenarios"] == []
        changed = await client.agentic.set_containment(
            "web_shell_chain", mode="live", actions=["isolate_host"], escalate_after_minutes=4
        )
        assert (await client.agentic.authorised_tests())["tests"] == []
        test = await client.agentic.register_test(
            name="Q1",
            tester="red",
            source_networks=["192.0.2.0/24"],
            target_patterns=["web-*"],
            starts_at="2026-12-28T00:00:00Z",
            ends_at="2026-12-28T06:00:00Z",
        )
        await client.agentic.end_test("t-1")
    assert changed["mode"] == "live" and test["id"] == "t-1"
    put = httpx_mock.get_requests(method="PUT")[0]
    assert _json.loads(put.content) == {
        "mode": "live",
        "actions": ["isolate_host"],
        "require_approval": True,
        "approval_minutes": 15,
        "escalate_after_minutes": 4,
        "block_expires_minutes": None,
    }


async def test_agentic_containment_tempo(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/containment/tempo?days=7",
        json={"window_days": 7, "totals": {"runs": 1, "ahead": 1}, "scenarios": {}, "runs": []},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        body = await client.agentic.containment_tempo(days=7)
    assert body["totals"]["ahead"] == 1


async def test_agentic_edge_rules(httpx_mock: HTTPXMock) -> None:
    import json as _json

    httpx_mock.add_response(
        method="GET", url=f"{BASE_URL}/api/v1/agentic/edge-rules", json={"rules": []}
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE_URL}/api/v1/agentic/edge-rules",
        json={"id": "e1", "state": "active"},
        status_code=201,
    )
    httpx_mock.add_response(
        method="DELETE",
        url=f"{BASE_URL}/api/v1/agentic/edge-rules/e1",
        json={"id": "e1", "state": "removed"},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.edge_rules())["rules"] == []
        placed = await client.agentic.place_edge_rule(
            kind="virtual_patch", reason="r", host="shop.example.com", path="/api/upload"
        )
        removed = await client.agentic.remove_edge_rule("e1")
    assert placed["state"] == "active" and removed["state"] == "removed"
    body = _json.loads(httpx_mock.get_requests(method="POST")[0].content)
    assert body == {
        "kind": "virtual_patch",
        "reason": "r",
        "expires_minutes": None,
        "host": "shop.example.com",
        "path": "/api/upload",
    }


async def test_agentic_exposure(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/exposure?limit=10",
        json={"assets": [], "summary": {"assets_scored": 0}},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        body = await client.agentic.exposure(limit=10)
    assert body["summary"]["assets_scored"] == 0


async def test_agentic_attacker_view(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET", url=f"{BASE_URL}/api/v1/agentic/attacker-view", json={"snapshot": None}
    )
    httpx_mock.add_response(
        method="PUT",
        url=f"{BASE_URL}/api/v1/agentic/attacker-view/settings",
        json={"enabled": True},
    )
    httpx_mock.add_response(
        method="POST", url=f"{BASE_URL}/api/v1/agentic/attacker-view/run", json={"new": 0}
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.attacker_view())["snapshot"] is None
        assert (await client.agentic.set_attacker_view(enabled=True, interval_hours=6))[
            "enabled"
        ] is True
        assert (await client.agentic.run_attacker_view())["new"] == 0
    put = next(r for r in httpx_mock.get_requests() if r.method == "PUT")
    assert json.loads(put.content) == {"enabled": True, "interval_hours": 6, "run_sweep": True}


async def test_agentic_auth_sweep(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET", url=f"{BASE_URL}/api/v1/agentic/auth-sweep", json={"enabled": True}
    )
    httpx_mock.add_response(
        method="POST", url=f"{BASE_URL}/api/v1/agentic/auth-sweep", json={"checked": 2}
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.auth_sweep())["enabled"] is True
        assert (await client.agentic.run_auth_sweep())["checked"] == 2


async def test_agentic_shadow_apis_and_inventory(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/shadow-apis?days=3",
        json={"status": "measured"},
    )
    httpx_mock.add_response(
        method="POST", url=f"{BASE_URL}/api/v1/agentic/api-inventory", json={"added": True}
    )
    httpx_mock.add_response(
        method="POST", url=f"{BASE_URL}/api/v1/agentic/api-inventory/openapi", json={"added": 1}
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.shadow_apis(days=3))["status"] == "measured"
        assert (
            await client.agentic.declare_api(host="shop.example.com", path_template="/api/x/{id}")
        )["added"]
        assert (await client.agentic.import_openapi({"paths": {}}, host="shop.example.com"))[
            "added"
        ] == 1
    sent = [json.loads(r.content) for r in httpx_mock.get_requests() if r.method == "POST"]
    assert sent == [
        {"host": "shop.example.com", "path_template": "/api/x/{id}", "note": None},
        {"spec": {"paths": {}}, "host": "shop.example.com"},
    ]


async def test_agentic_exposed_secrets(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE_URL}/api/v1/agentic/exposed-secrets?org=acme",
        json={"read": True, "secrets": []},
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE_URL}/api/v1/agentic/exposed-secrets/contain",
        json={"status": "pending_approval"},
    )
    async with AiSOCClient(base_url=BASE_URL, token=TOKEN) as client:
        assert (await client.agentic.exposed_secrets(org="acme"))["read"] is True
        result = await client.agentic.contain_secret(
            secret_type="aws_access_key_id",
            target="AKIA1",
            reason="r",
            params={"user_name": "deploy"},
        )
    assert result["status"] == "pending_approval"
