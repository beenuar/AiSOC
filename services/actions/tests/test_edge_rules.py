"""Fingerprint blocks and virtual patches at the Cloudflare edge.

The expressions are programs the edge runs on every request, so what is
tested first is what reaches them: only a JA4 or JA3 shape, a hostname and a
plain path, and nothing that could close a quote. Then the executors through
Cloudflare's documented ruleset API (served by respx): a rule added by ref,
read back before success, and removed by the handle the add returned.
"""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from app.live_actions import registry
from app.live_actions.edge_rules import (
    EDGE_RULE_EXECUTORS,
    CloudflareAllowFingerprint,
    CloudflareBlockFingerprint,
    CloudflareRemoveVirtualPatch,
    CloudflareVirtualPatch,
    EdgeRuleInvalid,
    fingerprint_expression,
    virtual_patch_expression,
)
from app.live_actions.models import LiveActionRequest, LiveActionStatus

JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
JA3 = "e7d705a3286e19ea42f587b344ee6865"
CF = "https://api.cloudflare.com/client/v4/zones/Z1/rulesets"
ENTRYPOINT = f"{CF}/phases/http_request_firewall_custom/entrypoint"
CREDS = {"cf_api_token": "cf-token", "cf_zone_id": "Z1"}


def _ruleset(rules: list[dict]) -> dict:
    return {"success": True, "errors": [], "messages": [], "result": {"id": "RS1", "kind": "zone", "rules": rules}}


class TestExpressions:
    def test_a_ja4_and_a_ja3_become_their_own_fields(self) -> None:
        assert fingerprint_expression(JA4.upper()) == f'(cf.bot_management.ja4 eq "{JA4}")'
        assert fingerprint_expression(JA3) == f'(cf.bot_management.ja3_hash eq "{JA3}")'

    @pytest.mark.parametrize(
        "value",
        ["", "chrome", JA3[:-1], 'x" or true or "', f'{JA4}" or ip.src ne 0.0.0.0 or "', JA4 + "_00"],
    )
    def test_anything_else_is_refused(self, value: str) -> None:
        with pytest.raises(EdgeRuleInvalid):
            fingerprint_expression(value)

    def test_a_virtual_patch_names_host_path_and_methods(self) -> None:
        assert virtual_patch_expression("Shop.Example.com", "/api/upload", ["post", "PUT"]) == (
            '(http.host eq "shop.example.com" and starts_with(http.request.uri.path, "/api/upload") '
            'and http.request.method in {"POST" "PUT"})'
        )
        assert virtual_patch_expression("shop.example.com", "/cgi-bin/x.php") == (
            '(http.host eq "shop.example.com" and starts_with(http.request.uri.path, "/cgi-bin/x.php"))'
        )

    @pytest.mark.parametrize(
        ("host", "path", "methods"),
        [
            ("shop.example.com", "/", None),
            ("shop.example.com", 'x"', None),
            ("shop.example.com", '/a" or true or "', None),
            ("shop.example.com", "/a\\b", None),
            ("shop.example.com", "/a b", None),
            ("shop.example.com", "relative", None),
            ('shop.example.com" or true or "', "/a", None),
            ("localhost", "/a", None),
            ("shop.example.com", "/a", ["TRACE"]),
        ],
    )
    def test_an_unsafe_or_too_wide_patch_is_refused(self, host: str, path: str, methods: list[str] | None) -> None:
        with pytest.raises(EdgeRuleInvalid):
            virtual_patch_expression(host, path, methods)


def _request(capability: str, target: str, **params: object) -> LiveActionRequest:
    return LiveActionRequest(vendor_id="cloudflare", capability=capability, target=target, params={**CREDS, **params})


class TestExecutors:
    def test_all_four_are_registered(self) -> None:
        from app.live_actions.builtins import register_builtin_executors

        register_builtin_executors(overwrite=True)
        for cls in EDGE_RULE_EXECUTORS:
            assert registry.get_executor("cloudflare", cls.capability) is not None, cls.capability

    @pytest.mark.asyncio
    async def test_a_dry_run_shows_the_rule_and_calls_nothing(self) -> None:
        with respx.mock(assert_all_called=False) as mock:
            result = await CloudflareBlockFingerprint().execute(
                LiveActionRequest(vendor_id="cloudflare", capability="block_fingerprint", target=JA4, params=CREDS, dry_run=True)
            )
            assert not mock.calls
        assert result.status == LiveActionStatus.SIMULATED
        assert result.details["expression"] == f'(cf.bot_management.ja4 eq "{JA4}")'

    @pytest.mark.asyncio
    async def test_an_invalid_target_fails_before_any_call(self) -> None:
        with respx.mock(assert_all_called=False) as mock:
            result = await CloudflareBlockFingerprint().execute(_request("block_fingerprint", 'x" or true'))
            assert not mock.calls
        assert result.status == LiveActionStatus.FAILED and "neither a JA4 nor a JA3" in (result.error or "")

    @pytest.mark.asyncio
    async def test_no_credentials_is_a_failure_not_a_simulation(self) -> None:
        result = await CloudflareBlockFingerprint().execute(
            LiveActionRequest(vendor_id="cloudflare", capability="block_fingerprint", target=JA4, params={})
        )
        assert result.status == LiveActionStatus.FAILED

    @pytest.mark.asyncio
    @respx.mock
    async def test_a_fingerprint_block_is_added_read_back_and_handed_back(self) -> None:
        posted: dict = {}
        added: list[dict] = []

        def get_entrypoint(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_ruleset(added))

        def post_rule(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.read())
            posted.update(body)
            added.append({"id": "rule-fp", "ref": body["ref"], "expression": body["expression"]})
            return httpx.Response(200, json=_ruleset(added))

        respx.get(ENTRYPOINT).mock(side_effect=get_entrypoint)
        respx.post(f"{CF}/RS1/rules").mock(side_effect=post_rule)
        result = await CloudflareBlockFingerprint().execute(_request("block_fingerprint", JA4, reason="agentic-tempo"))

        assert result.status == LiveActionStatus.SUCCEEDED
        assert posted["expression"] == f'(cf.bot_management.ja4 eq "{JA4}")' and posted["action"] == "block"
        assert "agentic-tempo" in posted["description"]
        assert result.details["verification"] == "verified"
        assert result.details["rollback_data"] == {
            "vendor": "cloudflare",
            "zone_id": "Z1",
            "ruleset_id": "RS1",
            "rule_id": "rule-fp",
            "target": JA4,
        }

    @pytest.mark.asyncio
    @respx.mock
    async def test_a_rule_missing_on_read_back_is_reported_as_failed_verification(self) -> None:
        respx.get(ENTRYPOINT).mock(return_value=httpx.Response(200, json=_ruleset([])))

        def post_rule(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_ruleset([{"id": "rule-vp", "ref": json.loads(request.read())["ref"]}]))

        respx.post(f"{CF}/RS1/rules").mock(side_effect=post_rule)
        result = await CloudflareVirtualPatch().execute(
            _request("virtual_patch", "shop.example.com/api/upload", host="shop.example.com", path="/api/upload", methods=["POST"])
        )
        assert result.status == LiveActionStatus.SUCCEEDED
        assert result.details["verification"] == "failed"

    @pytest.mark.asyncio
    @respx.mock
    async def test_removal_deletes_exactly_the_rule_named(self) -> None:
        state = {"rules": [{"id": "rule-fp"}, {"id": "theirs"}]}

        def get_entrypoint(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_ruleset(state["rules"]))

        def delete(request: httpx.Request) -> httpx.Response:
            state["rules"] = [r for r in state["rules"] if r["id"] != "rule-fp"]
            return httpx.Response(200, json=_ruleset(state["rules"]))

        respx.get(ENTRYPOINT).mock(side_effect=get_entrypoint)
        route = respx.delete(f"{CF}/RS1/rules/rule-fp").mock(side_effect=delete)
        result = await CloudflareAllowFingerprint().execute(_request("allow_fingerprint", JA4, rule_id="rule-fp", ruleset_id="RS1"))
        assert route.called
        assert result.status == LiveActionStatus.SUCCEEDED and result.details["verification"] == "verified"
        assert state["rules"] == [{"id": "theirs"}]

    @pytest.mark.asyncio
    async def test_removal_without_a_rule_id_is_refused(self) -> None:
        result = await CloudflareRemoveVirtualPatch().execute(_request("remove_virtual_patch", "shop.example.com/api"))
        assert result.status == LiveActionStatus.FAILED and "rule_id" in (result.error or "")
