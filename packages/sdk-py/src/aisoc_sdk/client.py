"""AiSOCClient — async httpx-based client for the AiSOC REST API.

Usage::

    async with AiSOCClient(base_url="https://soc.example.com", token="aisoc_...") as c:
        page = await c.alerts.list(severity="critical")
        case = await c.cases.create(title="Incident", priority="high")
        run  = await c.playbooks.run("isolate-host", trigger_data={"host": "srv-42"})
"""

from __future__ import annotations

import builtins
from typing import Any, TypeVar, cast
from urllib.parse import quote

import httpx
from pydantic import TypeAdapter

from .models import (
    Alert,
    AlertFilters,
    ApiKey,
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    Case,
    CaseFilters,
    Connector,
    DetectionRule,
    Page,
    Playbook,
    PlaybookRun,
)

T = TypeVar("T")


# ─── Error ────────────────────────────────────────────────────────────────────


class AiSOCError(Exception):
    """Raised when the AiSOC API returns a non-2xx response."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"AiSOC API {status_code}: {detail}")


# ─── Base resource client ─────────────────────────────────────────────────────


class _ResourceClient:
    def __init__(self, http: httpx.AsyncClient) -> None:
        self._http = http

    async def _get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        model: type[T] | None = None,
    ) -> Any:
        r = await self._http.get(path, params=self._clean(params))
        self._raise(r)
        if model is not None:
            return TypeAdapter(model).validate_python(r.json())
        return r.json()

    async def _post(
        self,
        path: str,
        body: Any,
        model: type[T] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        r = await self._http.post(path, json=body, params=self._clean(params))
        self._raise(r)
        if model is not None:
            return TypeAdapter(model).validate_python(r.json())
        return r.json()

    async def _patch(self, path: str, body: Any, model: type[T] | None = None) -> Any:
        r = await self._http.patch(path, json=body)
        self._raise(r)
        if model is not None:
            return TypeAdapter(model).validate_python(r.json())
        return r.json()

    async def _put(self, path: str, body: Any, model: type[T] | None = None) -> Any:
        r = await self._http.put(path, json=body)
        self._raise(r)
        if model is not None:
            return TypeAdapter(model).validate_python(r.json())
        return r.json()

    async def _delete(self, path: str) -> None:
        r = await self._http.delete(path)
        self._raise(r)

    async def _delete_json(self, path: str) -> Any:
        """A DELETE whose response says what happened, rather than a bare 204."""
        r = await self._http.delete(path)
        self._raise(r)
        return r.json()

    @staticmethod
    def _clean(params: dict[str, Any] | None) -> dict[str, Any]:
        if params is None:
            return {}
        return {k: v for k, v in params.items() if v is not None}

    @staticmethod
    def _raise(r: httpx.Response) -> None:
        if not r.is_success:
            try:
                detail = r.json().get("detail", r.text)
            except Exception:
                detail = r.text
            raise AiSOCError(r.status_code, detail)


# ─── Resource sub-clients ─────────────────────────────────────────────────────


class AlertsClient(_ResourceClient):
    async def list(self, filters: AlertFilters | None = None, **kwargs: Any) -> Page[Alert]:
        params = filters.model_dump(exclude_none=True) if filters else self._clean(kwargs)
        return await self._get("/api/v1/alerts", params, Page[Alert])

    async def get(self, alert_id: str) -> Alert:
        return await self._get(f"/api/v1/alerts/{alert_id}", model=Alert)

    async def update(self, alert_id: str, **data: Any) -> Alert:
        return await self._patch(f"/api/v1/alerts/{alert_id}", data, Alert)


class CasesClient(_ResourceClient):
    async def list(self, filters: CaseFilters | None = None, **kwargs: Any) -> Page[Case]:
        params = filters.model_dump(exclude_none=True) if filters else self._clean(kwargs)
        return await self._get("/api/v1/cases", params, Page[Case])

    async def get(self, case_id: str) -> Case:
        return await self._get(f"/api/v1/cases/{case_id}", model=Case)

    async def create(self, **data: Any) -> Case:
        return await self._post("/api/v1/cases", data, Case)

    async def update(self, case_id: str, **data: Any) -> Case:
        return await self._patch(f"/api/v1/cases/{case_id}", data, Case)

    # There is no `delete`. The API serves no DELETE on a case — a case is
    # closed by patching its status, and the method that used to be here
    # called a route `services/api` has never declared.


class DetectionsClient(_ResourceClient):
    # The route is `/detection/rules`, singular, and this client asked for
    # `/detections` — so every method here answered 404 against a real
    # deployment while its mocked test passed.
    async def list(self, page: int = 1, page_size: int = 20) -> Page[DetectionRule]:
        return await self._get(
            "/api/v1/detection/rules", {"page": page, "page_size": page_size}, Page[DetectionRule]
        )

    async def get(self, rule_id: str) -> DetectionRule:
        return await self._get(f"/api/v1/detection/rules/{rule_id}", model=DetectionRule)


class RuleExceptionsClient(_ResourceClient):
    """Tenant-scoped exceptions on built-in single-event detection rules.

    Every condition must match exactly, including its type: ``"443"`` does not
    match ``443``. A rule that correlates several events answers 409.
    """

    async def list(self, rule_id: str) -> builtins.list[dict[str, Any]]:
        """The rule's exceptions, each with ``suppressed_count``."""
        return cast(
            "builtins.list[dict[str, Any]]", await self._get(f"/api/v1/rules/{rule_id}/exceptions")
        )

    async def create(
        self,
        rule_id: str,
        *,
        name: str,
        reason: str,
        conditions: dict[str, Any],
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"name": name, "reason": reason, "conditions": conditions}
        if expires_at is not None:
            body["expires_at"] = expires_at
        return cast("dict[str, Any]", await self._post(f"/api/v1/rules/{rule_id}/exceptions", body))

    async def delete(self, rule_id: str, exception_id: str) -> None:
        await self._delete(f"/api/v1/rules/{rule_id}/exceptions/{exception_id}")

    async def fields(self, rule_id: str) -> dict[str, str]:
        """Field names seen on the tenant's recent alerts for the rule, with their types."""
        return cast("dict[str, str]", await self._get(f"/api/v1/rules/{rule_id}/exceptions/fields"))

    async def preview(self, rule_id: str, conditions: dict[str, Any]) -> dict[str, int]:
        """``{"scanned": n, "matched": m}`` over up to 500 alerts from the last 30 days."""
        result = await self._post(
            f"/api/v1/rules/{rule_id}/exceptions/preview", {"conditions": conditions}
        )
        return cast("dict[str, int]", result)


class ExpectedActivityClient(_ResourceClient):
    """Duties triage checks findings against: who is expected to do what, to which targets.

    A match is context for triage. It never closes an alert or changes its
    severity; corroborated and uncontradicted, it lowers review priority.
    """

    async def list(self) -> builtins.list[dict[str, Any]]:
        return cast("builtins.list[dict[str, Any]]", await self._get("/api/v1/expected-activity"))

    async def create(self, **duty: Any) -> dict[str, Any]:
        """``actor``, ``actions``, ``target_patterns``, ``reason`` and optional
        ``target_exclude``, ``source_networks``, ``expires_at``, ``enabled``."""
        return cast("dict[str, Any]", await self._post("/api/v1/expected-activity", duty))

    async def update(self, duty_id: str, **duty: Any) -> dict[str, Any]:
        """Replaces the duty and increments its version."""
        return cast("dict[str, Any]", await self._put(f"/api/v1/expected-activity/{duty_id}", duty))

    async def delete(self, duty_id: str) -> None:
        await self._delete(f"/api/v1/expected-activity/{duty_id}")

    async def preview(self, alert_id: str) -> dict[str, Any]:
        """What triage would record for a stored alert with the duties as they are now."""
        return cast(
            "dict[str, Any]",
            await self._get("/api/v1/expected-activity/preview", {"alert_id": alert_id}),
        )


class AgenticClient(_ResourceClient):
    """Sources whose requests show an AI attack agent's tempo, measured by fusion.

    ``mode`` is ``agentic`` only when the source adapted: a blocked payload
    retried in a new form, or bursts of requests separated by model-length
    pauses. A source that is only fast is ``automated``.
    """

    async def actors(self, *, hours: int = 24, mode: str | None = None) -> dict[str, Any]:
        """``{"window_hours", "totals", "actors": [...]}``, agentic first."""
        params: dict[str, Any] = {"hours": hours}
        if mode is not None:
            params["mode"] = mode
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/actors", params))

    async def behaviours(self, *, hours: int = 24) -> dict[str, Any]:
        """What agents did once in: web shell chains, tooling installs, callback
        rotation, first model-API calls and credential-and-privilege bursts."""
        return cast(
            "dict[str, Any]", await self._get("/api/v1/agentic/behaviours", {"hours": hours})
        )

    async def actor_alerts(self, actor_key: str, *, hours: int = 24) -> dict[str, Any]:
        """Every alert one actor caused in the window, newest first."""
        return cast(
            "dict[str, Any]",
            await self._get(
                f"/api/v1/agentic/actors/{quote(actor_key, safe='')}/alerts", {"hours": hours}
            ),
        )

    async def timeline(self, actor_key: str, *, hours: int = 72) -> dict[str, Any]:
        """One actor's actions and our responses on one clock, with whether
        and how fast it was contained."""
        return cast(
            "dict[str, Any]",
            await self._get(
                f"/api/v1/agentic/actors/{quote(actor_key, safe='')}/timeline", {"hours": hours}
            ),
        )

    async def verdict(self, actor_key: str, *, hours: int = 72) -> dict[str, Any]:
        """Is this actor an AI agent? The answer, its confidence, the evidence
        for and against, and what would change it."""
        return cast(
            "dict[str, Any]",
            await self._get(
                f"/api/v1/agentic/actors/{quote(actor_key, safe='')}/verdict", {"hours": hours}
            ),
        )

    async def alert_verdict(self, alert_id: str) -> dict[str, Any]:
        """Is the source of this alert an AI agent? Inconclusive, with what to
        send, when the alert carries no actor."""
        return cast(
            "dict[str, Any]",
            await self._get(f"/api/v1/agentic/alerts/{quote(alert_id, safe='')}/verdict"),
        )

    async def portfolio_clusters(self, *, hours: int = 168, min_tenants: int = 2) -> dict[str, Any]:
        """For an MSSP operator: one AI attack agent across customers, in the
        order it reached them, and the customers it has not reached yet."""
        return cast(
            "dict[str, Any]",
            await self._get(
                "/api/v1/mssp/portfolio/agentic-clusters",
                {"hours": hours, "min_tenants": min_tenants},
            ),
        )

    async def briefing(self, *, days: int = 7) -> dict[str, Any]:
        """The executive briefing on AI attack agents: attacked, stopped and
        how fast, what is exposed, our own AI, and the decisions. Includes a
        ``markdown`` rendering."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/briefing", {"days": days}))

    async def lab(self) -> dict[str, Any]:
        """The AI attack agent training drills (synthetic, labelled as such) and your attempts."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/lab"))

    async def lab_drill(self, drill_id: str) -> dict[str, Any]:
        """One drill: briefing, evidence and questions, without the answer."""
        return cast(
            "dict[str, Any]", await self._get(f"/api/v1/agentic/lab/{quote(drill_id, safe='')}")
        )

    async def lab_attempt(self, drill_id: str, answers: dict[str, Any]) -> dict[str, Any]:
        """Answer a drill (verdict, scenario, action, evidence); returns the score, the key and why."""
        return cast(
            "dict[str, Any]",
            await self._post(f"/api/v1/agentic/lab/{quote(drill_id, safe='')}/attempts", answers),
        )

    async def maturity(self) -> dict[str, Any]:
        """Readiness against AI attack agents: seven measured dimensions,
        each with its evidence and next step, and a score over those measured."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/maturity"))

    async def coverage(self) -> dict[str, Any]:
        """Each agentic framework's ATT&CK techniques with whether a loaded rule
        or a fusion detection names them: ``covered``, ``indirect`` or ``gap``."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/coverage"))

    async def decoys(self, *, days: int = 30) -> dict[str, Any]:
        """Important assets with and without a decoy beside them, and each
        decoy's touches, sources, fake wins and rotations in the window."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/decoys", {"days": days}))

    async def containment(self) -> dict[str, Any]:
        """Each agentic intrusion scenario with whether this tenant contains it
        (``off``, ``preview`` or ``live``), its actions and approval timing."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/containment"))

    async def set_containment(
        self,
        scenario: str,
        *,
        mode: str,
        actions: list[str] | None = None,
        require_approval: bool = True,
        approval_minutes: int = 15,
        escalate_after_minutes: int | None = None,
        block_expires_minutes: int | None = None,
    ) -> dict[str, Any]:
        """Turns containment for one scenario off, to preview, or live, with a
        subset of the actions it allows. ``block_expires_minutes`` releases the
        scenario's blocks after that long (5 to 43200); ``None`` leaves them
        standing. Needs ``settings:write``; audited."""
        body: dict[str, Any] = {
            "mode": mode,
            "require_approval": require_approval,
            "approval_minutes": approval_minutes,
            "escalate_after_minutes": escalate_after_minutes,
            "block_expires_minutes": block_expires_minutes,
        }
        if actions is not None:
            body["actions"] = actions
        return cast(
            "dict[str, Any]",
            await self._put(f"/api/v1/agentic/containment/{quote(scenario, safe='')}", body),
        )

    async def containment_tempo(self, *, days: int = 30) -> dict[str, Any]:
        """Each live containment run beside the attacker's pace between stages:
        ``ahead``, ``behind``, ``not_contained`` or ``not_measured``."""
        return cast(
            "dict[str, Any]", await self._get("/api/v1/agentic/containment/tempo", {"days": days})
        )

    async def edge_rules(self) -> dict[str, Any]:
        """Fingerprint blocks and virtual patches placed at the edge, with where each stands."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/edge-rules"))

    async def place_edge_rule(
        self,
        *,
        kind: str,
        reason: str,
        fingerprint: str | None = None,
        host: str | None = None,
        path: str | None = None,
        methods: list[str] | None = None,
        expires_minutes: int | None = None,
    ) -> dict[str, Any]:
        """Block a JA4/JA3 client fingerprint (``kind="fingerprint"``) or close a
        path on one host (``kind="virtual_patch"``) at the edge, through governed
        dispatch. Needs ``actions:execute``; audited."""
        body: dict[str, Any] = {"kind": kind, "reason": reason, "expires_minutes": expires_minutes}
        for key, value in (
            ("fingerprint", fingerprint),
            ("host", host),
            ("path", path),
            ("methods", methods),
        ):
            if value is not None:
                body[key] = value
        return cast("dict[str, Any]", await self._post("/api/v1/agentic/edge-rules", body))

    async def remove_edge_rule(self, rule_id: str) -> dict[str, Any]:
        """Remove an edge rule by the handle the vendor returned for it."""
        return cast(
            "dict[str, Any]",
            await self._delete_json(f"/api/v1/agentic/edge-rules/{quote(rule_id, safe='')}"),
        )

    async def exposure(self, *, limit: int = 50) -> dict[str, Any]:
        """Internet-facing assets ranked by what an AI attack agent gets from
        reaching them, each with the reasons that add up to its score."""
        return cast(
            "dict[str, Any]", await self._get("/api/v1/agentic/exposure", {"limit": str(limit)})
        )

    async def attacker_view(self) -> dict[str, Any]:
        """The schedule and the latest attacker's-eye snapshot."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/attacker-view"))

    async def set_attacker_view(
        self, *, enabled: bool, interval_hours: int = 24, run_sweep: bool = True
    ) -> dict[str, Any]:
        """Turn the scheduled attacker's-eye view on or off. Needs ``settings:write``."""
        return cast(
            "dict[str, Any]",
            await self._put(
                "/api/v1/agentic/attacker-view/settings",
                {"enabled": enabled, "interval_hours": interval_hours, "run_sweep": run_sweep},
            ),
        )

    async def run_attacker_view(self) -> dict[str, Any]:
        """Take a snapshot now; each item not in the previous one raises an alert."""
        return cast("dict[str, Any]", await self._post("/api/v1/agentic/attacker-view/run", {}))

    async def auth_sweep(self) -> dict[str, Any]:
        """What the missing-authentication sweep last saw on each exposed service."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/auth-sweep"))

    async def run_auth_sweep(self) -> dict[str, Any]:
        """Ask each exposed no-login-by-default service one read-only question
        without a credential. Never tries a password. Needs ``settings:write``
        and a deployment that allows active probing."""
        return cast("dict[str, Any]", await self._post("/api/v1/agentic/auth-sweep", {}))

    async def shadow_apis(self, *, days: int = 7) -> dict[str, Any]:
        """API endpoints the lake saw traffic on, the undeclared ones first, with
        how many requests came from an AI agent."""
        return cast(
            "dict[str, Any]", await self._get("/api/v1/agentic/shadow-apis", {"days": str(days)})
        )

    async def api_inventory(self) -> dict[str, Any]:
        """The API endpoints this tenant says it serves."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/api-inventory"))

    async def declare_api(
        self, *, host: str, path_template: str, note: str | None = None
    ) -> dict[str, Any]:
        """Declare one endpoint (``{param}`` segments match any value). Needs ``settings:write``."""
        return cast(
            "dict[str, Any]",
            await self._post(
                "/api/v1/agentic/api-inventory",
                {"host": host, "path_template": path_template, "note": note},
            ),
        )

    async def import_openapi(
        self, spec: dict[str, Any], *, host: str | None = None
    ) -> dict[str, Any]:
        """Import every path of an OpenAPI 3 or Swagger 2 document. Needs ``settings:write``."""
        return cast(
            "dict[str, Any]",
            await self._post("/api/v1/agentic/api-inventory/openapi", {"spec": spec, "host": host}),
        )

    async def exposed_secrets(self, *, org: str) -> dict[str, Any]:
        """The GitHub organisation's open secret-scanning alerts, the ones an agent can
        reach first, and the verb that takes each kind away."""
        return cast(
            "dict[str, Any]", await self._get("/api/v1/agentic/exposed-secrets", {"org": org})
        )

    async def contain_secret(
        self, *, secret_type: str, target: str, reason: str, params: dict[str, str] | None = None
    ) -> dict[str, Any]:
        """Take one exposed credential away through governed dispatch. ``target``
        is the key's id (for GitHub, the token itself); ``params`` carries what
        the vendor needs besides, e.g. ``user_name`` for AWS. Needs ``actions:execute``."""
        return cast(
            "dict[str, Any]",
            await self._post(
                "/api/v1/agentic/exposed-secrets/contain",
                {
                    "secret_type": secret_type,
                    "target": target,
                    "params": params or {},
                    "reason": reason,
                },
            ),
        )

    async def authorised_tests(self) -> dict[str, Any]:
        """Registered test windows, each with its state and whether its signed
        scope still verifies."""
        return cast("dict[str, Any]", await self._get("/api/v1/agentic/authorised-tests"))

    async def register_test(
        self,
        *,
        name: str,
        tester: str,
        source_networks: list[str],
        target_patterns: list[str],
        starts_at: str,
        ends_at: str,
    ) -> dict[str, Any]:
        """Registers a signed test window (at most 31 days). Containment stands
        down for alerts from its networks against its targets inside it."""
        return cast(
            "dict[str, Any]",
            await self._post(
                "/api/v1/agentic/authorised-tests",
                {
                    "name": name,
                    "tester": tester,
                    "source_networks": source_networks,
                    "target_patterns": target_patterns,
                    "starts_at": starts_at,
                    "ends_at": ends_at,
                },
            ),
        )

    async def end_test(self, test_id: str) -> None:
        """Ends a test window early."""
        await self._delete(f"/api/v1/agentic/authorised-tests/{quote(test_id, safe='')}")

    async def promote(self, actor_key: str, *, hours: int = 24) -> dict[str, Any]:
        """Records the actor's addresses as indicators in this tenant's store,
        tagged ``agentic-offensive-framework``. Needs ``threat_intel:write``."""
        return cast(
            "dict[str, Any]",
            await self._post(
                f"/api/v1/agentic/actors/{quote(actor_key, safe='')}/indicators",
                None,
                params={"hours": hours},
            ),
        )


class ConnectorsClient(_ResourceClient):
    async def list(self, page: int = 1, page_size: int = 20) -> Page[Connector]:
        return await self._get(
            "/api/v1/connectors", {"page": page, "page_size": page_size}, Page[Connector]
        )

    async def get(self, connector_id: str) -> Connector:
        return await self._get(f"/api/v1/connectors/{connector_id}", model=Connector)


class HostsClient(_ResourceClient):
    """Hosts that send telemetry, the collectors that relay them, and expected sources."""

    async def inventory(self, *, hours: int = 24, q: str = "", limit: int = 200) -> dict[str, Any]:
        """Hosts heard from in the window whether or not they alerted, the
        collectors that relayed them, and each expected source's status
        (reporting, quiet, stale or silent)."""
        params: dict[str, Any] = {"hours": hours, "limit": limit}
        if q:
            params["q"] = q
        return cast("dict[str, Any]", await self._get("/api/v1/hosts/inventory", params))

    async def add_expected(
        self, kind: str, name: str, *, stale_after_minutes: int = 60, note: str = ""
    ) -> dict[str, Any]:
        """Register a host or collector (``kind``) that should keep reporting."""
        body = {
            "kind": kind,
            "name": name,
            "stale_after_minutes": stale_after_minutes,
            "note": note,
        }
        return cast("dict[str, Any]", await self._post("/api/v1/hosts/expected", body))

    async def remove_expected(self, expected_id: str) -> None:
        """Stop expecting a host or collector."""
        await self._delete(f"/api/v1/hosts/expected/{quote(expected_id, safe='')}")


class PlaybooksClient(_ResourceClient):
    async def list(self, page: int = 1, page_size: int = 20) -> Page[Playbook]:
        return await self._get(
            "/api/v1/playbooks", {"page": page, "page_size": page_size}, Page[Playbook]
        )

    async def get(self, playbook_id: str) -> Playbook:
        return await self._get(f"/api/v1/playbooks/{playbook_id}", model=Playbook)

    async def create(self, **data: Any) -> Playbook:
        return await self._post("/api/v1/playbooks", data, Playbook)

    # PUT, not PATCH: `playbooks.py` declares `@router.put("/{playbook_id}")`
    # and no patch route, so the previous verb returned 405.
    async def update(self, playbook_id: str, **data: Any) -> Playbook:
        return await self._put(f"/api/v1/playbooks/{playbook_id}", data, Playbook)

    async def delete(self, playbook_id: str) -> None:
        return await self._delete(f"/api/v1/playbooks/{playbook_id}")

    async def run(
        self,
        playbook_id: str,
        trigger_data: dict[str, Any] | None = None,
    ) -> PlaybookRun:
        return await self._post(
            f"/api/v1/playbooks/{playbook_id}/run",
            {"trigger_data": trigger_data or {}},
            PlaybookRun,
        )

    async def get_run(self, run_id: str) -> PlaybookRun:
        return await self._get(f"/api/v1/playbooks/runs/{run_id}", model=PlaybookRun)


class ApiKeysClient(_ResourceClient):
    async def list(self) -> Page[ApiKey]:
        return await self._get("/api/v1/api-keys", model=Page[ApiKey])

    async def create(self, req: ApiKeyCreateRequest) -> ApiKeyCreateResponse:
        return await self._post(
            "/api/v1/api-keys",
            req.model_dump(exclude_none=True),
            ApiKeyCreateResponse,
        )

    async def revoke(self, key_id: str) -> None:
        return await self._delete(f"/api/v1/api-keys/{key_id}")


# ─── Main client ─────────────────────────────────────────────────────────────


class AiSOCClient:
    """Async Python client for the AiSOC REST API.

    Must be used as an async context manager::

        async with AiSOCClient(base_url="...", token="...") as client:
            alerts = await client.alerts.list()

    Or manage the lifecycle manually::

        client = AiSOCClient(base_url="...", token="...")
        await client.__aenter__()
        try:
            ...
        finally:
            await client.__aexit__(None, None, None)
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 30.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout
        self._extra_headers = headers or {}
        self._http: httpx.AsyncClient | None = None

        # Placeholders — initialised in __aenter__
        self.alerts: AlertsClient
        self.cases: CasesClient
        self.detections: DetectionsClient
        self.connectors: ConnectorsClient
        self.playbooks: PlaybooksClient
        self.api_keys: ApiKeysClient
        self.rule_exceptions: RuleExceptionsClient
        self.expected_activity: ExpectedActivityClient
        self.agentic: AgenticClient
        self.hosts: HostsClient

    async def __aenter__(self) -> AiSOCClient:
        self._http = httpx.AsyncClient(
            base_url=self._base_url,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                **self._extra_headers,
            },
            timeout=self._timeout,
        )
        self.alerts = AlertsClient(self._http)
        self.cases = CasesClient(self._http)
        self.detections = DetectionsClient(self._http)
        self.connectors = ConnectorsClient(self._http)
        self.playbooks = PlaybooksClient(self._http)
        self.api_keys = ApiKeysClient(self._http)
        self.rule_exceptions = RuleExceptionsClient(self._http)
        self.expected_activity = ExpectedActivityClient(self._http)
        self.agentic = AgenticClient(self._http)
        self.hosts = HostsClient(self._http)
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    async def graphql(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a GraphQL query against the /graphql endpoint."""
        if self._http is None:
            raise RuntimeError("Use AiSOCClient as an async context manager")
        r = await self._http.post("/graphql", json={"query": query, "variables": variables})
        if not r.is_success:
            raise AiSOCError(r.status_code, r.text)
        return r.json()  # type: ignore[return-value]
