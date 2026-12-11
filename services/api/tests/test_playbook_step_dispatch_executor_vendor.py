"""A playbook step reaches the executor named for the product, not the connector.

Found on a live AWS deployment: ``deactivate_access_key`` is implemented by
the ``aws`` executor, and the tenant's only AWS integration was an
``aws_cloudtrail`` connector. ``_pick_connector`` expands executor ids through
``vendor_aliases`` and correctly found that connector, and then the step was
dispatched with ``vendor_id="aws_cloudtrail"`` — the connector's type — so
the action service answered ``executor_not_found`` and no AWS verb could run
from a playbook on any tenant. The same held for ``defender``, ``entra`` and
``m365``, whose connectors are also named differently from their executors.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from app.services import actions_client, playbook_step_dispatch
from app.services.agent_tools import vendor_aliases
from app.services.playbook_step_dispatch import dispatch_step

pytestmark = pytest.mark.asyncio


class _Connector:
    def __init__(self, connector_type: str, config: dict | None = None) -> None:
        self.connector_type = connector_type
        self.name = connector_type
        self.auth_config: dict[str, Any] = {}
        self.connector_config = config or {}
        self.allowed_capabilities = None


class _Vault:
    def decrypt_dict(self, blob: dict) -> dict:
        return dict(blob)


def _wire(monkeypatch: pytest.MonkeyPatch, *, implementers: list[str], connector: _Connector) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    async def _vendors(capability: str) -> list[str]:
        return implementers

    async def _dispatch(**kwargs: Any) -> dict[str, Any]:
        sent.append(kwargs)
        return {"result": {"status": "succeeded", "summary": "done", "details": {}}}

    async def _pick_connector(db, *, tenant_id, capability, implementers, pinned):  # noqa: ANN001
        # The real selection: a connector whose type an implementer's alias list names.
        wanted = {t for v in ([pinned] if pinned else implementers) for t in vendor_aliases.connector_types_for(v)}
        return connector if connector.connector_type in wanted else None

    monkeypatch.setattr(actions_client, "vendors_for_capability", _vendors)
    monkeypatch.setattr(actions_client, "dispatch_live_action", _dispatch)
    monkeypatch.setattr(playbook_step_dispatch, "get_vault", _Vault)
    monkeypatch.setattr(playbook_step_dispatch, "_pick_connector", _pick_connector)
    return sent


@pytest.mark.parametrize(
    ("capability", "executor", "connector_type"),
    [
        ("deactivate_access_key", "aws", "aws_cloudtrail"),
        ("deactivate_access_key", "aws", "aws_guardduty"),
        ("isolate_host", "defender", "azure_defender"),
        ("purge_email", "m365", "m365_audit"),
    ],
)
async def test_the_step_is_sent_to_the_executor_that_serves_the_connector(
    monkeypatch: pytest.MonkeyPatch, capability: str, executor: str, connector_type: str
) -> None:
    sent = _wire(monkeypatch, implementers=[executor, "crowdstrike"], connector=_Connector(connector_type))

    report = await dispatch_step(None, tenant_id=uuid.uuid4(), capability=capability, target="t-1", dry_run=False)  # type: ignore[arg-type]

    assert sent, report
    assert sent[0]["vendor_id"] == executor
    assert report.vendor_id == executor


async def test_a_pin_by_executor_id_still_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = _wire(monkeypatch, implementers=["aws"], connector=_Connector("aws_cloudtrail"))

    await dispatch_step(None, tenant_id=uuid.uuid4(), capability="deactivate_access_key", target="k", vendor_id="aws", dry_run=False)  # type: ignore[arg-type]

    assert sent[0]["vendor_id"] == "aws"


async def test_a_vendor_whose_names_agree_is_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = _wire(monkeypatch, implementers=["crowdstrike"], connector=_Connector("crowdstrike"))

    await dispatch_step(None, tenant_id=uuid.uuid4(), capability="isolate_host", target="h", dry_run=False)  # type: ignore[arg-type]

    assert sent[0]["vendor_id"] == "crowdstrike"
