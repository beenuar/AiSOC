"""An approval decides with the tenant's credentials, or does not run at all.

The live path (real database, vault and connector row) is
``test_forensics_live.py``. These pin the two refusals: a credential that will
not decrypt, and a registry that cannot say who performs the verb, both stop
the action before anything is submitted, because running it without
credentials would record a simulation as the outcome of an approval.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from app.api.v1.deps import CurrentUser
from app.api.v1.endpoints import approvals as endpoint
from app.services.action_credentials import CredentialsUnavailable
from app.services.actions_client import ActionsServiceError

pytestmark = pytest.mark.asyncio
TENANT = uuid.uuid4()


def _row():
    return SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=TENANT,
        run_id=None,
        requested_by="agent",
        title="Collect forensic evidence",
        summary="C2 stage",
        action={"action_type": "capture_forensics", "target": "WS-4471", "parameters": {"stages": ["Persistence"]}},
    )


def _user():
    return CurrentUser(
        user_id=uuid.uuid4(), tenant_id=TENANT, role="soc_lead", email="dana@example.com", resolved_permissions=frozenset({"cases:write"})
    )


@pytest.mark.parametrize(
    "failure",
    [CredentialsUnavailable("credentials for velociraptor could not be decrypted"), ActionsServiceError("registry unreachable")],
)
async def test_unusable_credentials_stop_the_action_before_it_is_submitted(monkeypatch: pytest.MonkeyPatch, failure: Exception):
    submitted: list[dict] = []

    async def _resolve(*_a, **_k):
        raise failure

    async def _submit(**kwargs):
        submitted.append(kwargs)
        return {}

    monkeypatch.setattr(endpoint, "resolve_action_credentials", _resolve)
    monkeypatch.setattr(endpoint, "submit_action", _submit)

    out = await endpoint._dispatch_decision(_row(), _user(), approve=True, db=object())

    assert out["state"] == "failed" and out["stage"] == "credentials"
    assert submitted == []


async def test_a_resolved_integration_is_sent_on_approve_and_named_on_the_row(monkeypatch: pytest.MonkeyPatch):
    decided: list[dict] = []

    async def _resolve(*_a, **kwargs):
        assert kwargs["capability"] == "capture_forensics"
        return {"vendor_id": "velociraptor", "auth_config": {"client_private_key": "k"}}

    async def _submit(**kwargs):
        return {}

    async def _decide(**kwargs):
        decided.append(kwargs)
        return {"status": "running"}

    monkeypatch.setattr(endpoint, "resolve_action_credentials", _resolve)
    monkeypatch.setattr(endpoint, "submit_action", _submit)
    monkeypatch.setattr(endpoint, "decide_action", _decide)

    out = await endpoint._dispatch_decision(_row(), _user(), approve=True, db=object())

    assert decided[0]["credentials"]["vendor_id"] == "velociraptor"
    assert out == {
        "state": "executed",
        "action_id": out["action_id"],
        "action_status": "running",
        "blast_radius": None,
        "vendor_id": "velociraptor",
    }
    assert "auth_config" not in str(out)
