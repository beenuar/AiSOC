"""Preview a *draft* playbook against a chosen past alert (depth 5.6).

The NL drafter produces a schema-valid draft that lands ``enabled: false``;
what was missing was the middle of the spec's sentence — "previews it
against a chosen past alert". ``POST /api/v1/playbooks/{id}/run`` cannot do
it: the playbook must already be stored, and nothing composes a past
alert's fields into the trigger context.

``POST /api/v1/playbooks/preview`` closes that: the draft rides in the
request body (never stored), the alert is fetched from the API service
under the caller's tenant, the trigger context is built by the same
adapter shape the live alert trigger uses, and the engine runs it
``dry_run=True`` synchronously — no step dispatches anything.

Contract pinned here:

* 200 on a valid draft + known alert, with the run inline (no polling),
  the context echoed so a reviewer sees exactly what the playbook read,
  and every step result carrying the engine's dry-run markers.
* The preview context is **identical in shape and values** to what
  ``alert_context()`` builds for the live trigger on the same alert —
  pinned by a field-for-field comparison, because a preview that reads
  different fields than the real trigger is a rehearsal of a different
  play.
* 404 when the API answers 404 (unknown or foreign alert — the API's own
  tenant scoping makes those byte-identical, and this route must not
  become an existence oracle over alert ids).
* 502 when the alert lookup *fails* (network, 5xx), with wording that
  says lookup failure — never an empty preview presented as a result.
* 422 on a draft the schema or model refuses, naming the failure.
* Preview requires the run permission; a viewer is refused 403.
* Route ordering: ``/preview`` is declared before ``/{playbook_id}`` so
  it is not parsed as a playbook id (the draft-from-nl regression).
"""

from __future__ import annotations

import sys
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

_AGENTS_ROOT = Path(__file__).resolve().parents[1]
if str(_AGENTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENTS_ROOT))

from app.api import playbooks as playbooks_api  # noqa: E402
from app.api.playbooks import router as playbooks_router  # noqa: E402
from app.playbook.alert_trigger import (  # noqa: E402
    AlertLookupError,
    alert_context,
    alert_context_from_row,
    fetch_alert_row,
)
from app.security.tenant_scope import TenantPrincipal, require_console_or_service_auth  # noqa: E402

_TEST_TENANT = uuid.UUID("aaaaaaaa-0000-0000-0000-00000000000a")
_ALERT_ID = "bbbbbbbb-0000-0000-0000-00000000000b"


def _client(role: str = "admin") -> TestClient:
    app = FastAPI()
    app.include_router(playbooks_router)
    app.dependency_overrides[require_console_or_service_auth] = lambda: TenantPrincipal(
        tenant_ids=frozenset({_TEST_TENANT}), subject="test", role=role
    )
    return TestClient(app)


def _alert_row() -> dict[str, Any]:
    """The shape ``GET /api/v1/alerts/{id}`` answers, reduced to what the
    adapter reads."""
    return {
        "id": _ALERT_ID,
        "tenant_id": str(_TEST_TENANT),
        "title": "Impossible travel for svc-deploy",
        "severity": "high",
        "status": "open",
        "tags": ["identity", "okta"],
        "affected_hosts": ["WS-FIN-04"],
        "affected_users": ["svc-deploy"],
        "raw_event": {
            "severity": "high",
            "tags": ["identity", "okta"],
            "title": "Impossible travel for svc-deploy",
            "username": "svc-deploy",
            "src_ip": "203.0.113.7",
        },
    }


def _draft() -> dict[str, Any]:
    """A minimal schema-valid draft: one notify step, enabled false."""
    return {
        "id": "draft-preview-test",
        "name": "Preview test draft",
        "description": "Drafted from NL, previewed before approval.",
        "enabled": False,
        "trigger": {"on": "manual", "conditions": {}},
        "steps": [
            {
                "id": "notify-1",
                "type": "notify",
                "name": "Tell the on-call",
                "params": {"channel": "slack", "message": "preview"},
            }
        ],
    }


@pytest.fixture()
def fetch_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake(tenant_id: str, alert_id: str) -> dict[str, Any]:
        assert tenant_id == str(_TEST_TENANT)
        assert alert_id == _ALERT_ID
        return _alert_row()

    monkeypatch.setattr(playbooks_api, "fetch_alert_row", _fake)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_preview_runs_the_draft_dry_against_the_alert(fetch_ok: None) -> None:
    resp = _client().post(
        "/api/v1/playbooks/preview",
        json={"playbook": _draft(), "alert_id": _ALERT_ID},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()

    run = body["run"]
    assert run["status"] == "completed"
    assert run["dry_run"] is True
    assert len(run["step_results"]) == 1
    step = run["step_results"][0]
    assert step["status"] == "success"
    # The engine's dry-run marker: graded, not dispatched.
    assert step["result"].get("dry_run") is True
    assert step["result"].get("executed") is not True

    # The reviewer sees exactly what the playbook read.
    ctx = body["context"]
    assert ctx["alert_id"] == _ALERT_ID
    assert ctx["severity"] == "high"
    assert ctx["tags"] == ["identity", "okta"]
    assert ctx["username"] == "svc-deploy"
    assert ctx["tenant_id"] == str(_TEST_TENANT)

    # Nothing was stored: the draft is not in the tenant's playbook list.
    listed = _client().get("/api/v1/playbooks").json()
    assert all(p["id"] != "draft-preview-test" for p in listed)


def test_preview_context_matches_the_live_trigger_shape() -> None:
    """Field-for-field: the preview rehearses the same play the trigger runs.

    ``alert_context()`` reads a fusion state; the adapter reads the API's
    alert row. For the same underlying alert they must produce the same
    context, or a draft that previews green fires differently live.
    """

    row = _alert_row()

    class _State:
        tenant_id = str(_TEST_TENANT)
        incident_id = _ALERT_ID
        severity = "high"
        verdict = None
        confidence = None
        raw_alert = row["raw_event"]

    live = alert_context(_State())

    # Exact parity on the information both sides share: strip the rollups
    # only the API row knows.
    bare = {k: v for k, v in row.items() if k not in ("affected_hosts", "affected_users")}
    assert alert_context_from_row(bare, tenant_id=str(_TEST_TENANT)) == live

    # The rollups fill gaps the raw event left — and never override it. The
    # raw event names ``username``; only ``hostname`` was missing.
    enriched = alert_context_from_row(row, tenant_id=str(_TEST_TENANT))
    assert enriched == {**live, "hostname": "WS-FIN-04"}
    assert enriched["username"] == "svc-deploy"


# ---------------------------------------------------------------------------
# Honest failure paths
# ---------------------------------------------------------------------------


def test_unknown_alert_is_404(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _missing(tenant_id: str, alert_id: str) -> dict[str, Any]:
        raise AlertLookupError(status_code=404, detail="Alert not found")

    monkeypatch.setattr(playbooks_api, "fetch_alert_row", _missing)
    resp = _client().post(
        "/api/v1/playbooks/preview",
        json={"playbook": _draft(), "alert_id": _ALERT_ID},
    )
    assert resp.status_code == 404


def test_lookup_failure_is_502_and_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _down(tenant_id: str, alert_id: str) -> dict[str, Any]:
        raise AlertLookupError(
            status_code=502,
            detail="Could not reach the API service (ConnectError). This is a lookup failure, not an absence of evidence.",
        )

    monkeypatch.setattr(playbooks_api, "fetch_alert_row", _down)
    resp = _client().post(
        "/api/v1/playbooks/preview",
        json={"playbook": _draft(), "alert_id": _ALERT_ID},
    )
    assert resp.status_code == 502
    assert "lookup failure" in resp.json()["detail"]


def test_invalid_draft_is_422_naming_the_failure(fetch_ok: None) -> None:
    bad = _draft()
    bad["steps"] = []  # schema requires at least one step
    resp = _client().post(
        "/api/v1/playbooks/preview",
        json={"playbook": bad, "alert_id": _ALERT_ID},
    )
    assert resp.status_code == 422
    assert "step" in resp.text.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("hostile", ["../admin", "http://169.254.169.254/latest", "alerts?x=1", ""])
async def test_a_path_shaped_alert_id_dies_at_the_boundary(hostile: str) -> None:
    """``alert_id`` lands in a URL path, so it is validated as the UUID it
    must be before any request exists — a ``../`` or an absolute URL must
    be refused here, indistinguishable from an unknown alert, not
    normalised somewhere downstream (py/partial-ssrf)."""

    with pytest.raises(AlertLookupError) as err:
        await fetch_alert_row(str(_TEST_TENANT), hostile)
    assert err.value.status_code == 404


def test_viewer_is_refused(fetch_ok: None) -> None:
    resp = _client(role="viewer").post(
        "/api/v1/playbooks/preview",
        json={"playbook": _draft(), "alert_id": _ALERT_ID},
    )
    assert resp.status_code == 403


def test_preview_is_not_parsed_as_a_playbook_id(fetch_ok: None) -> None:
    """Route-ordering regression: a 404 'Playbook not found' here means the
    literal ``preview`` fell through to ``/{playbook_id}``."""

    resp = _client().post(
        "/api/v1/playbooks/preview",
        json={"playbook": _draft(), "alert_id": _ALERT_ID},
    )
    assert resp.status_code != 404
