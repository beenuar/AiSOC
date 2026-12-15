"""Informational vendor findings no longer flood the triage queue.

``should_promote`` returned True for any OCSF Findings event before it looked
at severity, so a vendor's own Informational findings (EDR telemetry notes,
CSPM pass/fail checks, low-signal vulnerability rows) all became alerts.
"""

from __future__ import annotations

import pytest
from app.services import promoter
from app.services.promoter import promote_normalized_event, should_promote

TENANT = "11111111-1111-1111-1111-111111111111"


def _finding(severity_id: int | None, connector_type: str = "crowdstrike_falcon") -> dict:
    ocsf: dict = {"class_uid": 2004, "message": "vendor finding", "device": {"name": "HOST-1"}}
    if severity_id is not None:
        ocsf["severity_id"] = severity_id
    return {"tenant_id": TENANT, "connector_type": connector_type, "ocsf_event": ocsf}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AISOC_FINDINGS_MIN_SEVERITY_ID", raising=False)
    monkeypatch.delenv("AISOC_FINDINGS_MIN_SEVERITY_BY_CONNECTOR", raising=False)
    promoter._sampler.reset()


def test_informational_finding_is_not_promoted() -> None:
    assert promote_normalized_event(_finding(1)) is None


def test_low_finding_is_promoted() -> None:
    alert = promote_normalized_event(_finding(2))
    assert alert is not None


@pytest.mark.parametrize("severity_id", [None, 0])
def test_unscored_finding_is_still_promoted(severity_id: int | None) -> None:
    # A vendor alert with no severity cannot be judged below a floor.
    assert promote_normalized_event(_finding(severity_id)) is not None


def test_floor_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_FINDINGS_MIN_SEVERITY_ID", "4")
    assert promote_normalized_event(_finding(3)) is None
    assert promote_normalized_event(_finding(4)) is not None


def test_floor_can_be_set_per_connector(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_FINDINGS_MIN_SEVERITY_BY_CONNECTOR", "qualys=4, crowdstrike_falcon=1")
    assert promote_normalized_event(_finding(3, "qualys")) is None
    assert promote_normalized_event(_finding(1, "crowdstrike_falcon")) is not None
    assert promote_normalized_event(_finding(1, "sentinelone")) is None


@pytest.mark.parametrize("raw", ["", "seven", "-1", "9"])
def test_bad_floor_values_fall_back_to_low(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("AISOC_FINDINGS_MIN_SEVERITY_ID", raw)
    assert not should_promote({"class_uid": 2001, "severity_id": 1})
    assert should_promote({"class_uid": 2001, "severity_id": 2})


def test_non_findings_policy_is_unchanged() -> None:
    assert should_promote({"class_uid": 3002, "severity_id": 4})
    assert not should_promote({"class_uid": 3002, "severity_id": 3})


def test_a_dropped_finding_names_the_floor_and_the_knob() -> None:
    reason = promoter._not_promoted_reason(2004, 1, "crowdstrike_falcon")
    assert "Findings floor of 2" in reason
    assert "AISOC_FINDINGS_MIN_SEVERITY_ID" in reason
