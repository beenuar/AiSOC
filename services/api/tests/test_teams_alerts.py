"""Which URLs count as a Teams Workflows webhook, and what a card may carry (#2747)."""

from datetime import UTC, datetime
from uuid import UUID

import pytest
from app.services.teams_alerts import alert_card, webhook_host

_POWER = (
    "https://default0000.00.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/"
    "abc/triggers/manual/paths/invoke?api-version=1&sig=x"
)
_LOGIC = "https://prod-00.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sig=x"


@pytest.mark.parametrize("url", [_POWER, _LOGIC, _POWER.replace(":443", "")])
def test_workflows_webhooks_are_accepted(url: str) -> None:
    assert webhook_host(url) is not None


@pytest.mark.parametrize(
    "url",
    [
        _POWER.replace("https://", "http://"),
        "https://example.test/workflows/abc/triggers/manual/paths/invoke?sig=x",
        "https://api.powerplatform.com.attacker.test/workflows/abc",
        "https://user:pass@prod-00.westus.logic.azure.com/workflows/abc",
        "https://prod-00.westus.logic.azure.com:8443/workflows/abc",
        "https://prod-00.westus.logic.azure.com/other/abc",
        "https://hooks.slack.com/services/T/B/x",
        _POWER + " ",
        "https://prod-00.westus.logic.azure.com/workflows/" + "a" * 2100,
    ],
)
def test_anything_else_is_refused(url: str) -> None:
    assert webhook_host(url) is None


def test_a_card_carries_identifiers_and_trims_what_it_shows() -> None:
    message = alert_card(
        alert_id=UUID("11111111-1111-4111-8111-111111111111"),
        severity="critical",
        title="x" * 400 + "\nsecond line",
        tenant_label="Contoso",
        source="fortigate",
        affected_hosts=["a", "b", "c", "d", "e"],
        raised_at=datetime(2026, 12, 30, 12, 0, tzinfo=UTC),
    )
    card = message["attachments"][0]["content"]  # type: ignore[index]
    title = card["body"][1]["text"]
    assert len(title) <= 301 and "\n" not in title
    facts = {f["title"]: f["value"] for f in card["body"][2]["facts"]}
    assert facts["Hosts"] == "a, b, c and 2 more"
    assert facts["Raised"] == "2026-12-30T12:00:00+00:00"
    assert facts["Alert ID"] == "11111111-1111-4111-8111-111111111111"


def test_an_unknown_severity_is_shown_as_info() -> None:
    message = alert_card(
        alert_id=UUID(int=1), severity="bogus", title="t", tenant_label="T", source=None, affected_hosts=None, raised_at=None
    )
    card = message["attachments"][0]["content"]  # type: ignore[index]
    assert card["body"][0]["text"] == "AiSOC INFO alert"
