"""A quiet workstation does not go critical on repeats of one weak detection.

A reviewer forwarded an ordinary Windows 11 workstation's Sysmon events and saw
the host promoted to critical "although nothing malicious has happened". Every
repeat of the same detection added its full points: a low alert is worth 3,
critical starts at 80, and a workstation produces hundreds of process-creation
events an hour. The config has always said points are "capped so a single
noisy detection can't promote on its own"; nothing capped them.

Two rules now hold. Repeats of one low or informational detection on one
entity earn half the points of the hit before, with the count fading on the
same half-life as the score, so a single weak detection adds at most twice its
weight. Medium and above keep full weight: those are already worth an analyst's
time. And an alert's points are aged by its event time when it arrives, so a
backfill of hours-old events does not count as activity happening now.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from app.models.alert import AlertSeverity, RawAlert
from app.services.entity_risk import EntityRiskEngine

from tests.test_entity_risk import _TENANT, _FakeRedis

HOST = "ai-office-01"


def _alert(title: str, severity: AlertSeverity, *, event_time: datetime | None = None) -> RawAlert:
    return RawAlert(
        id=uuid4(),
        tenant_id=_TENANT,
        source="windows_event",
        title=title,
        description="",
        severity=severity,
        hostname=HOST,
        username=None,
        event_time=event_time,
    )


@pytest.fixture
def engine() -> EntityRiskEngine:
    return EntityRiskEngine(_FakeRedis())  # type: ignore[arg-type]


async def _host_score(engine: EntityRiskEngine) -> tuple[float, bool]:
    rec = await engine.get(_TENANT, "host", HOST)
    assert rec is not None
    return rec.score, rec.promoted_at is not None


@pytest.mark.asyncio
async def test_an_hour_of_one_benign_detection_keeps_a_host_below_high(engine: EntityRiskEngine) -> None:
    # Roughly what one workstation's process starts produce in an hour.
    for _ in range(300):
        await engine.observe(_alert("Sysmon process creation", AlertSeverity.LOW))

    score, promoted = await _host_score(engine)
    assert not promoted, f"one weak detection repeated promoted the host (score {score:.0f})"
    assert score < 50, f"one weak detection repeated reached the high band (score {score:.0f})"


@pytest.mark.asyncio
async def test_a_workstations_ordinary_weak_mix_stays_below_high(engine: EntityRiskEngine) -> None:
    noise = [
        ("Sysmon process creation", AlertSeverity.LOW),
        ("Sysmon network connection", AlertSeverity.LOW),
        ("Sysmon file created", AlertSeverity.INFO),
        ("Special privileges assigned to new logon", AlertSeverity.LOW),
        ("Windows logon", AlertSeverity.INFO),
    ]
    for i in range(600):
        title, severity = noise[i % len(noise)]
        await engine.observe(_alert(title, severity))

    score, promoted = await _host_score(engine)
    assert not promoted
    assert score < 50, f"a benign mix of five weak detections reached {score:.0f}"


@pytest.mark.asyncio
async def test_distinct_weak_detections_still_add_up_in_full(engine: EntityRiskEngine) -> None:
    for i in range(10):
        await engine.observe(_alert(f"Weak signal {i}", AlertSeverity.LOW))

    score, _ = await _host_score(engine)
    assert score == pytest.approx(30.0, abs=0.5)


@pytest.mark.asyncio
async def test_a_real_attack_chain_still_promotes_through_the_noise(engine: EntityRiskEngine) -> None:
    for _ in range(300):
        await engine.observe(_alert("Sysmon process creation", AlertSeverity.LOW))
    await engine.observe(_alert("LSASS memory read by an unsigned process", AlertSeverity.CRITICAL))
    await engine.observe(_alert("New service installed", AlertSeverity.HIGH))
    await engine.observe(_alert("Security event log cleared", AlertSeverity.HIGH))

    score, promoted = await _host_score(engine)
    assert promoted, f"a credential-dumping chain did not promote (score {score:.0f})"


@pytest.mark.asyncio
async def test_repeated_strong_detections_keep_full_weight(engine: EntityRiskEngine) -> None:
    for _ in range(3):
        await engine.observe(_alert("Credential dumping", AlertSeverity.CRITICAL))

    score, promoted = await _host_score(engine)
    assert promoted and score >= 119


@pytest.mark.asyncio
async def test_a_backfilled_old_alert_counts_for_its_age(engine: EntityRiskEngine) -> None:
    eight_hours_ago = datetime.now(UTC) - timedelta(hours=8)  # two half-lives
    await engine.observe(_alert("Credential dumping", AlertSeverity.CRITICAL, event_time=eight_hours_ago))

    score, _ = await _host_score(engine)
    assert score == pytest.approx(10.0, abs=0.5), f"an 8-hour-old critical counted as {score:.1f}, not 40 x 0.25"


@pytest.mark.asyncio
async def test_a_future_event_time_counts_as_now(engine: EntityRiskEngine) -> None:
    await engine.observe(_alert("Credential dumping", AlertSeverity.CRITICAL, event_time=datetime.now(UTC) + timedelta(hours=3)))

    score, _ = await _host_score(engine)
    assert score == pytest.approx(40.0, abs=0.5)
