"""The ML ranker trains on each label's own alert, per tenant, in bounded memory.

Three defects in ``MLScorer``, each driven here through the real class:

* the ranker trained on ``features[i % len(features)]``, a vector at a
  matching *index*, not the one the labelled alert was scored with;
* one set of buffers and models served every tenant on the replica;
* the feature buffer grew by one vector per alert, forever.
"""

from __future__ import annotations

import uuid

import pytest
from app.models.alert import AlertSeverity, AnalystFeedback, FusedAlert, FusionDecision, RawAlert
from app.services import ml_scorer as ml
from app.services.ml_scorer import MLScorer

pytestmark = pytest.mark.asyncio

TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")


def _fused(tenant: uuid.UUID, severity: AlertSeverity = AlertSeverity.HIGH) -> FusedAlert:
    alert = RawAlert(tenant_id=tenant, source="test", title="t", severity=severity, src_ip="10.0.0.1")
    return FusedAlert(id=alert.id, tenant_id=tenant, alert=alert, fusion_decision=FusionDecision.NEW_INCIDENT)


def _feedback(fused: FusedAlert, *, tp: bool) -> AnalystFeedback:
    return AnalystFeedback(
        alert_id=fused.id, tenant_id=fused.tenant_id, analyst_id="a", is_true_positive=tp, assigned_priority=1 if tp else 5
    )


async def test_feedback_trains_on_its_own_alerts_features(monkeypatch) -> None:
    scorer = MLScorer()
    critical = await scorer.score(_fused(TENANT_A, AlertSeverity.CRITICAL))
    for _ in range(5):
        await scorer.score(_fused(TENANT_A, AlertSeverity.LOW))
    outcome = await scorer.record_feedback(_feedback(critical, tp=True))
    assert outcome == {"paired": True}
    [(features, label)] = list(scorer._tenants[str(TENANT_A)].labelled)
    assert features == ml._featurize(critical.alert)
    assert label["is_true_positive"] is True


async def test_feedback_for_an_unknown_alert_is_counted_not_trained(monkeypatch) -> None:
    scorer = MLScorer()
    stranger = _fused(TENANT_A)
    outcome = await scorer.record_feedback(_feedback(stranger, tp=True))
    assert outcome == {"paired": False}
    status = scorer.status(TENANT_A)
    assert status["feedback_unpaired"] == 1 and status["feedback_buffer_size"] == 0


async def test_tenants_do_not_share_buffers_or_models(monkeypatch) -> None:
    scorer = MLScorer()
    for _ in range(ml._MIN_SAMPLES_FOR_TRAINING):
        await scorer.score(_fused(TENANT_A))
    result = await scorer.retrain(TENANT_A)
    assert result["isolation_forest"]["status"] == "trained"
    assert scorer.status(TENANT_A)["isolation_forest_trained"] is True
    assert scorer.status(TENANT_B)["isolation_forest_trained"] is False
    assert scorer.status(TENANT_B)["feature_buffer_size"] == 0
    # A tenant whose model is untrained still scores, from the heuristics.
    fused_b = await scorer.score(_fused(TENANT_B))
    assert fused_b.anomaly_score is not None


async def test_buffers_are_bounded(monkeypatch) -> None:
    monkeypatch.setattr(ml, "_MAX_REMEMBERED_ALERTS", 5)
    scorer = MLScorer()
    models = scorer._models(TENANT_A)
    for i in range(20):
        models.remember(str(i), [float(i)])
    assert len(models.by_alert) == 5
    assert list(models.by_alert) == [str(i) for i in range(15, 20)]
    assert models.features.maxlen == ml._MAX_FEATURE_SAMPLES


async def test_ranker_trains_from_paired_labels(monkeypatch) -> None:
    pytest.importorskip("lightgbm")
    monkeypatch.setattr(ml, "_MIN_FEEDBACK_FOR_RANKER", 6)
    scorer = MLScorer()
    for i in range(6):
        fused = await scorer.score(_fused(TENANT_A, AlertSeverity.CRITICAL if i % 2 else AlertSeverity.LOW))
        await scorer.record_feedback(_feedback(fused, tp=bool(i % 2)))
    result = await scorer.retrain(TENANT_A)
    assert result["lgbm_ranker"]["status"] == "trained"
    assert result["feedback_samples"] == 6


def test_the_body_the_api_sends_is_one_fusion_accepts() -> None:
    # Mirrors services/api/app/services/fusion_ranker_feedback.py's body.
    body = {
        "alert_id": str(uuid.uuid4()),
        "tenant_id": str(TENANT_A),
        "analyst_id": "analyst-1",
        "is_true_positive": True,
        "assigned_priority": 1,
    }
    parsed = AnalystFeedback.model_validate(body)
    assert parsed.is_true_positive is True and parsed.assigned_priority == 1
