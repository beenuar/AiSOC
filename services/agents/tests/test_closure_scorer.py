"""Closure scorer: math, contract, band semantics, and what the policy thresholds."""

import math

import pytest

from app.closure.scorer import (
    FEATURES,
    ClosureScore,
    _parse_weights,
    features_from,
    probability_for,
)


def test_probability_matches_logistic_definition():
    weights = {"intercept": -1.0, "grounded": 0.5, "ungrounded": 2.0}
    feats = {"grounded": 0.8, "ungrounded": 0.0, "crit": 1.0, "events": 3.0, "internal": 0.0}
    expected = 1.0 / (1.0 + math.exp(-(-1.0 + 0.5 * 0.8)))
    assert probability_for(weights, feats) == pytest.approx(expected)


def test_unknown_weight_keys_score_zero_contribution():
    # Absent evidence is not negative evidence: a model that learned on a
    # feature the caller does not provide must not be penalised for it.
    w = {"intercept": 0.0, "crit": 5.0}
    assert probability_for(w, {"crit": 0.0}) == pytest.approx(0.5)


def test_probability_is_saturated_but_never_exclusive():
    hi = probability_for({"intercept": 100.0}, {})
    lo = probability_for({"intercept": -100.0}, {})
    assert 0.0 < lo < hi < 1.0


def test_features_from_clamps_recurrence_and_maps_severity():
    f = features_from(groundedness=None, ungrounded=False, severity="CRITICAL", events=999.0, internal=True)
    assert f["grounded"] == 0.0
    assert f["crit"] == 1.0
    assert f["events"] == 50.0
    assert f["internal"] == 1.0
    f2 = features_from(groundedness=0.5, ungrounded=True, severity="low", events=0.0, internal=False)
    assert f2["events"] == 1.0  # an alert row always has at least itself
    assert f2["ungrounded"] == 1.0


def test_parse_weights_accepts_json_string_and_rejects_garbage():
    assert _parse_weights('{"intercept": 1.5}') == {"intercept": 1.5}
    with pytest.raises(ValueError):
        _parse_weights("[1,2,3]")


def test_feature_order_is_the_contract():
    # Renaming one of these changes every fitted model's meaning; it must go
    # through a new model version, which is why it is pinned here.
    assert FEATURES == ("grounded", "ungrounded", "crit", "events", "internal")


def test_score_dataclass_band_fields_are_explicit():
    s = ClosureScore(probability=0.9, version=2, auto_close_threshold=0.95, fast_confirm_floor=0.85)
    assert s.fast_confirm_floor <= s.probability < s.auto_close_threshold


# --- authorization compare semantics: what number does the policy threshold? ---


@pytest.mark.asyncio
async def test_authorize_thresholds_the_scorer_probability_not_the_self_report(monkeypatch):
    from app.closure import authorization as authorization_module
    from app.closure import policy as policy_module

    captured: dict = {}

    class _Decision:
        allowed = True
        reason = "ok"
        source = "test"
        threshold = 0.95

    async def _fake_decide(**kwargs):
        captured.update(kwargs)
        return _Decision()

    monkeypatch.setattr(policy_module, "decide", _fake_decide)
    result = await authorization_module.authorize_auto_closure(
        tenant_ref="tenant-1",
        raw_alert={"title": "x"},
        verdict="benign",
        confidence=0.12,  # the uninformative self-report
        shadow=False,
        ungrounded=False,
        tier="llm",
        default_threshold=0.95,
        closure_probability=0.97,
    )
    assert result.allowed
    assert captured["confidence"] == 0.97
    assert captured["default_threshold"] == 0.95


@pytest.mark.asyncio
async def test_authorize_without_scorer_compares_the_legacy_confidence(monkeypatch):
    from app.closure import authorization as authorization_module
    from app.closure import policy as policy_module

    captured: dict = {}

    class _Decision:
        allowed = False
        reason = "below"
        source = "test"
        threshold = 0.85

    async def _fake_decide(**kwargs):
        captured.update(kwargs)
        return _Decision()

    monkeypatch.setattr(policy_module, "decide", _fake_decide)
    await authorization_module.authorize_auto_closure(
        tenant_ref="tenant-1",
        raw_alert={"title": "x"},
        verdict="benign",
        confidence=0.42,
        shadow=False,
        ungrounded=False,
        tier="llm",
    )
    assert captured["confidence"] == 0.42  # legacy path unchanged, byte for byte
