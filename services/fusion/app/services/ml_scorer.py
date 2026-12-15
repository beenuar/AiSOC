"""
ML-based anomaly and priority scoring for alerts.

Anomaly score  — Isolation Forest trained on alert feature vectors.
                 Outputs 0.0 (normal) → 1.0 (highly anomalous).

Priority score — LightGBM ranker trained on analyst feedback signals
                 (true-positive labels + assigned priority).
                 Outputs 0.0 → 1.0 (higher = more urgent).

Both models are held in memory and retrained on demand when enough
feedback accumulates. They fall back to heuristics if not yet trained.

AiSOC — open-source AI Security Operations Center (AGPL-3.0)
"""

from __future__ import annotations

import asyncio
import math
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import structlog

from app.models.alert import AnalystFeedback, FusedAlert, RawAlert

logger = structlog.get_logger()

# ─────────────────────────────────────────────────────────────────────────────
# Feature engineering helpers
# ─────────────────────────────────────────────────────────────────────────────

_SEVERITY_MAP = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _featurize(alert: RawAlert) -> list[float]:
    """Convert a RawAlert to a fixed-length numeric feature vector."""
    sev = _SEVERITY_MAP.get(alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity), 2)
    has_src_ip = 1.0 if alert.src_ip else 0.0
    has_dst_ip = 1.0 if alert.dst_ip else 0.0
    has_hostname = 1.0 if alert.hostname else 0.0
    has_username = 1.0 if alert.username else 0.0
    has_file_hash = 1.0 if alert.file_hash else 0.0
    has_domain = 1.0 if alert.domain else 0.0
    has_url = 1.0 if alert.url else 0.0
    num_tactics = float(len(alert.mitre_tactics))
    num_techniques = float(len(alert.mitre_techniques))
    num_tags = float(len(alert.tags))
    risk_score = float(alert.risk_score) if alert.risk_score else 0.0
    hour_of_day = float(alert.created_at.hour) if alert.created_at else 12.0
    return [
        float(sev),
        has_src_ip,
        has_dst_ip,
        has_hostname,
        has_username,
        has_file_hash,
        has_domain,
        has_url,
        num_tactics,
        num_techniques,
        num_tags,
        risk_score,
        hour_of_day,
    ]


# ─────────────────────────────────────────────────────────────────────────────
# Heuristic fallbacks (used when ML models aren't trained yet)
# ─────────────────────────────────────────────────────────────────────────────


def _heuristic_anomaly(alert: RawAlert) -> float:
    """Simple heuristic anomaly score: more IOC fields = potentially more anomalous."""
    score = 0.0
    if alert.file_hash:
        score += 0.3
    if alert.src_ip and alert.dst_ip:
        score += 0.2
    if len(alert.mitre_techniques) > 2:
        score += min(0.3, len(alert.mitre_techniques) * 0.05)
    sev = _SEVERITY_MAP.get(alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity), 2)
    score += sev * 0.05
    return min(score, 1.0)


def _heuristic_priority(alert: RawAlert) -> float:
    """Simple heuristic priority score based on severity and IOC density."""
    sev = _SEVERITY_MAP.get(alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity), 2)
    base = sev / 4.0
    ioc_bonus = sum(
        [
            0.1 if alert.src_ip else 0.0,
            0.05 if alert.hostname else 0.0,
            0.05 if alert.username else 0.0,
            0.1 if alert.file_hash else 0.0,
            0.05 if alert.mitre_techniques else 0.0,
        ]
    )
    return min(base + ioc_bonus, 1.0)


# ─────────────────────────────────────────────────────────────────────────────
# MLScorer class
# ─────────────────────────────────────────────────────────────────────────────

_MIN_SAMPLES_FOR_TRAINING = 50
_MIN_FEEDBACK_FOR_RANKER = 30

#: Per-tenant ceilings. The buffers used to be unbounded lists that grew by
#: one vector per alert for the life of the process.
_MAX_FEATURE_SAMPLES = 10_000
_MAX_REMEMBERED_ALERTS = 50_000
_MAX_FEEDBACK = 5_000


@dataclass
class _TenantModels:
    """One tenant's models and the data they are trained on.

    Per tenant because one tenant's alert mix must not move another
    tenant's anomaly or priority scores: the buffers used to be shared by
    every tenant on the replica, so a busy tenant decided what "normal" was
    for a quiet one, and one tenant's analysts ranked everyone's queue.
    """

    iso_forest: Any = None
    ranker: Any = None
    features: deque[list[float]] = field(default_factory=lambda: deque(maxlen=_MAX_FEATURE_SAMPLES))
    #: alert id -> the feature vector that alert was scored with, so a
    #: feedback label trains on *its own* alert's features.
    by_alert: OrderedDict[str, list[float]] = field(default_factory=OrderedDict)
    #: (features, feedback) pairs. Feedback for an alert this replica never
    #: scored (or has forgotten) is counted in ``unpaired`` and not trained on.
    labelled: deque[tuple[list[float], dict[str, Any]]] = field(default_factory=lambda: deque(maxlen=_MAX_FEEDBACK))
    unpaired: int = 0
    scored_since_train: int = 0
    labelled_since_train: int = 0

    def remember(self, alert_id: str, features: list[float]) -> None:
        self.features.append(features)
        self.by_alert[alert_id] = features
        self.by_alert.move_to_end(alert_id)
        while len(self.by_alert) > _MAX_REMEMBERED_ALERTS:
            self.by_alert.popitem(last=False)
        self.scored_since_train += 1


class MLScorer:
    """
    Wraps scikit-learn Isolation Forest + LightGBM LambdaRank for alert scoring.

    Models are trained lazily, per tenant, once enough data accumulates. Until
    then heuristic fallbacks are used so the service is always available.
    Models live in process memory: a restart, or a second replica, starts from
    the heuristics until that tenant's thresholds are reached again.
    """

    def __init__(self) -> None:
        self._tenants: dict[str, _TenantModels] = {}
        self._lock = asyncio.Lock()
        self._background: set[asyncio.Task[None]] = set()

    def _models(self, tenant_id: Any) -> _TenantModels:
        key = str(tenant_id)
        models = self._tenants.get(key)
        if models is None:
            models = self._tenants[key] = _TenantModels()
        return models

    # ─── Public API ──────────────────────────────────────────────────────────

    async def score(self, fused_alert: FusedAlert) -> FusedAlert:
        """Compute and attach anomaly_score and priority_score to the fused alert."""
        alert = fused_alert.alert
        features = _featurize(alert)
        async with self._lock:
            models = self._models(fused_alert.tenant_id)
            models.remember(str(fused_alert.id), features)
            iso, ranker = models.iso_forest, models.ranker

        loop = asyncio.get_event_loop()
        if iso is not None:
            anomaly_score = await loop.run_in_executor(None, self._predict_anomaly, iso, features)
        else:
            anomaly_score = _heuristic_anomaly(alert)

        if ranker is not None:
            priority_score = await loop.run_in_executor(None, self._predict_priority, ranker, features)
        else:
            priority_score = _heuristic_priority(alert)

        fused_alert.anomaly_score = round(anomaly_score, 4)
        fused_alert.priority_score = round(priority_score, 4)

        logger.debug(
            "ML scores computed",
            alert_id=str(fused_alert.id),
            anomaly_score=fused_alert.anomaly_score,
            priority_score=fused_alert.priority_score,
            iso_trained=iso is not None,
            lgbm_trained=ranker is not None,
        )
        # Training is triggered by feedback and the explicit retrain route,
        # as before, not by scoring: the anomaly score feeds confidence, and
        # starting to train on traffic alone would move every tenant's
        # confidences without anyone having asked for it.
        return fused_alert

    async def record_feedback(self, feedback: AnalystFeedback) -> dict[str, Any]:
        """Pair analyst feedback with the features its own alert was scored with.

        The ranker used to train on ``features[i % len(features)]``: whichever
        vector happened to sit at that index, not the one belonging to the
        alert the analyst labelled, so it learned noise. A label with no
        remembered features is counted and not trained on.
        """
        tenant = str(feedback.tenant_id)
        async with self._lock:
            models = self._models(tenant)
            features = models.by_alert.get(str(feedback.alert_id))
            if features is None:
                models.unpaired += 1
                paired = False
            else:
                models.labelled.append((list(features), feedback.model_dump(mode="json")))
                models.labelled_since_train += 1
                paired = True
        await self._maybe_retrain(tenant)
        return {"paired": paired}

    async def retrain(self, tenant_id: Any) -> dict[str, Any]:
        """Force a re-training of one tenant's models. Returns training summary."""
        tenant = str(tenant_id)
        async with self._lock:
            models = self._models(tenant)
            features = list(models.features)
            labelled = list(models.labelled)
        loop = asyncio.get_event_loop()
        iso_result, iso = await loop.run_in_executor(None, self._train_isolation_forest, features)
        lgbm_result, ranker = await loop.run_in_executor(None, self._train_lgbm_ranker, labelled)
        async with self._lock:
            models = self._models(tenant)
            if iso is not None:
                models.iso_forest = iso
                models.scored_since_train = 0
            if ranker is not None:
                models.ranker = ranker
                models.labelled_since_train = 0
        return {
            "isolation_forest": iso_result,
            "lgbm_ranker": lgbm_result,
            "feature_samples": len(features),
            "feedback_samples": len(labelled),
            "retrained_at": datetime.utcnow().isoformat(),
        }

    def status(self, tenant_id: Any) -> dict[str, Any]:
        """Return one tenant's model status."""
        models = self._tenants.get(str(tenant_id)) or _TenantModels()
        return {
            "isolation_forest_trained": models.iso_forest is not None,
            "lgbm_ranker_trained": models.ranker is not None,
            "feature_buffer_size": len(models.features),
            "feedback_buffer_size": len(models.labelled),
            "feedback_unpaired": models.unpaired,
            "min_samples_for_iso": _MIN_SAMPLES_FOR_TRAINING,
            "min_feedback_for_lgbm": _MIN_FEEDBACK_FOR_RANKER,
            "persistence": "process memory; resets on restart and differs per replica",
        }

    # ─── Private: predictions ────────────────────────────────────────────────

    @staticmethod
    def _predict_anomaly(model: Any, features: list[float]) -> float:
        """Run IsolationForest prediction synchronously."""
        if model is None:
            return 0.0
        try:
            import numpy as np

            X = np.array(features).reshape(1, -1)
            # decision_function: negative = anomaly, normalize to [0,1]
            raw = model.decision_function(X)[0]
            # Map decision score: lower = more anomalous
            # Typical range is -0.5 to +0.5; map to 0→1 (inverted)
            score = 1.0 / (1.0 + math.exp(5 * raw))  # sigmoid inversion
            return float(score)
        except Exception as exc:
            logger.warning("IsolationForest predict error", error=str(exc))
            return 0.0

    @staticmethod
    def _predict_priority(model: Any, features: list[float]) -> float:
        """Run LightGBM ranker prediction synchronously."""
        if model is None:
            return 0.0
        try:
            import numpy as np

            X = np.array(features).reshape(1, -1)
            raw = model.predict(X)[0]
            # Normalize to [0,1] via sigmoid
            score = 1.0 / (1.0 + math.exp(-raw))
            return float(score)
        except Exception as exc:
            logger.warning("LightGBM predict error", error=str(exc))
            return 0.0

    # ─── Private: training ───────────────────────────────────────────────────

    @staticmethod
    def _train_isolation_forest(features: list[list[float]]) -> tuple[dict[str, Any], Any]:
        """Train Isolation Forest on one tenant's feature vectors."""
        if len(features) < _MIN_SAMPLES_FOR_TRAINING:
            return {"status": "skipped", "reason": f"need {_MIN_SAMPLES_FOR_TRAINING} samples, have {len(features)}"}, None
        try:
            import numpy as np
            from sklearn.ensemble import IsolationForest

            X = np.array(features)
            model = IsolationForest(
                n_estimators=200,
                contamination=0.1,
                random_state=42,
                n_jobs=-1,
            )
            model.fit(X)
            logger.info("IsolationForest retrained", samples=len(features))
            return {"status": "trained", "samples": len(features)}, model
        except Exception as exc:
            logger.error("IsolationForest training failed", error=str(exc))
            return {"status": "error", "error": str(exc)}, None

    @staticmethod
    def _train_lgbm_ranker(labelled: list[tuple[list[float], dict[str, Any]]]) -> tuple[dict[str, Any], Any]:
        """Train the LightGBM ranker on (own-alert features, analyst label) pairs."""
        if len(labelled) < _MIN_FEEDBACK_FOR_RANKER:
            return {"status": "skipped", "reason": f"need {_MIN_FEEDBACK_FOR_RANKER} paired feedback items, have {len(labelled)}"}, None
        try:
            import lightgbm as lgb
            import numpy as np

            X_rows = []
            y_rows = []
            for features, fb in labelled:
                is_tp = 1.0 if fb.get("is_true_positive", False) else 0.0
                # assigned_priority 1 (critical) → 5 (low) — invert to relevance 4 → 0
                priority_rel = max(0, 5 - int(fb.get("assigned_priority", 3)))
                X_rows.append(features)
                y_rows.append(int(is_tp * 2 + priority_rel))

            X = np.array(X_rows)
            y = np.array(y_rows, dtype=int)
            model = lgb.LGBMRanker(
                objective="lambdarank",
                metric="ndcg",
                n_estimators=200,
                learning_rate=0.05,
                num_leaves=31,
                random_state=42,
                verbose=-1,
            )
            model.fit(X, y, group=[len(y_rows)])
            logger.info("LightGBM ranker retrained", feedback_samples=len(labelled))
            return {"status": "trained", "feedback_samples": len(labelled)}, model
        except Exception as exc:
            logger.error("LightGBM training failed", error=str(exc))
            return {"status": "error", "error": str(exc)}, None

    # ─── Private: auto-retrain ────────────────────────────────────────────────

    async def _maybe_retrain(self, tenant: str) -> None:
        """Retrain one tenant in the background when its thresholds are met."""
        async with self._lock:
            models = self._models(tenant)
            n_features = len(models.features)
            n_labelled = len(models.labelled)
            do_iso = (models.iso_forest is None and n_features >= _MIN_SAMPLES_FOR_TRAINING) or (
                models.iso_forest is not None and models.scored_since_train >= 500
            )
            do_lgbm = (models.ranker is None and n_labelled >= _MIN_FEEDBACK_FOR_RANKER) or (
                models.ranker is not None and models.labelled_since_train >= 100
            )
            if do_iso:
                models.scored_since_train = 0
            if do_lgbm:
                models.labelled_since_train = 0
        if do_iso or do_lgbm:
            task = asyncio.create_task(self._retrain_background(tenant, do_iso, do_lgbm))
            self._background.add(task)
            task.add_done_callback(self._background.discard)

    async def _retrain_background(self, tenant: str, do_iso: bool, do_lgbm: bool) -> None:
        """Background task: run training without blocking the pipeline."""
        async with self._lock:
            models = self._models(tenant)
            features = list(models.features)
            labelled = list(models.labelled)
        loop = asyncio.get_event_loop()
        iso = ranker = None
        if do_iso:
            _, iso = await loop.run_in_executor(None, self._train_isolation_forest, features)
        if do_lgbm:
            _, ranker = await loop.run_in_executor(None, self._train_lgbm_ranker, labelled)
        async with self._lock:
            models = self._models(tenant)
            if iso is not None:
                models.iso_forest = iso
            if ranker is not None:
                models.ranker = ranker
