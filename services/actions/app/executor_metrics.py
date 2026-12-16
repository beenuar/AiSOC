"""Executor dispatch counters for `AisocActionExecutorFailureRateHigh`.

That alert divides `aisoc_action_executor_failures_total` by
`aisoc_action_executor_attempts_total` per executor, and until this neither
series existed anywhere, so the one alert meant to say "containment is not
happening" could not fire. Both dispatch paths (the gated `/actions` route
and the live-action dispatcher) count here, labelled by executor class.

A failure is a dispatch that raised or reported failure. A simulated run (no
credentials) is not a failure, and a dispatch the policy blocked or queued
for approval never reached an executor, so it is not an attempt.
"""

from __future__ import annotations

from prometheus_client import Counter

from app.service_metrics import REGISTRY

_ATTEMPTS = Counter(
    "aisoc_action_executor_attempts_total",
    "Executor dispatches, by executor.",
    ["executor"],
    registry=REGISTRY,
)
_FAILURES = Counter(
    "aisoc_action_executor_failures_total",
    "Executor dispatches that raised or reported failure, by executor.",
    ["executor"],
    registry=REGISTRY,
)


def record_dispatch(executor: object, *, failed: bool) -> None:
    name = type(executor).__name__
    _ATTEMPTS.labels(name).inc()
    # Touch the failure child either way so the ratio has a zero numerator
    # to divide rather than an absent one.
    failures = _FAILURES.labels(name)
    if failed:
        failures.inc()
