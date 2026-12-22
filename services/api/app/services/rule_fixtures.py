"""Fixtures a tenant-authored rule must pass to be active, and to change.

Two rules, enforced at every door that can switch a custom rule on or
rewrite one (the rules API, the console's compatibility routes, bulk toggle,
proposal promotion):

* **No fixtures, not active.** A custom rule may only be ``active`` with at
  least one stored true-positive fixture (an event it must fire on) and one
  benign fixture (an event it must stay silent on), and with its body passing
  all of them. A rule nobody has shown to fire is a rule nobody knows works,
  and a rule nobody has shown to stay quiet is how a queue fills with noise.
* **No breaking changes.** A change to the body or language of a rule that
  has fixtures is evaluated against all of them first. A body that stops
  firing on a stored positive, or starts firing on a stored negative, is
  refused with the per-fixture outcome. Changing what a rule is meant to
  catch is done by changing its fixtures, deliberately, not by editing the
  body and finding out from the queue.

Built-in rules are exempt: their body comes from the compiled corpus and
cannot be edited here, and its tests live with it. Rules that are not
active and have no fixtures can be edited freely, which is what drafting is.

The evaluation is :func:`app.services.detection_eval.evaluate_candidate_rule`,
the real engine the rule runs under.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection_rule import DetectionRule, DetectionRuleFixture
from app.services.detection_eval import evaluate_candidate_rule

ACTIVE = "active"

#: A fixture is one event; anything near this size is a log dump, not a case.
MAX_FIXTURE_BYTES = 64_000
MAX_FIXTURES_PER_RULE = 50


class FixtureIn(BaseModel):
    """One fixture as a caller supplies it."""

    model_config = {"extra": "forbid"}

    kind: Literal["positive", "negative"]
    event: dict[str, Any]
    label: str = Field(default="", max_length=200)


@dataclass
class FixtureGateRefusal(Exception):
    """Why a change was refused, with the evaluation behind it."""

    reason: str
    evaluation: dict[str, Any] | None = None
    positives: int = 0
    negatives: int = 0

    def detail(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "positive_fixtures": self.positives,
            "negative_fixtures": self.negatives,
            "evaluation": self.evaluation,
        }


@dataclass
class FixtureSet:
    positive: list[dict[str, Any]] = field(default_factory=list)
    negative: list[dict[str, Any]] = field(default_factory=list)


def is_custom(rule: DetectionRule) -> bool:
    """Tenant-authored: not a built-in or a built-in's tuning row."""
    provenance = rule.provenance if isinstance(rule.provenance, dict) else {}
    return not rule.is_builtin and not str(provenance.get("source_id") or "").startswith("det-")


async def load(db: AsyncSession, tenant_id: uuid.UUID, rule_id: uuid.UUID) -> FixtureSet:
    rows = (
        (
            await db.execute(
                select(DetectionRuleFixture)
                .where(DetectionRuleFixture.tenant_id == tenant_id, DetectionRuleFixture.rule_id == rule_id)
                .order_by(DetectionRuleFixture.created_at, DetectionRuleFixture.id)
            )
        )
        .scalars()
        .all()
    )
    out = FixtureSet()
    for row in rows:
        (out.positive if row.kind == "positive" else out.negative).append(row.event)
    return out


def evaluate(rule_language: str, rule_body: str, fixtures: FixtureSet) -> dict[str, Any]:
    return evaluate_candidate_rule(
        rule_language=rule_language,
        rule_body=rule_body,
        positive_fixtures=fixtures.positive,
        negative_fixtures=fixtures.negative,
    ).to_dict()


async def check_change(
    db: AsyncSession,
    rule: DetectionRule,
    *,
    status: str | None = None,
    rule_body: str | None = None,
    rule_language: str | None = None,
    fixtures: FixtureSet | None = None,
) -> None:
    """Raise :class:`FixtureGateRefusal` if this change may not be made.

    ``status``, ``rule_body`` and ``rule_language`` are the values after the
    change (``None`` = unchanged). ``fixtures`` overrides the stored set, for
    a caller that is about to store new ones in the same transaction.
    """
    if not is_custom(rule):
        return
    final_status = status if status is not None else rule.status
    final_body = rule_body if rule_body is not None else rule.rule_body
    final_language = rule_language if rule_language is not None else rule.rule_language
    body_changed = final_body != rule.rule_body or final_language != rule.rule_language
    activating = final_status == ACTIVE and rule.status != ACTIVE

    fx = fixtures if fixtures is not None else await load(db, rule.tenant_id, rule.id)
    has_fixtures = bool(fx.positive or fx.negative)
    if not (activating or (final_status == ACTIVE and body_changed) or (has_fixtures and body_changed)):
        return

    if final_status == ACTIVE and (not fx.positive or not fx.negative):
        raise FixtureGateRefusal(
            reason=(
                "a custom rule needs at least one true-positive fixture and one benign fixture before it can be active "
                f"(it has {len(fx.positive)} and {len(fx.negative)})"
            ),
            positives=len(fx.positive),
            negatives=len(fx.negative),
        )

    result = evaluate(final_language, final_body, fx)
    if not result["passed"]:
        failing = [o for o in result["outcomes"] if not o["ok"]]
        what = "this change breaks" if body_changed else "the rule does not pass"
        raise FixtureGateRefusal(
            reason=(
                f"{what} {len(failing)} of the rule's fixtures: "
                + "; ".join(
                    f"{o['kind']} #{o['index']} {'did not fire' if o['expected_fire'] else 'fired'}"
                    + (f" ({o['error']})" if o.get("error") else "")
                    for o in failing[:5]
                )
                + ". Change the fixtures deliberately if the rule's intent has changed."
            ),
            evaluation=result,
            positives=len(fx.positive),
            negatives=len(fx.negative),
        )


def as_set(fixtures: list[FixtureIn], base: FixtureSet | None = None) -> FixtureSet:
    out = FixtureSet(positive=list(base.positive) if base else [], negative=list(base.negative) if base else [])
    for f in fixtures:
        (out.positive if f.kind == "positive" else out.negative).append(f.event)
    return out


def add(db: AsyncSession, rule: DetectionRule, fixtures: list[FixtureIn], actor_id: uuid.UUID | None) -> list[DetectionRuleFixture]:
    """Stage fixture rows for ``rule`` in the caller's transaction."""
    rows = []
    for f in fixtures:
        if len(json.dumps(f.event, default=str)) > MAX_FIXTURE_BYTES:
            raise FixtureGateRefusal(
                reason=f"a fixture event is larger than {MAX_FIXTURE_BYTES:,} bytes; trim it to the fields the rule reads"
            )
        row = DetectionRuleFixture(
            id=uuid.uuid4(),
            tenant_id=rule.tenant_id,
            rule_id=rule.id,
            kind=f.kind,
            label=f.label,
            event=f.event,
            created_by=actor_id,
        )
        db.add(row)
        rows.append(row)
    return rows


def view(row: DetectionRuleFixture) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "kind": row.kind,
        "label": row.label,
        "event": row.event,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def new_from_proposal(proposal: Any, stored: FixtureSet) -> list[FixtureIn]:
    """The proposal's fixtures that the rule does not already hold."""
    have = {json.dumps(e, sort_keys=True, default=str) for e in [*stored.positive, *stored.negative]}
    out: list[FixtureIn] = []
    for kind, events in (("positive", proposal.positive_fixtures or []), ("negative", proposal.negative_fixtures or [])):
        for event in events:
            if not isinstance(event, dict):
                continue
            key = json.dumps(event, sort_keys=True, default=str)
            if key in have:
                continue
            have.add(key)
            out.append(FixtureIn(kind=kind, event=event, label="from proposal"))
    return out
