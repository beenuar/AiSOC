"""Opt-in sharing of each community rule's real-world precision.

A rule's precision here is what analysts decided about the alerts it raised:
valid detections over valid detections plus false positives, over a window.
Each deployment measures that for its own tenants (:mod:`app.services.rule_noise`);
this module lets deployments pool it, so a rule can show how it performs
elsewhere, not only on the tenant reading it.

What leaves a deployment, and only when an operator points it at a collector
(``AISOC_COMMUNITY_PRECISION_URL``) and at least one tenant has opted in:

* a random deployment id, generated here, that names no tenant or host;
* for each **shipped** corpus rule (never a tenant's own rule), the count of
  decided alerts, false positives and valid detections, summed over the
  opted-in tenants, and only for rules with at least
  :data:`MIN_DECIDED_TO_SHARE` decided alerts.

Rules are keyed so the key is the same in every deployment: a built-in rule
by its slug (its ``det-*`` id is positional and moves between releases), an
imported rule by its upstream-derived id. Nothing else is sent: no rule
names, alert text, entities, tenant ids or timestamps beyond the window.

A deployment can also run the collector (``AISOC_COMMUNITY_PRECISION_COLLECTOR``).
It takes contributions and serves the pooled figures only to a bearer token
it was configured with (``AISOC_COMMUNITY_PRECISION_COLLECTOR_TOKENS``). It
keeps the latest contribution per deployment and publishes a rule's figure
only once :data:`MIN_DEPLOYMENTS_TO_PUBLISH` deployments contributed to it,
so no single deployment's numbers can be read back out.
"""

from __future__ import annotations

import hmac
import json
import uuid
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.services.rule_noise import DEFAULT_WINDOW_DAYS, measure_rule_outcomes

#: A rule is contributed only on this much evidence, summed over opted-in tenants.
MIN_DECIDED_TO_SHARE = 5
#: A rule's community figure is published only once this many deployments contributed.
MIN_DEPLOYMENTS_TO_PUBLISH = 3
#: Contributions older than this no longer count.
SUBMISSION_MAX_AGE = timedelta(days=45)
MAX_RULES_PER_SUBMISSION = 10_000

_DATA = Path(__file__).resolve().parent.parent / "data" / "detections"


class SubmissionRejected(ValueError):
    """A contribution the collector will not take."""


@lru_cache(maxsize=1)
def rule_keys() -> dict[str, str]:
    """``alerts.rule_id`` of every shipped rule -> its cross-deployment key."""
    keys: dict[str, str] = {}
    for name, key_field in (("detection_ruleset.json", "slug"), ("detection_ruleset_imported.json", "id")):
        path = _DATA / name
        if not path.is_file():
            continue
        blob = json.loads(path.read_text())
        for rule in blob["rules"] if isinstance(blob, dict) else blob:
            rid, key = rule.get("id"), rule.get(key_field)
            if rid and key and str(rid) not in keys:
                keys[str(rid)] = str(key)
    return keys


@lru_cache(maxsize=1)
def known_keys() -> frozenset[str]:
    return frozenset(rule_keys().values())


def precision(valid: int, false_positives: int) -> float | None:
    judged = valid + false_positives
    return round(valid / judged, 4) if judged else None


# ---------------------------------------------------------------------------
# Tenant consent
# ---------------------------------------------------------------------------

_SHARING_SQL = text("SELECT enabled FROM aisoc_precision_sharing WHERE tenant_id = :t")
_SET_SHARING_SQL = text(
    "INSERT INTO aisoc_precision_sharing (tenant_id, enabled, updated_by, updated_at) VALUES (:t, :e, :u, :now) "
    "ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at"
)
# Every tenant; each one's consent is then read under its own id.
_TENANTS_SQL = text("SELECT id FROM tenants ORDER BY id")


async def sharing_enabled(db: AsyncSession, tenant_id: uuid.UUID) -> bool:
    return bool((await db.execute(_SHARING_SQL, {"t": tenant_id})).scalar_one_or_none())


async def set_sharing(db: AsyncSession, tenant_id: uuid.UUID, enabled: bool, user_id: uuid.UUID | None) -> None:
    await db.execute(_SET_SHARING_SQL, {"t": tenant_id, "e": enabled, "u": user_id, "now": datetime.now(UTC)})


# ---------------------------------------------------------------------------
# What a tenant, and the deployment, contribute
# ---------------------------------------------------------------------------


async def tenant_counts(db: AsyncSession, tenant_id: uuid.UUID, window_days: int = DEFAULT_WINDOW_DAYS) -> dict[str, dict[str, int]]:
    """This tenant's decided counts per shipped rule key (no floor applied)."""
    keys = rule_keys()
    out: dict[str, dict[str, int]] = {}
    for rule_id, outcome in (await measure_rule_outcomes(db, tenant_id=tenant_id, window_days=window_days)).items():
        key = keys.get(rule_id)
        if key is None or outcome.decided == 0:
            continue
        slot = out.setdefault(key, {"decided": 0, "falsePositives": 0, "validDetections": 0})
        slot["decided"] += outcome.decided
        slot["falsePositives"] += outcome.false_positives
        slot["validDetections"] += outcome.valid_detections
    return out


def _with_floor(counts: dict[str, dict[str, int]]) -> list[dict[str, Any]]:
    return [{"rule": key, **c} for key, c in sorted(counts.items()) if c["decided"] >= MIN_DECIDED_TO_SHARE]


async def deployment_id(db: AsyncSession) -> uuid.UUID:
    await db.execute(text("INSERT INTO aisoc_precision_deployment (singleton) VALUES (TRUE) ON CONFLICT DO NOTHING"))
    return uuid.UUID(str((await db.execute(text("SELECT deployment_id FROM aisoc_precision_deployment"))).scalar_one()))


async def contribution(db: AsyncSession, window_days: int = DEFAULT_WINDOW_DAYS) -> dict[str, Any] | None:
    """What this deployment would send, or ``None`` when no tenant opted in."""
    tenants = [t for t in (await db.execute(_TENANTS_SQL)).scalars().all() if await sharing_enabled(db, t)]
    if not tenants:
        return None
    total: dict[str, dict[str, int]] = {}
    for tenant_id in tenants:
        for key, c in (await tenant_counts(db, tenant_id, window_days)).items():
            slot = total.setdefault(key, {"decided": 0, "falsePositives": 0, "validDetections": 0})
            for field in slot:
                slot[field] += c[field]
    return {"deploymentId": str(await deployment_id(db)), "windowDays": window_days, "rules": _with_floor(total)}


# ---------------------------------------------------------------------------
# Exchange with the collector
# ---------------------------------------------------------------------------


def contributor_token_valid(authorization: str | None) -> bool:
    """Whether a request to the collector carries a token it was configured to accept."""
    if not authorization or not authorization.lower().startswith("bearer "):
        return False
    presented = authorization[7:].strip().encode()
    accepted = [t.strip().encode() for t in settings.AISOC_COMMUNITY_PRECISION_COLLECTOR_TOKENS.split(",") if t.strip()]
    # Every token is compared, so the time taken does not say which one matched.
    return any([hmac.compare_digest(presented, token) for token in accepted])  # noqa: C419


def collector_url() -> str:
    return (settings.AISOC_COMMUNITY_PRECISION_URL or "").rstrip("/")


_PUBLISHED_SQL = text("UPDATE aisoc_precision_deployment SET last_published_at = :at, last_publish_error = NULL")
_PUBLISH_FAILED_SQL = text("UPDATE aisoc_precision_deployment SET last_publish_error = :error")
_FETCHED_SQL = text(
    "UPDATE aisoc_precision_deployment SET last_fetched_at = :at, last_fetch_error = NULL, community = CAST(:community AS jsonb)"
)
_FETCH_FAILED_SQL = text("UPDATE aisoc_precision_deployment SET last_fetch_error = :error")


async def exchange(db: AsyncSession, *, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    """Publish this deployment's contribution (if any) and fetch the community figures."""
    base = collector_url()
    if not base:
        return {"published": False, "fetched": False, "reason": "AISOC_COMMUNITY_PRECISION_URL is not set"}
    await deployment_id(db)
    owns = client is None
    client = client or httpx.AsyncClient(timeout=20, follow_redirects=False)
    headers = {"Authorization": f"Bearer {settings.AISOC_COMMUNITY_PRECISION_TOKEN}"} if settings.AISOC_COMMUNITY_PRECISION_TOKEN else {}
    result: dict[str, Any] = {"published": False, "fetched": False}
    now = datetime.now(UTC)
    try:
        body = await contribution(db)
        if body is not None:
            try:
                resp = await client.post(f"{base}/api/v1/community/precision/submissions", json=body, headers=headers)
                resp.raise_for_status()
                await db.execute(_PUBLISHED_SQL, {"at": now})
                result["published"] = True
            except httpx.HTTPError as exc:
                await db.execute(_PUBLISH_FAILED_SQL, {"error": f"{type(exc).__name__}: {str(exc)[:200]}"})
        try:
            resp = await client.get(f"{base}/api/v1/community/precision", headers=headers)
            resp.raise_for_status()
            figures = resp.json()
            await db.execute(_FETCHED_SQL, {"at": now, "community": json.dumps(figures)})
            result["fetched"] = True
        except (httpx.HTTPError, ValueError) as exc:
            await db.execute(_FETCH_FAILED_SQL, {"error": f"{type(exc).__name__}: {str(exc)[:200]}"})
    finally:
        if owns:
            await client.aclose()
    return result


async def exchange_state(db: AsyncSession) -> dict[str, Any]:
    row = (
        await db.execute(
            text(
                "SELECT last_published_at, last_publish_error, last_fetched_at, last_fetch_error, community FROM aisoc_precision_deployment"
            )
        )
    ).first()
    if row is None:
        return {"lastPublishedAt": None, "lastPublishError": None, "lastFetchedAt": None, "lastFetchError": None, "community": None}
    community = row.community
    if isinstance(community, str):
        community = json.loads(community)
    return {
        "lastPublishedAt": row.last_published_at.isoformat() if row.last_published_at else None,
        "lastPublishError": row.last_publish_error,
        "lastFetchedAt": row.last_fetched_at.isoformat() if row.last_fetched_at else None,
        "lastFetchError": row.last_fetch_error,
        "community": community,
    }


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


def validate_submission(body: Any) -> tuple[uuid.UUID, int, list[dict[str, Any]]]:
    if not isinstance(body, dict):
        raise SubmissionRejected("a submission is a JSON object")
    try:
        dep = uuid.UUID(str(body.get("deploymentId")))
    except ValueError as exc:
        raise SubmissionRejected("deploymentId must be a UUID") from exc
    window = body.get("windowDays")
    if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 90:
        raise SubmissionRejected("windowDays must be an integer from 1 to 90")
    rules = body.get("rules")
    if not isinstance(rules, list) or len(rules) > MAX_RULES_PER_SUBMISSION:
        raise SubmissionRejected(f"rules must be a list of at most {MAX_RULES_PER_SUBMISSION}")
    known = known_keys()
    clean: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in rules:
        if not isinstance(item, dict):
            raise SubmissionRejected("each rule is an object")
        key = item.get("rule")
        counts = [item.get("decided"), item.get("falsePositives"), item.get("validDetections")]
        if key not in known:
            raise SubmissionRejected(f"{key!r} is not a shipped corpus rule; only those are pooled")
        if key in seen:
            raise SubmissionRejected(f"{key!r} appears twice")
        numbers = [c for c in counts if isinstance(c, int) and not isinstance(c, bool) and c >= 0]
        if len(numbers) != len(counts):
            raise SubmissionRejected(f"counts for {key!r} must be non-negative integers")
        decided, fp, valid = numbers
        if fp + valid > decided or decided < MIN_DECIDED_TO_SHARE:
            raise SubmissionRejected(f"counts for {key!r} are inconsistent or below the sharing floor")
        seen.add(key)
        clean.append({"rule": key, "decided": decided, "falsePositives": fp, "validDetections": valid})
    return dep, window, clean


async def accept_submission(db: AsyncSession, body: Any) -> int:
    dep, window, rules = validate_submission(body)
    await db.execute(
        text(
            "INSERT INTO aisoc_community_precision_submissions (deployment_id, window_days, rules, submitted_at) "
            "VALUES (:d, :w, CAST(:r AS jsonb), :now) ON CONFLICT (deployment_id) DO UPDATE SET "
            "window_days = EXCLUDED.window_days, rules = EXCLUDED.rules, submitted_at = EXCLUDED.submitted_at"
        ),
        {"d": dep, "w": window, "r": json.dumps(rules), "now": datetime.now(UTC)},
    )
    return len(rules)


async def community_figures(db: AsyncSession) -> dict[str, Any]:
    rows = (
        await db.execute(
            text("SELECT rules FROM aisoc_community_precision_submissions WHERE submitted_at > :since"),
            {"since": datetime.now(UTC) - SUBMISSION_MAX_AGE},
        )
    ).scalars()
    pooled: dict[str, dict[str, int]] = {}
    for rules in rows:
        for r in json.loads(rules) if isinstance(rules, str) else rules:
            slot = pooled.setdefault(r["rule"], {"deployments": 0, "decided": 0, "falsePositives": 0, "validDetections": 0})
            slot["deployments"] += 1
            slot["decided"] += int(r["decided"])
            slot["falsePositives"] += int(r["falsePositives"])
            slot["validDetections"] += int(r["validDetections"])
    published = [
        {"rule": key, **c, "precision": precision(c["validDetections"], c["falsePositives"])}
        for key, c in sorted(pooled.items())
        if c["deployments"] >= MIN_DEPLOYMENTS_TO_PUBLISH
    ]
    return {"minDeployments": MIN_DEPLOYMENTS_TO_PUBLISH, "generatedAt": datetime.now(UTC).isoformat(), "rules": published}


__all__ = [
    "MIN_DECIDED_TO_SHARE",
    "MIN_DEPLOYMENTS_TO_PUBLISH",
    "SubmissionRejected",
    "accept_submission",
    "community_figures",
    "contribution",
    "exchange",
    "exchange_state",
    "precision",
    "rule_keys",
    "set_sharing",
    "sharing_enabled",
    "tenant_counts",
    "validate_submission",
]
