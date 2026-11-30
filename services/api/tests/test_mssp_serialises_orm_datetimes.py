"""MSSP list/detail endpoints serialise ORM rows whose timestamp columns are
tz-aware ``datetime`` values (``DateTime(timezone=True)`` in
``app.models.mssp``). Several response models declared those timestamp fields
as ``str``, so FastAPI's *response* validation rejected the ``datetime`` the
ORM handed it with ``string_type`` and returned 500 — the moment there was any
row to serialise.

It was latent because each endpoint returns ``[]`` until the first row exists:
``GET /mssp/children`` 500s only once a parent actually has a child, ``/notes``
once a note is written, ``/rule-packs`` once a pack is created, and so on. The
first child tenant onboarded onto a parent is what surfaced it.

Each case validates the response model against the exact value shape the ORM
row carries — a ``datetime`` in the timestamp field — which is what
``serialize_response`` does for the real endpoint.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from app.api.v1.endpoints.mssp import (
    ChildTenantOut,
    DelegationOut,
    MetricsOut,
    PackAssignmentOut,
    RuleOverrideOut,
    RulePackOut,
    TenantNoteOut,
)

_NOW = datetime.now(UTC)


def _child() -> dict:
    return {"id": uuid.uuid4(), "name": "Acme GmbH", "mssp_role": "child", "created_at": _NOW}


def _note() -> dict:
    return {
        "child_id": uuid.uuid4(),
        "body": "keep an eye on this one",
        "id": uuid.uuid4(),
        "parent_id": uuid.uuid4(),
        "author_id": uuid.uuid4(),
        "created_at": _NOW,
    }


def _delegation() -> dict:
    return {
        "child_tenant_id": uuid.uuid4(),
        "granted_role": "soc_analyst",
        "expires_at": None,
        "id": uuid.uuid4(),
        "parent_tenant_id": uuid.uuid4(),
        "granted_by_user": uuid.uuid4(),
        "revoked_at": None,
        "created_at": _NOW,
    }


def _metrics() -> dict:
    return {
        "tenant_id": uuid.uuid4(),
        "snapshot_at": _NOW,
        "open_alerts": 3,
        "critical_alerts": 1,
        "open_cases": 0,
        "mttr_minutes": None,
        "sla_breaches": 0,
        "connector_count": 2,
        "health_score": None,
    }


def _rule_pack() -> dict:
    return {
        "id": uuid.uuid4(),
        "name": "Baseline Windows",
        "description": None,
        "category": None,
        "is_default": True,
        "created_at": _NOW,
        "updated_at": _NOW,
    }


def _pack_assignment() -> dict:
    return {
        "id": uuid.uuid4(),
        "pack_id": uuid.uuid4(),
        "child_tenant_id": uuid.uuid4(),
        "enabled": True,
        "parameter_overrides": {},
        "created_at": _NOW,
    }


def _rule_override() -> dict:
    return {
        "id": uuid.uuid4(),
        "parent_tenant_id": uuid.uuid4(),
        "child_tenant_id": uuid.uuid4(),
        "rule_id": uuid.uuid4(),
        "action": "exclude",
        "note": None,
        "severity_override": None,
        "parameter_overrides": {},
        "created_at": _NOW,
    }


# (model, payload-factory, the timestamp fields the ORM supplies as datetime)
_CASES = [
    (ChildTenantOut, _child, ["created_at"]),
    (TenantNoteOut, _note, ["created_at"]),
    (DelegationOut, _delegation, ["created_at"]),
    (MetricsOut, _metrics, ["snapshot_at"]),
    (RulePackOut, _rule_pack, ["created_at", "updated_at"]),
    (PackAssignmentOut, _pack_assignment, ["created_at"]),
    (RuleOverrideOut, _rule_override, ["created_at"]),
]


@pytest.mark.parametrize("model, factory, ts_fields", _CASES, ids=[c[0].__name__ for c in _CASES])
def test_mssp_out_model_accepts_the_orm_datetime(model, factory, ts_fields) -> None:
    # serialize_response validates the ORM row against the response model; a
    # datetime in a field the model typed `str` is what raised string_type.
    validated = model.model_validate(factory())
    for field in ts_fields:
        assert isinstance(getattr(validated, field), datetime)


@pytest.mark.parametrize("model, factory, ts_fields", _CASES, ids=[c[0].__name__ for c in _CASES])
def test_mssp_out_model_dumps_timestamp_to_iso_json(model, factory, ts_fields) -> None:
    # The wire contract stays a string: pydantic serialises datetime -> ISO.
    dumped = model.model_validate(factory()).model_dump(mode="json")
    for field in ts_fields:
        assert isinstance(dumped[field], str)
        # round-trips as an ISO-8601 timestamp
        datetime.fromisoformat(dumped[field])
