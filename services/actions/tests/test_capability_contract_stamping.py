"""apply_contract stamps every safety field of a contract onto the executor."""

from __future__ import annotations

from dataclasses import fields

from app.live_actions.capability_contracts import (
    _STAMPED_FIELDS,
    CAPABILITY_CONTRACTS,
    CapabilityContract,
    apply_contract,
)


def test_every_contract_field_but_the_note_is_stamped() -> None:
    declared = {f.name for f in fields(CapabilityContract)} - {"note"}
    assert set(_STAMPED_FIELDS) == declared


def test_a_decorated_executor_carries_its_contract() -> None:
    capability, contract = next(iter(CAPABILITY_CONTRACTS.items()))

    @apply_contract
    class Executor:
        pass

    Executor.capability = capability  # type: ignore[attr-defined]
    stamped = apply_contract(Executor)
    for name in _STAMPED_FIELDS:
        assert getattr(stamped, name) == getattr(contract, name), name


def test_an_unknown_capability_is_left_alone() -> None:
    class Executor:
        capability = "no-such-capability"

    assert not hasattr(apply_contract(Executor), "impact")
