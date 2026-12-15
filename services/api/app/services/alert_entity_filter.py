"""Exact entity filters and recent value suggestions for the alert list."""

from collections.abc import Iterator
from itertools import chain
from typing import Final, Literal
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from app.models.alert import Alert

AlertEntityType = Literal["host", "user", "ip", "domain", "asset", "url"]

# The canonical kinds and import aliases also recognized by the investigation
# rail. Each containment operand carries both fields so a type on one entity
# cannot match a value on a different entity in the same alert.
_ENTITY_ALIASES: Final[dict[str, tuple[str, ...]]] = {
    "host": ("host", "hostname", "device"),
    "user": ("user", "username", "account"),
    "ip": ("ip", "ip_address", "src_ip"),
    "domain": ("domain",),
    "asset": ("asset",),
    "url": ("url",),
}
_AFFECTED_COLUMNS = {
    "host": Alert.affected_hosts,
    "user": Alert.affected_users,
    "ip": Alert.affected_ips,
    "asset": Alert.affected_assets,
}
_IOC_TYPES = {"ip", "domain", "url"}
_SUGGESTION_ALERT_LIMIT = 200
_SUGGESTION_LIMIT = 10


def entity_filter(value: str, kind: AlertEntityType | None) -> ColumnElement[bool]:
    """Match exact, case-sensitive values in stored entity fields.

    Fusion writes hosts/users to ``entities`` and IPs/domains/URLs to ``iocs``.
    Its denormalized arrays and older imported alerts are covered too. JSONB
    containment treats wildcard characters as data and uses bound parameters.
    """
    kinds = (kind,) if kind is not None else tuple(_ENTITY_ALIASES)
    predicates = [Alert.entities.contains([{"type": alias, "value": value}]) for canonical in kinds for alias in _ENTITY_ALIASES[canonical]]
    predicates.extend(_AFFECTED_COLUMNS[canonical].contains([value]) for canonical in kinds if canonical in _AFFECTED_COLUMNS)
    predicates.extend(Alert.iocs.contains([{"type": canonical, "value": value}]) for canonical in kinds if canonical in _IOC_TYPES)
    return or_(*predicates)


def _typed_values(items: object, kinds: tuple[str, ...]) -> Iterator[str]:
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and item.get("type") in kinds and isinstance(value := item.get("value"), str):
                yield value


async def suggest_entity_values(db: AsyncSession, tenant_id: UUID, kind: AlertEntityType, prefix: str) -> list[str]:
    prefix = prefix.strip()
    if len(prefix) < 2:
        return []
    folded_prefix = prefix.casefold()

    columns = [Alert.entities]
    if kind in _IOC_TYPES:
        columns.append(Alert.iocs)
    affected_column = _AFFECTED_COLUMNS.get(kind)
    if affected_column is not None:
        columns.append(affected_column)

    # Autocomplete only inspects recent entity payloads. The applied filter
    # still searches the full alert history using the exact predicates above.
    result = await db.execute(
        select(*columns)
        .where(Alert.tenant_id == tenant_id)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .limit(_SUGGESTION_ALERT_LIMIT)
    )
    matches: set[str] = set()
    for row in result.mappings():
        affected = row.get(affected_column.key) if affected_column is not None else None
        candidates = chain(
            _typed_values(row["entities"], _ENTITY_ALIASES[kind]),
            _typed_values(row.get("iocs"), (kind,)),
            affected if isinstance(affected, list) else (),
        )
        matches.update(
            value
            for value in candidates
            if isinstance(value, str) and len(value) <= 2048 and value == value.strip() and value.casefold().startswith(folded_prefix)
        )
    return sorted(matches, key=lambda value: (value.casefold(), value))[:_SUGGESTION_LIMIT]
