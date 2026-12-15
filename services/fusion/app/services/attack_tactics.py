"""ATT&CK tactics for the technique ids a detection rule names.

Detection rules carry technique ids only, so every rule-based alert used to
reach correlation with ``mitre_tactics == []``. ``RawAlert.correlation_key``
then narrowed to entity + rule (different rules on one host never formed one
incident) and the attack-chain grouper had no kill-chain stage to order its
members by. This module closes that gap at the point a hit becomes an alert.

The map is ``app/data/attack_technique_tactics.json``, generated from a pinned
MITRE ATT&CK release by ``scripts/generate_attack_tactic_map.py`` and
committed, so an air-gapped install derives exactly the tactics a connected
one does. ``--check`` fails CI when a shipped rule names a technique the map
cannot resolve.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_MAP_PATH = Path(__file__).resolve().parent.parent / "data" / "attack_technique_tactics.json"

#: Kill-chain order, so a technique with several tactics yields them in a
#: stable order rather than the bundle's arbitrary one. The first tactic is
#: the one ``RawAlert.correlation_key`` keys on.
KILL_CHAIN_ORDER: tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)
_RANK = {name: i for i, name in enumerate(KILL_CHAIN_ORDER)}


@lru_cache(maxsize=1)
def _technique_map() -> dict[str, tuple[str, ...]]:
    data = json.loads(_MAP_PATH.read_text(encoding="utf-8"))
    techniques = data.get("techniques") or {}
    return {str(k).upper(): tuple(str(n) for n in v) for k, v in techniques.items() if isinstance(v, list)}


def tactics_for(techniques: list[str] | tuple[str, ...] | None) -> list[str]:
    """Tactic names for ``techniques``, de-duplicated, in kill-chain order.

    A sub-technique the map does not list falls back to its parent technique.
    An id that resolves to nothing contributes nothing: an empty answer is the
    honest one, never a guessed tactic.
    """
    mapping = _technique_map()
    found: set[str] = set()
    for raw in techniques or ():
        if not isinstance(raw, str) or not raw.strip():
            continue
        tid = raw.strip().upper()
        names = mapping.get(tid) or mapping.get(tid.split(".", 1)[0]) or ()
        found.update(names)
    return sorted(found, key=lambda name: (_RANK.get(name, len(_RANK)), name))
