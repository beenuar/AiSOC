"""The machine-readable permission contracts say what the reference page says (#2593).

``services/api/app/data/connector_permission_contracts.json`` is what a refused
response action quotes to the operator. It is only useful if it is the same
statement as ``docs/security/connector-least-privilege.md`` and names connectors
that exist, so both are checked here rather than trusted.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CONTRACTS = json.loads((REPO / "services/api/app/data/connector_permission_contracts.json").read_text())
DOC = (REPO / "docs/security/connector-least-privilege.md").read_text()


def _normalise(text: str) -> str:
    return re.sub(r"[`*_,()]", "", text).lower()


def _connector_ids() -> set[str]:
    """Every connector id registered in the connectors service, read without importing it."""
    ids: set[str] = set()
    for path in (REPO / "services/connectors/app/connectors").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id in {"connector_id", "CONNECTOR_ID", "id"} for t in node.targets
            ):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    ids.add(node.value.value)
    return ids


def test_every_documented_permission_is_in_the_reference_page() -> None:
    doc = _normalise(DOC)
    missing = []
    for contract in CONTRACTS["contracts"]:
        for kind in ("telemetry", "response", "never"):
            for permission in contract[kind]:
                # Each entry quotes the page; the leading permission name must appear there.
                head = _normalise(permission).split(" ")[0]
                if head not in doc:
                    missing.append(f"{contract['vendor']} {kind}: {permission}")
    assert not missing, "the contracts state permissions the reference page does not:\n" + "\n".join(missing)


def test_every_vendor_section_of_the_page_has_a_contract() -> None:
    # A vendor section is a heading whose body lists read permissions.
    blocks = re.split(r"^## ", DOC, flags=re.MULTILINE)[1:]
    sections = [block.splitlines()[0].split("(")[0].strip() for block in blocks if "Read/detect" in block]
    vendors = {c["vendor"].split("(")[0].strip() for c in CONTRACTS["contracts"]}
    assert set(sections) == vendors, f"page sections {sorted(sections)} vs contracts {sorted(vendors)}"


def test_every_contract_names_real_connectors() -> None:
    known = _connector_ids()
    assert known, "no connector ids were read; the scan is wrong"
    unknown = sorted(t for c in CONTRACTS["contracts"] for t in c["connector_types"] if t not in known)
    assert not unknown, f"contracts name connectors that do not exist: {unknown}"


def test_a_response_permission_is_never_also_a_telemetry_one() -> None:
    for contract in CONTRACTS["contracts"]:
        overlap = set(contract["telemetry"]) & set(contract["response"])
        assert not overlap, f"{contract['vendor']} lists {overlap} as both read and response"
