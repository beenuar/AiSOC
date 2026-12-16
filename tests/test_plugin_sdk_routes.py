"""Every route the plugin SDKs call exists, with the method and body they send.

Both SDKs were tested against mock transports that answered whatever path
the SDK asked for, so the tests passed while the SDKs called routes the API
never had: `/api/v1/indicators/{id}` (GET and PATCH), `/api/v1/playbook-runs/
{id}` and `/api/v1/playbook-runs/{id}/steps/{id}/complete`. A note was posted
as `{"content": ...}` to a route whose model is `{"body": ...}`, a 422. The
mocks were more capable than the API, which is how a client that cannot
work keeps a green suite.

This reads the calls out of both clients' source and checks each against the
committed OpenAPI document (`docs/openapi.yaml`, which CI regenerates from
the app and refuses to let drift). It also checks the JSON body keys each
call sends against the request model's properties.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
OPENAPI = REPO / "docs" / "openapi.yaml"
PY_CLIENT = REPO / "packages" / "plugin-sdk-py" / "src" / "aisoc_plugin_sdk" / "client.py"
GO_CLIENT = REPO / "packages" / "plugin-sdk-go" / "aisoc" / "client.go"

# self._get(f"/api/v1/cases/{case_id}") / self._patch(f"...", {"key": ...})
_PY_CALL = re.compile(r'self\._(get|post|patch|put|delete)\(\s*f?"(/api/[^"]+)"\s*(?:,\s*\{([^}]*)\})?', re.S)
# c.do(ctx, http.MethodPatch, "/api/v1/cases/"+caseID, map[string]any{"severity": severity})
_GO_CALL = re.compile(
    r"c\.do\(ctx,\s*http\.Method(\w+),\s*(fmt\.Sprintf\([^)]*\)|[^,]+?),\s*(nil|map\[string\]any\{([^}]*)\}|\w+)\)",
    re.S,
)


def _template(path: str) -> str:
    """Collapse every path parameter to `{}` so spellings compare equal."""
    return re.sub(r"\{[^}]*\}", "{}", path)


def _api() -> dict[tuple[str, str], set[str] | None]:
    """`(METHOD, templated path)` -> request body property names (None: no JSON body)."""
    doc = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))
    schemas = doc.get("components", {}).get("schemas", {})
    routes: dict[tuple[str, str], set[str] | None] = {}
    for path, ops in doc["paths"].items():
        for method, op in ops.items():
            if method not in {"get", "post", "patch", "put", "delete"}:
                continue
            body = (op.get("requestBody") or {}).get("content", {}).get("application/json", {}).get("schema")
            props: set[str] | None = None
            if body:
                ref = body.get("$ref", "")
                schema = schemas.get(ref.rsplit("/", 1)[-1], body) if ref else body
                props = set((schema.get("properties") or {}).keys())
            routes[(method.upper(), _template(path))] = props
    return routes


def _keys(literal: str | None) -> set[str]:
    return set(re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:', literal or ""))


def _python_calls() -> list[tuple[str, str, set[str] | None]]:
    calls = []
    for method, path, body in _PY_CALL.findall(PY_CLIENT.read_text(encoding="utf-8")):
        calls.append((method.upper(), _template(path), _keys(body) if body else None))
    return calls


def _go_calls() -> list[tuple[str, str, set[str] | None]]:
    calls = []
    for method, path_expr, body, body_literal in _GO_CALL.findall(GO_CLIENT.read_text(encoding="utf-8")):
        if "fmt.Sprintf" in path_expr:
            path = re.search(r'"([^"]+)"', path_expr).group(1).replace("%s", "{}")  # type: ignore[union-attr]
        else:
            # "/api/v1/cases/"+caseID+"/notes" -> /api/v1/cases/{}/notes
            pieces = re.findall(r'"([^"]*)"|(\w+)', path_expr)
            path = "".join(literal if literal else "{}" for literal, _ in pieces)
        keys = _keys(body_literal) if body.startswith("map[") else None
        calls.append((method.upper(), _template(path), keys))
    return calls


@pytest.mark.parametrize("sdk,calls", [("python", _python_calls), ("go", _go_calls)])
def test_every_sdk_call_reaches_a_route_with_its_method(sdk: str, calls) -> None:  # noqa: ANN001
    routes = _api()
    found = calls()
    assert len(found) >= 6, f"the {sdk} client parser found only {found}; it no longer matches the client source"
    missing = [f"{method} {path}" for method, path, _ in found if (method, path) not in routes]
    assert not missing, f"the {sdk} SDK calls routes the API does not serve: {missing}"


@pytest.mark.parametrize("sdk,calls", [("python", _python_calls), ("go", _go_calls)])
def test_every_sdk_body_names_fields_the_route_accepts(sdk: str, calls) -> None:  # noqa: ANN001
    routes = _api()
    wrong = []
    for method, path, keys in calls():
        accepted = routes.get((method, path))
        if keys and accepted is not None and not keys <= accepted:
            wrong.append(f"{method} {path} sends {sorted(keys - accepted)}; the route accepts {sorted(accepted)}")
    assert not wrong, f"the {sdk} SDK sends fields the API refuses: {wrong}"
