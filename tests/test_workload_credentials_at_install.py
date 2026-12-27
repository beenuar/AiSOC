"""The installer issues each API-calling service its own credential (#2591).

`scripts/ensure_env.py` generates the agents worker's workload secret, gives
the API only its public half (prefix and SHA-256) in
`AISOC_WORKLOAD_IDENTITIES`, and turns the shared service token off with
`AISOC_SHARED_SERVICE_TOKEN=refuse` once every calling service has its own.
The API side (provisioning at startup, refusal of the shared token) is tested
live in `tests/isolation/test_abac_elevation_live.py`; this file tests the
half that runs on the operator's machine, over the real template.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

_spec = importlib.util.spec_from_file_location("ensure_env", REPO / "scripts" / "ensure_env.py")
assert _spec and _spec.loader
ensure_env = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ensure_env)

#: The API's parser, as a pattern, so this host-side test needs no API install.
#: `services/api/app/services/workload_provisioning.py::_DECLARATION`.
_DECLARATION = re.compile(r"^(?P<service>[a-z][a-z0-9-]*):(?P<prefix>aisoc_wl_[0-9a-f]{7}):(?P<digest>[0-9a-f]{64})$")


def _value(path: Path, key: str) -> str:
    found = [line.split("=", 1)[1] for line in path.read_text().splitlines() if line.startswith(f"{key}=")]
    assert len(found) == 1, f"{key} appears {len(found)} times"
    return found[0]


def _install(tmp_path: Path) -> Path:
    env = tmp_path / ".env"
    assert ensure_env.main(["--env", str(env), "--example", str(REPO / ".env.example")]) == 0
    return env


def test_a_fresh_install_gets_a_credential_its_declaration_and_refusal(tmp_path: Path) -> None:
    env = _install(tmp_path)

    declared = _value(env, "AISOC_WORKLOAD_IDENTITIES")
    entries = {}
    for entry in declared.split(","):
        match = _DECLARATION.match(entry)
        assert match, f"the API would refuse this declaration: {entry!r}"
        entries[match["service"]] = match
    assert set(entries) == {"agents", "actions"}
    for service, key in (("agents", "AISOC_AGENTS_API_CREDENTIAL"), ("actions", "AISOC_ACTIONS_API_CREDENTIAL")):
        secret = _value(env, key)
        assert secret.startswith("aisoc_wl_") and len(secret) == len("aisoc_wl_") + 48
        assert entries[service]["prefix"] == secret[:16]
        assert entries[service]["digest"] == hashlib.sha256(secret.encode()).hexdigest()
        assert secret not in declared, "the API was handed the secret, not its digest"
    assert _value(env, "AISOC_SHARED_SERVICE_TOKEN") == "refuse"


def test_a_second_run_changes_nothing(tmp_path: Path) -> None:
    env = _install(tmp_path)
    before = env.read_text()

    assert ensure_env.main(["--env", str(env)]) == 0

    assert env.read_text() == before
    assert ensure_env.main(["--env", str(env), "--check"]) == 0


def test_an_upgraded_env_gets_a_credential_and_only_then_the_refusal(tmp_path: Path) -> None:
    """An `.env` from before this change keeps its shared token and gains both."""
    env = _install(tmp_path)
    kept = [
        line
        for line in env.read_text().splitlines()
        if not line.startswith(
            ("AISOC_AGENTS_API_CREDENTIAL=", "AISOC_ACTIONS_API_CREDENTIAL=", "AISOC_WORKLOAD_IDENTITIES=", "AISOC_SHARED_SERVICE_TOKEN=")
        )
    ]
    env.write_text("\n".join(kept) + "\n")
    shared = _value(env, "AISOC_API_SERVICE_TOKEN")

    assert ensure_env.main(["--env", str(env)]) == 0

    assert _value(env, "AISOC_API_SERVICE_TOKEN") == shared, "the shared token changed under a running deployment"
    assert _value(env, "AISOC_AGENTS_API_CREDENTIAL").startswith("aisoc_wl_")
    assert _value(env, "AISOC_ACTIONS_API_CREDENTIAL").startswith("aisoc_wl_")
    assert _value(env, "AISOC_SHARED_SERVICE_TOKEN") == "refuse"


def test_a_replaced_credential_is_declared_again(tmp_path: Path) -> None:
    """After a rotation the operator pastes the new secret; the API must be told its digest."""
    env = _install(tmp_path)
    rotated = "aisoc_wl_" + "ab" * 24
    env.write_text(env.read_text().replace(_value(env, "AISOC_AGENTS_API_CREDENTIAL"), rotated))
    assert ensure_env.main(["--env", str(env), "--check"]) == 1, "--check did not notice a stale declaration"

    assert ensure_env.main(["--env", str(env)]) == 0

    expected = f"agents:{rotated[:16]}:{hashlib.sha256(rotated.encode()).hexdigest()}"
    assert expected in _value(env, "AISOC_WORKLOAD_IDENTITIES").split(",")


def test_an_operator_choice_to_keep_accepting_is_left_alone(tmp_path: Path) -> None:
    env = _install(tmp_path)
    env.write_text(env.read_text().replace("AISOC_SHARED_SERVICE_TOKEN=refuse", "AISOC_SHARED_SERVICE_TOKEN=accept"))

    assert ensure_env.main(["--env", str(env)]) == 0

    assert _value(env, "AISOC_SHARED_SERVICE_TOKEN") == "accept"


def test_compose_hands_the_credential_to_agents_and_only_the_digest_to_the_api() -> None:
    compose = (REPO / "docker-compose.yml").read_text()
    api = compose[compose.index("\n  api:\n") : compose.index("\n  ingest-worker:\n")]
    agents = compose[compose.index("\n  agents:\n") : compose.index("\n  ollama:\n")]

    assert "AISOC_API_SERVICE_TOKEN: ${AISOC_AGENTS_API_CREDENTIAL:-${AISOC_API_SERVICE_TOKEN:-}}" in agents
    assert "AISOC_AGENTS_API_CREDENTIAL" not in api, "the API container was given the agents secret"
    assert "AISOC_WORKLOAD_IDENTITIES: ${AISOC_WORKLOAD_IDENTITIES:-}" in api
    assert "AISOC_SHARED_SERVICE_TOKEN: ${AISOC_SHARED_SERVICE_TOKEN:-accept}" in api


def test_compose_hands_the_actions_credential_to_actions_alone() -> None:
    """The actions service writes ChatOps replies to the case timeline with its own credential."""
    compose = (REPO / "docker-compose.yml").read_text()

    assert "AISOC_API_SERVICE_TOKEN: ${AISOC_ACTIONS_API_CREDENTIAL:-}" in _service_block(compose, "actions")
    services = [m.group(1) for m in re.finditer(r"\n  ([a-z][a-z0-9-]*):\n", compose)]
    holders = [name for name in services if "AISOC_ACTIONS_API_CREDENTIAL" in _service_block(compose, name)]
    assert holders == ["actions"], f"the actions secret was handed to {holders}"


def _service_block(compose: str, name: str) -> str:
    """One service's definition, up to the next top-level service key."""
    start = compose.index(f"\n  {name}:\n")
    following = [m.start() for m in re.finditer(r"\n  [a-z][a-z0-9-]*:\n", compose[start + 1 :])]
    return compose[start : start + 1 + following[0]] if following else compose[start:]
