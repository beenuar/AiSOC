"""The offline overlay keeps its containment as the base stack changes (#2592).

``.github/workflows/offline-profile.yml`` proves the profile on a real Docker
host. This holds the overlay to the properties that proof relies on, for every
service in ``docker-compose.yml`` including ones added after it, so a new
service cannot join the stack with a route out or a pull at start-up.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
BASE = yaml.safe_load((REPO / "docker-compose.yml").read_text())
OFFLINE = yaml.safe_load((REPO / "infra/compose/docker-compose.offline.yml").read_text())
EDGE = {"api", "web", "ingest-worker", "realtime"}
NEEDS_MODEL = {"agents", "litellm", "ollama"}


def test_the_stack_network_has_no_route_out() -> None:
    assert OFFLINE["networks"]["aisoc"]["internal"] is True


def test_the_edge_network_cannot_carry_a_connection_out() -> None:
    edge = OFFLINE["networks"]["aisoc-edge"]
    assert edge["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"] == "false"
    assert not edge.get("internal"), "an internal edge network could not take inbound connections"


def test_every_base_service_is_covered() -> None:
    missing = sorted(set(BASE["services"]) - set(OFFLINE["services"]))
    assert not missing, f"base services with no offline entry (they would pull and resolve freely): {missing}"


def test_nothing_is_pulled() -> None:
    pulling = sorted(n for n, s in OFFLINE["services"].items() if s.get("pull_policy") != "never")
    assert not pulling, f"services that may pull: {pulling}"


def test_only_the_gate_resolves_external_names() -> None:
    resolving = sorted(n for n, s in OFFLINE["services"].items() if s.get("dns") != ["127.0.0.1"])
    assert resolving == ["egress-gate"], resolving


def test_only_the_gate_has_a_route_out() -> None:
    on_routes = sorted(n for n, s in OFFLINE["services"].items() if "aisoc-routes" in (s.get("networks") or []))
    assert on_routes == ["egress-gate"], on_routes


def test_only_the_ingress_services_are_on_the_edge() -> None:
    on_edge = {n for n, s in OFFLINE["services"].items() if "aisoc-edge" in (s.get("networks") or [])}
    assert on_edge == EDGE


def test_the_model_users_wait_for_verification() -> None:
    for name in NEEDS_MODEL:
        condition = OFFLINE["services"][name]["depends_on"]["offline-verify"]["condition"]
        assert condition == "service_completed_successfully", name


def test_the_model_is_never_downloaded() -> None:
    pull = OFFLINE["services"]["ollama-pull"]
    assert "ollama pull" not in " ".join(pull["command"]), "the offline profile still downloads the model"


def test_connectors_reach_outside_only_through_the_gate() -> None:
    env = OFFLINE["services"]["connectors"]["environment"]
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert env[var] == "http://egress-gate:3128", var
    internal = set(env["NO_PROXY"].split(","))
    assert set(BASE["services"]) <= internal, "a service name missing from NO_PROXY would be sent to the gate and refused"
