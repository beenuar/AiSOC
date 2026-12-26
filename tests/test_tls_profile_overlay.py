"""The encrypted-transport overlay leaves no datastore connection in the clear (#2591).

``.github/workflows/tls-profile.yml`` proves the profile on a real Docker host.
This holds the generated overlay to what that proof relies on, for every
client in the base stack including ones added later: the overlay is current,
and once merged onto the base no Postgres, Redis or Kafka setting can connect
without TLS.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("generate_tls_overlay", REPO / "scripts" / "generate_tls_overlay.py")
assert _spec and _spec.loader
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


class _Loader(yaml.SafeLoader):
    pass


# Compose's `!reset` clears a list or map from the base file.
_Loader.add_constructor("!reset", lambda loader, node: [] if isinstance(node, yaml.SequenceNode) else {})

BASE = yaml.safe_load((REPO / "docker-compose.yml").read_text())
TLS = yaml.load((REPO / "infra/compose/docker-compose.tls.yml").read_text(), Loader=_Loader)  # noqa: S506 - SafeLoader subclass


def _merged_env(name: str) -> dict[str, str]:
    env = dict(gen._env(BASE["services"][name]))
    env.update({k: str(v) for k, v in (TLS["services"].get(name, {}).get("environment") or {}).items()})
    return env


def test_the_committed_overlay_is_current() -> None:
    assert gen.main(["--check"]) == 0, "run python3 scripts/generate_tls_overlay.py"


def test_no_core_client_keeps_a_plaintext_datastore_setting() -> None:
    leaks = []
    for name, service in BASE["services"].items():
        if service.get("profiles") or name in gen.DATASTORES:
            continue
        env = _merged_env(name)
        for key, value in env.items():
            if "@postgres:5432/" in value and "sslmode=verify-full" not in value:
                leaks.append(f"{name}.{key}: Postgres without verify-full")
            if re.match(r"^redis://.*@redis:", value):
                leaks.append(f"{name}.{key}: Redis without TLS")
        if "KAFKA_BOOTSTRAP_SERVERS" in env and env.get("KAFKA_SECURITY_PROTOCOL") != "SSL":
            leaks.append(f"{name}: Kafka without SSL")
    assert not leaks, leaks


def test_every_client_holds_only_its_own_key() -> None:
    for name in gen.client_rewrites(BASE):
        mounts = TLS["services"][name]["volumes"]
        assert mounts == [f"pki-{name}:/pki:ro"], (name, mounts)
    authority = [n for n, s in TLS["services"].items() if any("pki-authority" in v for v in s.get("volumes") or [])]
    assert authority == ["pki-init"], authority


def test_the_datastores_close_their_plaintext_doors() -> None:
    hba = (REPO / "infra/tls/pg_hba.conf").read_text()
    rules = [line.split() for line in hba.splitlines() if line.strip() and not line.startswith("#")]
    assert ["hostnossl", "all", "all", "all", "reject"] in rules
    plain = [r for r in rules if r[0] == "host"]
    assert all(r[3] in {"127.0.0.1/32", "::1/128"} for r in plain), f"a plain `host` rule off loopback admits plaintext: {plain}"
    # Postgres takes the first matching rule, so loopback must come before the refusal.
    assert rules.index(["hostnossl", "all", "all", "all", "reject"]) > max((rules.index(r) for r in plain), default=-1)
    assert any(r[0] == "hostssl" and "clientcert=verify-ca" in r for r in rules)

    assert "--port 0" in TLS["services"]["redis"]["command"]

    kafka = TLS["services"]["kafka"]["environment"]
    listeners = dict(item.split("://", 1) for item in kafka["KAFKA_LISTENERS"].split(","))
    protocols = dict(item.split(":", 1) for item in kafka["KAFKA_LISTENER_SECURITY_PROTOCOL_MAP"].split(","))
    for name, address in listeners.items():
        if protocols[name] == "PLAINTEXT":
            assert address.startswith("127.0.0.1:"), f"plaintext Kafka listener {name} is reachable off the broker"
    assert kafka["KAFKA_SSL_CLIENT_AUTH"] == "required"

    for store in gen.DATASTORES:
        assert TLS["services"][store]["ports"] == [], f"{store} still publishes a port to the host"
