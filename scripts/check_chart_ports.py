#!/usr/bin/env python3
"""The Helm chart must describe the images it deploys (depth 4.5's live find).

The 2026-12-08 kind bring-up found **five services whose chart
`containerPort` never matched the port their image listens on** (agents
8004 vs 8084, connectors 8003 vs 8087, enrichment 8002 vs 8082, ingest
8001 vs 8080, realtime 4000 vs 8086) plus one probe path the service never
served (connectors probed `/health`; the app registers `/livez` and
`/readyz`). Every service that had ever reached Ready on a chart install
was exactly the correctly-ported set — the mismatched five had a 100%
liveness-kill rate on every install since authorship, and nothing static
said so.

This gate makes the class impossible to reintroduce:

* for every entry under ``services:`` in ``infra/helm/aisoc/values.yaml``
  that names a ``containerPort``, the matching ``services/<name>/Dockerfile``
  must ``EXPOSE`` the same port (names map 1:1 except ``alert-fusion`` →
  ``services/fusion``, recorded below rather than guessed);
* a service with no Dockerfile (``web`` builds from ``apps/web``) must be
  declared in the mapping, not silently skipped — an unknown counted as
  clean is this project's most-repeated gate defect;
* connectors' probe paths must be routes its health module actually
  registers (``/livez`` / ``/readyz`` from ``app/_health.py``), because a
  probe aimed at a 404 is a kill loop that reads as a crashing app.

Run with ``--self-test`` to prove the gate can fail: it rebuilds a
miniature tree carrying each defect class and asserts each is caught, and
that an empty tree is refused rather than passed.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gate_toolkit import repo_root  # noqa: E402

ROOT = repo_root()

#: chart service name -> directory under services/ (or the special web case).
#: A chart entry absent here and absent under services/<name> fails loudly.
SERVICE_DIRS: dict[str, str] = {
    "alert-fusion": "fusion",
    "web": "",  # built from apps/web; Next listens on PORT (default 3000)
}

#: Ports whose truth is not a Dockerfile EXPOSE, with the reason recorded.
DECLARED: dict[str, tuple[int, str]] = {
    "web": (3000, "apps/web runs `next start` on PORT, default 3000; no EXPOSE in a Dockerfile to read"),
}

_PORT_RE = re.compile(r"^\s*containerPort:\s*(\d+)\s*$")
_SVC_RE = re.compile(r"^  ([a-z][a-z0-9-]*):\s*$")
_EXPOSE_RE = re.compile(r"^EXPOSE\s+(\d+)", re.M)


def _chart_ports(values: Path) -> dict[str, int]:
    """``services.<name>.containerPort`` pairs (and ``optionalServices``), by indentation walk.

    A YAML loader would also work; the walk keeps this runnable on the bare
    interpreter CI images carry, and the format under ``services:`` is
    machine-written enough to trust two-space indentation.
    """
    ports: dict[str, int] = {}
    in_services = False
    current: str | None = None
    for line in values.read_text(encoding="utf-8").splitlines():
        # `optionalServices` holds the profile-gated components, templated
        # separately but with the same `containerPort` contract.
        if line.rstrip() in ("services:", "optionalServices:"):
            in_services = True
            continue
        # Only a non-comment key at column 0 ends the block: values.yaml
        # carries full-width `# ───` banners *between* service entries
        # (the actions/connectors/threatintel trio was appended after one),
        # and treating a comment as end-of-section silently dropped every
        # service after the banner — which is how this gate's own first
        # negative control missed the connectors port it was written for.
        if in_services and line and not line.startswith(" ") and not line.lstrip().startswith("#"):
            in_services = False
        if not in_services:
            continue
        m = _SVC_RE.match(line)
        if m:
            current = m.group(1)
            continue
        p = _PORT_RE.match(line)
        if p and current:
            ports[current] = int(p.group(1))
    return ports


def _image_port(name: str, root: Path) -> tuple[int | None, str]:
    if name in DECLARED:
        port, why = DECLARED[name]
        return port, why
    subdir = SERVICE_DIRS.get(name, name)
    dockerfile = root / "services" / subdir / "Dockerfile"
    if not dockerfile.is_file():
        return None, f"no Dockerfile at services/{subdir}/ and {name!r} is not declared in SERVICE_DIRS/DECLARED"
    m = _EXPOSE_RE.search(dockerfile.read_text(encoding="utf-8"))
    if not m:
        return None, f"services/{subdir}/Dockerfile carries no EXPOSE line"
    return int(m.group(1)), f"services/{subdir}/Dockerfile EXPOSE"


def _connectors_probe_paths(values: Path) -> tuple[str | None, str | None]:
    live = ready = None
    in_connectors = False
    for line in values.read_text(encoding="utf-8").splitlines():
        if re.match(r"^  connectors:\s*$", line):
            in_connectors = True
            continue
        if in_connectors and re.match(r"^  [a-z]", line):
            break
        if in_connectors:
            if m := re.match(r"^\s*healthCheckPath:\s*(\S+)", line):
                live = m.group(1)
            if m := re.match(r"^\s*readinessPath:\s*(\S+)", line):
                ready = m.group(1)
    return live, ready


def run(root: Path) -> list[str]:
    values = root / "infra" / "helm" / "aisoc" / "values.yaml"
    if not values.is_file():
        return [f"no chart values at {values} — nothing scanned is not nothing wrong"]
    ports = _chart_ports(values)
    if not ports:
        return ["zero containerPort entries parsed from values.yaml — the walk has stopped matching, not the chart stopped declaring"]

    failures: list[str] = []
    for name, chart_port in sorted(ports.items()):
        truth, source = _image_port(name, root)
        if truth is None:
            failures.append(f"{name}: containerPort {chart_port} has no checkable truth — {source}")
        elif truth != chart_port:
            failures.append(
                f"{name}: chart says containerPort {chart_port}, {source} says {truth} — "
                f"every probe on this service dials a port nothing listens on"
            )

    health_mod = root / "services" / "connectors" / "app" / "_health.py"
    if health_mod.is_file():
        served = set(re.findall(r'"(/livez|/readyz)"', health_mod.read_text(encoding="utf-8")))
        live, ready = _connectors_probe_paths(values)
        for label, path in (("healthCheckPath", live), ("readinessPath", ready)):
            if path and path not in served:
                failures.append(
                    f"connectors.{label} is {path}, but app/_health.py registers only {sorted(served)} — a probe "
                    f"aimed at a 404 is a kill loop that reads as a crashing app"
                )
    return failures


def _self_test() -> int:
    def build(tmp: Path, *, port: int, expose: int, probe: str) -> None:
        chart = tmp / "infra" / "helm" / "aisoc"
        chart.mkdir(parents=True)
        (chart / "values.yaml").write_text(
            f"services:\n  connectors:\n    containerPort: {port}\n    healthCheckPath: {probe}\n    readinessPath: /readyz\n",
            encoding="utf-8",
        )
        svc = tmp / "services" / "connectors"
        (svc / "app").mkdir(parents=True)
        (svc / "Dockerfile").write_text(f"FROM scratch\nEXPOSE {expose}\n", encoding="utf-8")
        (svc / "app" / "_health.py").write_text('ROUTES = ("/livez", "/readyz")\n', encoding="utf-8")

    checks: list[tuple[str, list[str], str]] = []
    with tempfile.TemporaryDirectory(prefix="chart-ports-ok-") as d:
        build(Path(d), port=8087, expose=8087, probe="/livez")
        checks.append(("a matching tree passes", run(Path(d)), "none"))
    with tempfile.TemporaryDirectory(prefix="chart-ports-bad-") as d:
        build(Path(d), port=8003, expose=8087, probe="/livez")
        checks.append(("a port mismatch is caught", run(Path(d)), "port"))
    with tempfile.TemporaryDirectory(prefix="chart-ports-probe-") as d:
        build(Path(d), port=8087, expose=8087, probe="/health")
        checks.append(("a 404 probe path is caught", run(Path(d)), "probe"))
    with tempfile.TemporaryDirectory(prefix="chart-ports-empty-") as d:
        checks.append(("an empty tree is refused, not passed", run(Path(d)), "empty"))

    ok = True
    for label, failures, kind in checks:
        if kind == "none":
            passed = failures == []
        elif kind == "port":
            passed = any("dials a port nothing listens on" in f for f in failures)
        elif kind == "probe":
            passed = any("kill loop" in f for f in failures)
        else:
            passed = bool(failures)
        print(f"  {'PASS' if passed else 'FAIL'}  {label}")
        ok = ok and passed
    print(f"check_chart_ports.py: self-test {'OK' if ok else 'FAILED'}")
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return _self_test()
    failures = run(ROOT)
    if failures:
        print(f"check_chart_ports: FAIL — {len(failures)} finding(s):")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("check_chart_ports: OK — every chart containerPort matches its image, and connectors' probes are served routes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
