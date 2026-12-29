"""Check write paths and unprivileged build seeding in the rendered chart."""

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml


@pytest.mark.skipif(not shutil.which("helm"), reason="requires helm")
def test_writable_paths() -> None:
    chart = Path(__file__).resolve().parents[1] / "infra" / "helm" / "aisoc"
    rendered = subprocess.check_output(["helm", "template", "aisoc", str(chart)], text=True, timeout=30)
    pods = {
        doc["metadata"]["name"]: doc["spec"]["template"]["spec"]
        for doc in yaml.safe_load_all(rendered)
        if doc and doc["kind"] == "Deployment"
    }
    for service, key, path in [
        ("ingest", "ATTCK_DATA_PATH", "/tmp/enterprise-attack.json"),
        ("agents", "PLAYBOOK_STORE_DIR", "/tmp/playbooks"),
        ("agents", "ATTCK_DATA_PATH", "/tmp/enterprise-attack.json"),
    ]:
        pod = pods[f"aisoc-{service}"]
        container = next(c for c in pod["containers"] if c["name"] == service)
        assert container["securityContext"]["readOnlyRootFilesystem"]
        assert next(e["value"] for e in container["env"] if e["name"] == key) == path
        volume = next(m["name"] for m in container["volumeMounts"] if m["mountPath"] == "/tmp")
        assert any(v["name"] == volume and "emptyDir" in v for v in pod["volumes"])

    seed = next(c for c in pods["aisoc-web"]["initContainers"] if c["name"] == "seed-next-build")
    assert seed["args"] == ["cp -RP /app/apps/web/.next/. /next-writable/"]
