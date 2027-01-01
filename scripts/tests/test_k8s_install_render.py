"""What the Kubernetes installer would apply, for each cloud and choice.

`infra/cloud/kubernetes/install.sh --render-to` runs every decision the
installer makes and writes the values and manifests instead of applying
them, so each one can be read here without a cluster. Helm renders the
chart with the same values in `.github/workflows/cloud-templates.yml`.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "infra" / "cloud" / "kubernetes" / "install.sh"
ENV = {k: v for k, v in os.environ.items() if k != "AISOC_REDIS_URL"} | {"AISOC_DB_OWNER_PASSWORD": "x"}


def render(tmp_path: Path, *args: str, lb: str = "10.1.2.3") -> dict[str, object]:
    out = tmp_path / "out"
    result = subprocess.run(
        ["bash", str(SCRIPT), "--db-host", "db.internal", "--render-to", str(out), "--lb-address", lb, *args],
        capture_output=True,
        text=True,
        env=ENV,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return {
        "ingress": yaml.safe_load((out / "ingress-nginx.yaml").read_text()),
        "certs": list(yaml.safe_load_all((out / "certificates.yaml").read_text())),
        "values": yaml.safe_load((out / "aisoc.yaml").read_text()),
    }


INTERNAL = {
    "aws": "service.beta.kubernetes.io/aws-load-balancer-internal",
    "azure": "service.beta.kubernetes.io/azure-load-balancer-internal",
    "gcp": "networking.gke.io/load-balancer-type",
    "oci": "service.beta.kubernetes.io/oci-load-balancer-internal",
}


@pytest.mark.parametrize("cloud", sorted(INTERNAL))
def test_private_is_the_default_and_asks_each_cloud_for_an_internal_balancer(tmp_path, cloud):
    r = render(tmp_path, "--cloud", cloud)
    annotations = r["ingress"]["controller"]["service"]["annotations"]
    assert INTERNAL[cloud] in annotations


@pytest.mark.parametrize("cloud", sorted(INTERNAL))
def test_public_drops_the_internal_annotation_and_keeps_the_source_range(tmp_path, cloud):
    r = render(tmp_path, "--cloud", cloud, "--access", "public", "--allowed-cidr", "203.0.113.0/24")
    service = r["ingress"]["controller"]["service"]
    assert INTERNAL[cloud] not in (service.get("annotations") or {})
    assert service["loadBalancerSourceRanges"] == ["203.0.113.0/24"]


def test_an_ip_only_install_is_addressed_and_certified_by_its_ip(tmp_path):
    r = render(tmp_path, "--cloud", "gcp")
    assert r["values"]["global"]["publicUrl"] == "https://10.1.2.3"
    cert = next(d for d in r["certs"] if d["kind"] == "Certificate" and d["metadata"]["name"] == "aisoc-tls")
    assert cert["spec"]["ipAddresses"] == ["10.1.2.3"]
    assert "dnsNames" not in cert["spec"]
    assert cert["spec"]["issuerRef"]["name"] == "aisoc-ca"
    # No Ingress host can be an IP: the rule matches every host, and the
    # controller serves this certificate by default.
    assert r["values"]["ingress"]["hosts"][0]["host"] == ""
    assert r["values"]["ingress"]["tls"][0]["hosts"] == []
    assert r["ingress"]["controller"]["extraArgs"]["default-ssl-certificate"] == "aisoc/aisoc-tls"


def test_a_balancer_named_by_dns_is_certified_by_that_name(tmp_path):
    r = render(tmp_path, "--cloud", "aws", lb="internal-aisoc-123.eu-west-1.elb.amazonaws.com")
    cert = next(d for d in r["certs"] if d["metadata"]["name"] == "aisoc-tls")
    assert cert["spec"]["dnsNames"] == ["internal-aisoc-123.eu-west-1.elb.amazonaws.com"]
    assert "ipAddresses" not in cert["spec"]


def test_a_hostname_leads_the_address_and_the_balancer_still_works(tmp_path):
    r = render(tmp_path, "--cloud", "azure", "--hostname", "aisoc.corp.internal")
    assert r["values"]["global"]["publicUrl"] == "https://aisoc.corp.internal,https://10.1.2.3"
    assert r["values"]["ingress"]["hosts"][0]["host"] == "aisoc.corp.internal"
    cert = next(d for d in r["certs"] if d["metadata"]["name"] == "aisoc-tls")
    assert cert["spec"]["dnsNames"] == ["aisoc.corp.internal"]
    assert cert["spec"]["ipAddresses"] == ["10.1.2.3"]


def test_lets_encrypt_is_refused_without_a_public_hostname(tmp_path):
    for extra in (["--tls", "letsencrypt"], ["--tls", "letsencrypt", "--hostname", "a.example"]):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--cloud", "aws", "--db-host", "d", "--render-to", str(tmp_path), "--lb-address", "1.2.3.4", *extra],
            capture_output=True,
            text=True,
            env=ENV,
            timeout=60,
        )
        assert result.returncode != 0
        assert "letsencrypt" in result.stderr


def test_lets_encrypt_with_a_public_hostname_uses_an_acme_issuer(tmp_path):
    r = render(tmp_path, "--cloud", "oci", "--access", "public", "--hostname", "soc.example.org", "--tls", "letsencrypt")
    kinds = {(d["kind"], d["metadata"]["name"]) for d in r["certs"]}
    assert ("Issuer", "aisoc-letsencrypt") in kinds
    assert ("Certificate", "aisoc-internal-ca") not in kinds


def test_the_chart_values_turn_on_what_a_fresh_cluster_needs(tmp_path):
    values = render(tmp_path, "--cloud", "aws", "--ha")["values"]
    assert values["runMigrations"] is True
    assert values["kafka"]["deploy"]["enabled"] is True
    assert values["services"]["api"]["replicaCount"] == 3
    # The chart's default ingress names a cert-manager ClusterIssuer that this
    # installer does not create; its own annotations must replace them.
    # Helm merges maps, so leaving the key out would keep the default; null
    # is what removes it.
    annotations = values["ingress"]["annotations"]
    assert "cert-manager.io/cluster-issuer" in annotations and annotations["cert-manager.io/cluster-issuer"] is None
    assert annotations["nginx.ingress.kubernetes.io/enable-cors"] is None


def test_without_a_managed_redis_one_runs_in_the_cluster_behind_a_password(tmp_path):
    render(tmp_path, "--cloud", "gcp")
    docs = list(yaml.safe_load_all((tmp_path / "out" / "redis.yaml").read_text()))
    sts = next(d for d in docs if d["kind"] == "StatefulSet")
    container = sts["spec"]["template"]["spec"]["containers"][0]
    assert '--requirepass "$REDIS_PASSWORD"' in container["args"][-1]
    assert container["env"][0]["valueFrom"]["secretKeyRef"] == {"name": "aisoc-redis", "key": "password"}
    assert sts["spec"]["volumeClaimTemplates"]


def test_a_managed_redis_is_used_instead_of_one_in_the_cluster(tmp_path):
    out = tmp_path / "out"
    result = subprocess.run(
        ["bash", str(SCRIPT), "--cloud", "aws", "--db-host", "d", "--render-to", str(out), "--lb-address", "1.2.3.4"],
        capture_output=True,
        text=True,
        env=ENV | {"AISOC_REDIS_URL": "rediss://:pw@cache.example:6379/0"},
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert not (out / "redis.yaml").exists()


def test_no_password_reaches_the_rendered_files(tmp_path):
    out = tmp_path / "out"
    render(tmp_path, "--cloud", "aws")
    for path in out.iterdir():
        assert "redis://:" not in path.read_text(), path.name
