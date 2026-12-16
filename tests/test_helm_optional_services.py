"""Every service Compose runs has a way onto Kubernetes, and none points at a missing image.

The chart had no template for the Slack bot, the Teams bot, the escalation
bridge or the osquery TLS server, while the deployment guide said it deployed
every service. They are now `optionalServices`, off by default. An image the
registry does not hold is how an earlier release produced ImagePullBackOff on
every pod, so each one's repository must be one the publish workflow builds.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
VALUES = yaml.safe_load((REPO / "infra" / "helm" / "aisoc" / "values.yaml").read_text(encoding="utf-8"))
PUBLISH = (REPO / ".github" / "workflows" / "publish-images.yml").read_text(encoding="utf-8")
TEMPLATE = (REPO / "infra" / "helm" / "aisoc" / "templates" / "optional-services.yaml").read_text(encoding="utf-8")


def test_the_profile_gated_services_are_all_offered_and_off_by_default() -> None:
    optional = VALUES["optionalServices"]
    assert set(optional) == {"slack-bot", "teams-bot", "escalations", "osquery-tls"}
    assert not [name for name, svc in optional.items() if svc["enabled"]]


def test_every_optional_image_is_one_the_release_publishes() -> None:
    published = set(re.findall(r"image:\s*(ghcr\.io/beenuar/aisoc-[a-z-]+)", PUBLISH))
    for name, svc in VALUES["optionalServices"].items():
        assert svc["image"]["repository"] in published, f"{name} names an image no release publishes"


def test_the_escalation_bridge_is_a_single_writer_with_durable_state() -> None:
    bridge = VALUES["optionalServices"]["escalations"]
    assert bridge["replicaCount"] == 1 and bridge["singleton"] is True
    assert bridge["persistence"]["enabled"] is True
    assert bridge["env"]["ESC_STATE_FILE"].startswith(bridge["persistence"]["mountPath"] + "/")
    assert "type: Recreate" in TEMPLATE


def test_in_release_addresses_are_offered_for_each_url_a_service_names() -> None:
    for name, svc in VALUES["optionalServices"].items():
        for key in svc.get("inReleaseUrls", []):
            assert f'"{key}"' in TEMPLATE, f"{name} asks for {key}, which the template cannot fill"
