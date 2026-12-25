"""Where a destination processes data, and whether that keeps a tenant in region.

Canonical here; ``services/agents/app/llm/residency_regions.py`` is a copy kept
identical by ``scripts/sync_vendored_residency_regions.py`` (CI runs it with
``--check``), because the agents image cannot import the API package and the
two services must give the same answer about the same model endpoint.

Pure functions, no I/O.

A tenant's ``data_region`` is either a cloud region (``eu-west-1``,
``europe-west4``) or a geography (``eu``, ``us``, ``uk``, ...). A region pins
to exactly that region; a geography admits any region inside it. A target
whose region cannot be determined satisfies nothing: residency fails closed.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

#: Geography codes a tenant may declare instead of a region.
GEOGRAPHIES: frozenset[str] = frozenset({"us", "eu", "uk", "ca", "au", "jp", "in", "ap", "sa", "me", "af", "ch", "kr", "sg"})

# Region prefixes (AWS, then Google Cloud), longest first so "eu-central" is
# not read by a shorter rule. Asia-Pacific regions also map to their country
# where the prefix names one, so a tenant pinned to "jp" or "au" is honoured.
_PREFIX_GEOGRAPHY: tuple[tuple[str, str], ...] = (
    ("us-gov-", "us"),
    ("us-", "us"),
    ("ca-", "ca"),
    ("eu-", "eu"),
    ("il-", "me"),
    ("me-", "me"),
    ("af-", "af"),
    ("sa-", "sa"),
    ("mx-", "sa"),
    ("ap-northeast-1", "jp"),
    ("ap-northeast-3", "jp"),
    ("ap-northeast-2", "kr"),
    ("ap-southeast-2", "au"),
    ("ap-southeast-4", "au"),
    ("ap-southeast-1", "sg"),
    ("ap-south-", "in"),
    ("ap-", "ap"),
    ("northamerica-northeast", "ca"),
    ("northamerica-", "us"),
    ("southamerica-", "sa"),
    ("europe-west2", "uk"),
    ("europe-", "eu"),
    ("asia-northeast1", "jp"),
    ("asia-northeast2", "jp"),
    ("asia-northeast3", "kr"),
    ("asia-southeast1", "sg"),
    ("asia-south", "in"),
    ("asia-", "ap"),
    ("australia-", "au"),
    ("africa-", "af"),
)

# AWS's UK region is eu-west-2; the UK is its own geography for residency.
_EXACT_GEOGRAPHY: dict[str, str] = {"eu-west-2": "uk", "eu-central-2": "ch", "europe-west6": "ch"}

_BEDROCK_HOST = re.compile(r"^bedrock-runtime(?:-fips)?\.([a-z]{2}(?:-[a-z]+)+-\d)\.amazonaws\.com$")
_VERTEX_HOST = re.compile(r"^([a-z]+(?:-[a-z]+)*\d)-aiplatform\.googleapis\.com$")


def normalise(region: str | None) -> str:
    return (region or "").strip().lower()


def geography(region: str | None) -> str | None:
    """The geography a region sits in, or the geography itself."""
    r = normalise(region)
    if not r:
        return None
    if r in GEOGRAPHIES:
        return r
    if r in _EXACT_GEOGRAPHY:
        return _EXACT_GEOGRAPHY[r]
    for prefix, geo in _PREFIX_GEOGRAPHY:
        if r.startswith(prefix):
            return geo
    return None


def region_satisfies(tenant_region: str | None, target_region: str | None) -> bool:
    """Whether data sent to ``target_region`` stays where the tenant must keep it."""
    tenant, target = normalise(tenant_region), normalise(target_region)
    if not tenant or not target:
        return False
    if tenant == target:
        return True
    if tenant in GEOGRAPHIES:
        return geography(target) == tenant
    return False


def endpoint_region(provider: str | None, base_url: str | None, settings: dict | None) -> str | None:
    """Where a model endpoint processes data, when that can be known.

    In order: the region the credential declares (``data_region``); the region
    a regional provider is configured for (Bedrock, Vertex); the region its
    host names (``bedrock-runtime.<region>.amazonaws.com``,
    ``<region>-aiplatform.googleapis.com``, OpenAI's ``eu.api.openai.com``).
    Anything else is unknown, and an unknown region satisfies no residency.
    """
    settings = settings or {}
    declared = settings.get("data_region")
    if isinstance(declared, str) and declared.strip():
        return normalise(declared)
    configured = settings.get("region")
    if provider in ("aws-bedrock", "google-vertex") and isinstance(configured, str) and normalise(configured) not in ("", "global"):
        return normalise(configured)
    try:
        host = (urlsplit(base_url or "").hostname or "").lower()
    except ValueError:
        host = ""
    if not host:
        return None
    if m := _BEDROCK_HOST.match(host):
        return m.group(1)
    if m := _VERTEX_HOST.match(host):
        return m.group(1)
    if host == "eu.api.openai.com":
        return "eu"
    return None


__all__ = ["GEOGRAPHIES", "endpoint_region", "geography", "normalise", "region_satisfies"]
