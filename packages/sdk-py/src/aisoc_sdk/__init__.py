"""aisoc-sdk — Python client for AiSOC.

Usage::

    from aisoc_sdk import AiSOCClient

    async with AiSOCClient(base_url="https://soc.example.com", token="aisoc_...") as client:
        alerts = await client.alerts.list(severity="critical")
"""

from .client import AiSOCClient, AiSOCError
from .models import (
    Alert,
    AlertFilters,
    AlertSeverity,
    AlertStatus,
    ApiKey,
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    Case,
    CaseFilters,
    CasePriority,
    CaseStatus,
    Connector,
    DetectionRule,
    Page,
    Playbook,
    PlaybookRun,
)

__all__ = [
    "AiSOCClient",
    "AiSOCError",
    "Alert",
    "AlertFilters",
    "AlertSeverity",
    "AlertStatus",
    "ApiKey",
    "ApiKeyCreateRequest",
    "ApiKeyCreateResponse",
    "Case",
    "CaseFilters",
    "CasePriority",
    "CaseStatus",
    "Connector",
    "DetectionRule",
    "Page",
    "Playbook",
    "PlaybookRun",
]

# Read from the installed distribution rather than restated: the SDK carries
# the product's version (scripts/check_release_policy.py holds pyproject.toml
# to VERSION), and a second literal here would drift from both.
try:
    from importlib.metadata import PackageNotFoundError, version

    __version__ = version("aisoc-sdk")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "unknown"
