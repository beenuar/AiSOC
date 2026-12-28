"""Edge rules against AI attack agents: fingerprint blocks and virtual patches.

An AI attack agent rotates its source addresses within minutes and keeps its
client. Blocking the address chases it; blocking the client's TLS fingerprint
(JA4, or JA3) does not. And a path an agent is exploiting can be closed at the
edge for one host while the fix is written, which is a virtual patch.

Both are Cloudflare zone custom rules (the ``http_request_firewall_custom``
phase), made through :meth:`CloudflareClient.add_zone_custom_rule` and removed
through :meth:`CloudflareClient.delete_zone_custom_rule`. Each executor reads
the rule back from the zone before it reports success, and returns the rule's
handle as ``rollback_data`` so its reverse capability, or a timed release,
can remove exactly that rule.

Expressions are built here from validated parts only. A fingerprint must have
the JA4 or JA3 shape; a host must be a hostname; a path must be a plain path.
Nothing a caller sends is spliced into an expression unchecked, because an
expression is a program the edge runs on every request.

Fingerprint fields need Cloudflare Bot Management (Enterprise):
https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.bot_management.ja4/
https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.bot_management.ja3_hash/
"""

from __future__ import annotations

import re
from typing import Any

import structlog

from app.clients.factories import _cloudflare_client
from app.live_actions.capability_contracts import apply_contract
from app.live_actions.executor import LiveActionExecutor
from app.live_actions.models import LiveActionRequest, LiveActionResult, LiveActionStatus

logger = structlog.get_logger(__name__)

#: JA4: protocol, version, SNI, cipher and extension counts and ALPN (10
#: characters), then two 12-hex-character hashes.
_JA4 = re.compile(r"^[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$")
#: JA3: an MD5 hex digest.
_JA3 = re.compile(r"^[0-9a-f]{32}$")
_HOST = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
#: A plain path: no quotes, backslashes, whitespace or control characters, so
#: it can be quoted into an expression literally.
_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,255}$")
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


class EdgeRuleInvalid(ValueError):
    """The request cannot be made into a safe expression."""


def fingerprint_expression(fingerprint: str) -> str:
    value = fingerprint.strip().lower()
    if _JA4.match(value):
        return f'(cf.bot_management.ja4 eq "{value}")'
    if _JA3.match(value):
        return f'(cf.bot_management.ja3_hash eq "{value}")'
    raise EdgeRuleInvalid(f"{fingerprint!r} is neither a JA4 nor a JA3 fingerprint")


def virtual_patch_expression(host: str, path: str, methods: list[str] | None = None) -> str:
    hostname = host.strip().lower()
    if not _HOST.match(hostname):
        raise EdgeRuleInvalid(f"{host!r} is not a hostname")
    if not _PATH.match(path) or "'" in path:
        raise EdgeRuleInvalid(f"{path!r} is not a plain path")
    if path == "/":
        raise EdgeRuleInvalid("a patch on '/' closes the whole site; name the path being exploited")
    parts = [f'http.host eq "{hostname}"', f'starts_with(http.request.uri.path, "{path}")']
    wanted = sorted({m.strip().upper() for m in methods or [] if m.strip()})
    if wanted:
        unknown = [m for m in wanted if m not in _METHODS]
        if unknown:
            raise EdgeRuleInvalid(f"unknown method(s): {', '.join(unknown)}")
        parts.append("http.request.method in {" + " ".join(f'"{m}"' for m in wanted) + "}")
    return "(" + " and ".join(parts) + ")"


def _result(
    executor: LiveActionExecutor,
    request: LiveActionRequest,
    status: LiveActionStatus,
    summary: str,
    *,
    details: dict[str, Any] | None = None,
    error: str | None = None,
) -> LiveActionResult:
    return LiveActionResult(
        request_id=request.request_id,
        status=status,
        capability=executor.capability,
        vendor_id=executor.vendor_id,
        summary=summary,
        details=details or {},
        error=error,
    )


class _CloudflareRuleAdd(LiveActionExecutor):
    """Shared body: build the expression, add the rule, read it back."""

    requires_credentials = True

    def expression(self, request: LiveActionRequest) -> str:
        raise NotImplementedError

    def describe(self, request: LiveActionRequest) -> str:
        reason = str((request.params or {}).get("reason") or "").strip()[:200]
        return f"AiSOC {self.capability}: {request.target}" + (f" ({reason})" if reason else "")

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        params: dict[str, Any] = request.params or {}
        try:
            expression = self.expression(request)
        except EdgeRuleInvalid as exc:
            return _result(self, request, LiveActionStatus.FAILED, f"{self.capability} refused", error=str(exc))
        zone_id = str(params.get("cf_zone_id") or "")
        if request.dry_run:
            return _result(
                self,
                request,
                LiveActionStatus.SIMULATED,
                f"would add a Cloudflare custom rule: {expression}",
                details={"would_run": self.capability, "expression": expression, "zone_id": zone_id},
            )
        client = _cloudflare_client(params)
        if client is None or not zone_id:
            return _result(
                self,
                request,
                LiveActionStatus.FAILED,
                "Cloudflare credentials not configured",
                error=f"cf_api_token and cf_zone_id are required, so {self.capability} was not attempted.",
            )
        try:
            added = await client.add_zone_custom_rule(zone_id, expression, self.describe(request))
            present = await client.zone_custom_rule_present(zone_id, added["rule_id"])
        except Exception as exc:  # noqa: BLE001 - a vendor error is FAILED, never silent
            logger.warning("edge_rule.failed", capability=self.capability, error=str(exc))
            return _result(self, request, LiveActionStatus.FAILED, f"Cloudflare {self.capability} failed", error=str(exc))
        return _result(
            self,
            request,
            LiveActionStatus.SUCCEEDED,
            f"Cloudflare custom rule {added['rule_id']} in place for {request.target}",
            details={
                "expression": expression,
                "verification": "verified" if present else "failed",
                "verification_reason": (
                    "the rule was read back from the zone's custom rules"
                    if present
                    else "the zone's custom rules did not contain the rule after it was added"
                ),
                "rollback_data": {
                    "vendor": "cloudflare",
                    "zone_id": zone_id,
                    "ruleset_id": added["ruleset_id"],
                    "rule_id": added["rule_id"],
                    "target": str(request.target),
                },
            },
        )


class _CloudflareRuleRemove(LiveActionExecutor):
    """Remove one AiSOC-made custom rule by its handle."""

    requires_credentials = True

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        params: dict[str, Any] = request.params or {}
        rule_id = str(params.get("rule_id") or "")
        zone_id = str(params.get("cf_zone_id") or "")
        if not rule_id:
            return _result(self, request, LiveActionStatus.FAILED, f"{self.capability} refused", error="rule_id names the rule to remove")
        if request.dry_run:
            return _result(
                self,
                request,
                LiveActionStatus.SIMULATED,
                f"would remove Cloudflare custom rule {rule_id}",
                details={"would_run": self.capability, "rule_id": rule_id, "zone_id": zone_id},
            )
        client = _cloudflare_client(params)
        if client is None or not zone_id:
            return _result(
                self,
                request,
                LiveActionStatus.FAILED,
                "Cloudflare credentials not configured",
                error=f"cf_api_token and cf_zone_id are required, so {self.capability} was not attempted.",
            )
        try:
            await client.delete_zone_custom_rule(zone_id, rule_id, str(params.get("ruleset_id") or "") or None)
            present = await client.zone_custom_rule_present(zone_id, rule_id)
        except Exception as exc:  # noqa: BLE001 - a vendor error is FAILED, never silent
            logger.warning("edge_rule.remove_failed", capability=self.capability, error=str(exc))
            return _result(self, request, LiveActionStatus.FAILED, f"Cloudflare {self.capability} failed", error=str(exc))
        return _result(
            self,
            request,
            LiveActionStatus.SUCCEEDED,
            f"Cloudflare custom rule {rule_id} removed",
            details={
                "verification": "failed" if present else "verified",
                "verification_reason": (
                    "the rule is still in the zone's custom rules" if present else "the rule is gone from the zone's custom rules"
                ),
            },
        )


@apply_contract
class CloudflareBlockFingerprint(_CloudflareRuleAdd):
    vendor_id = "cloudflare"
    capability = "block_fingerprint"
    description = "Block a client's JA4 or JA3 TLS fingerprint at the Cloudflare edge (needs Bot Management)."

    def expression(self, request: LiveActionRequest) -> str:
        return fingerprint_expression(str(request.target or ""))


@apply_contract
class CloudflareAllowFingerprint(_CloudflareRuleRemove):
    vendor_id = "cloudflare"
    capability = "allow_fingerprint"
    description = "Remove a Cloudflare fingerprint block AiSOC made."


@apply_contract
class CloudflareVirtualPatch(_CloudflareRuleAdd):
    vendor_id = "cloudflare"
    capability = "virtual_patch"
    description = "Close one path on one host at the Cloudflare edge until a fix ships."

    def expression(self, request: LiveActionRequest) -> str:
        params = request.params or {}
        methods = params.get("methods")
        return virtual_patch_expression(
            str(params.get("host") or ""),
            str(params.get("path") or ""),
            [str(m) for m in methods] if isinstance(methods, list) else None,
        )


@apply_contract
class CloudflareRemoveVirtualPatch(_CloudflareRuleRemove):
    vendor_id = "cloudflare"
    capability = "remove_virtual_patch"
    description = "Reopen a path a virtual patch closed."


EDGE_RULE_EXECUTORS: tuple[type[LiveActionExecutor], ...] = (
    CloudflareBlockFingerprint,
    CloudflareAllowFingerprint,
    CloudflareVirtualPatch,
    CloudflareRemoveVirtualPatch,
)
