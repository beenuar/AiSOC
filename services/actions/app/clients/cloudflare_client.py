"""
Cloudflare client for IP block, IP allow, and DNS sinkholing.

Cloudflare exposes three orthogonal block / allow surfaces and the
AiSOC playbook layer wants all three:

1. **Zone-level WAF custom rules** — block IPs from reaching a
   specific domain. Most surgical; what marketing teams want when a
   single tenant is under attack.
2. **Account-level lists + custom rules** — block IPs across every
   zone in the account. What enterprise teams want when an IP is
   bad full-stop.
3. **Cloudflare Gateway DNS policies** — sinkhole an outbound
   domain across the corporate device fleet. The "DNS firewall"
   half of Phase 3.2.

This client implements (1) via the rulesets API and (3) via the
Gateway API. (2) shares the rulesets API with (1) and is exposed
through ``block_ip(scope="account")``. We deliberately do not
implement Cloudflare's "Zone Settings → IP Access Rules" endpoint
because it is the *legacy* surface that Cloudflare is migrating
away from; using rulesets keeps us forward-compatible.

Credentials expected in ``ActionRequest.parameters``:

* ``cf_api_token``    — bearer token. Either an account-scoped
                        token for account-wide blocks or a
                        zone-scoped token for domain-level blocks.
* ``cf_account_id``   — account ID (required for Gateway DNS and
                        account-level WAF).
* ``cf_zone_id``      — zone ID (required for zone-level WAF).
* ``cf_block_list_id``— Gateway destination list to add domains
                        to (must already exist; AiSOC never
                        creates it).
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import structlog

logger = structlog.get_logger()

_BASE = "https://api.cloudflare.com/client/v4"


class CloudflareError(RuntimeError):
    """Raised when Cloudflare returns ``success: false``."""


class CloudflareClient:
    """Async wrapper over Cloudflare REST APIs for AiSOC block actions."""

    def __init__(self, api_token: str) -> None:
        self._token = api_token

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    @staticmethod
    def _unwrap(resp: httpx.Response) -> dict[str, Any]:
        """Cloudflare wraps every payload in ``{success, errors, result}``.

        We unwrap so the executor logs the relevant ``result`` block
        rather than a noisy envelope, and surface ``success: false``
        as a ``CloudflareError`` so the executor's try/except path
        captures the right exception type.
        """
        resp.raise_for_status()
        body = resp.json()
        if not body.get("success", False):
            raise CloudflareError(f"Cloudflare API error: {body.get('errors')}")
        return body.get("result") or {}

    # Zone custom rules live in the ``http_request_firewall_custom`` phase
    # entry point ruleset. The documented single-rule operations address the
    # ruleset by its id, so the id is read first:
    #   GET    /zones/{zone_id}/rulesets/phases/{phase}/entrypoint
    #   POST   /zones/{zone_id}/rulesets/{ruleset_id}/rules
    #   DELETE /zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}
    #   POST   /zones/{zone_id}/rulesets   (when the zone has no entry point yet)
    #   https://developers.cloudflare.com/ruleset-engine/rulesets-api/add-rule/
    #   https://developers.cloudflare.com/ruleset-engine/rulesets-api/delete-rule/
    #   https://developers.cloudflare.com/ruleset-engine/rulesets-api/create/
    # Adding a rule answers with the whole ruleset, not the rule, so each rule
    # AiSOC adds carries a ``ref`` of its own ("a user-defined external
    # identifier that must be unique for each rule in a ruleset") and the new
    # rule's id is read back by that ref. Taking ``result.id`` would be the
    # ruleset's id, and a later delete would address the wrong object.
    _CUSTOM_PHASE = "http_request_firewall_custom"

    async def _entrypoint(self, client: httpx.AsyncClient, zone_id: str) -> dict[str, Any] | None:
        """The zone's custom-rules entry point ruleset, or ``None`` when it has none yet."""
        url = f"{_BASE}/zones/{zone_id}/rulesets/phases/{self._CUSTOM_PHASE}/entrypoint"
        resp = await client.get(url, headers=self._headers())
        if resp.status_code == 404:
            return None
        return self._unwrap(resp)

    async def add_zone_custom_rule(self, zone_id: str, expression: str, description: str, *, action: str = "block") -> dict[str, Any]:
        """Add one custom rule to the zone and return ``{ruleset_id, rule_id, ref}``."""
        ref = f"aisoc-{uuid.uuid4().hex}"
        rule = {"action": action, "expression": expression, "description": description, "enabled": True, "ref": ref}
        async with httpx.AsyncClient(timeout=30.0) as client:
            entrypoint = await self._entrypoint(client, zone_id)
            if entrypoint is None:
                resp = await client.post(
                    f"{_BASE}/zones/{zone_id}/rulesets",
                    headers=self._headers(),
                    json={"name": "default", "kind": "zone", "phase": self._CUSTOM_PHASE, "rules": [rule]},
                )
            else:
                resp = await client.post(f"{_BASE}/zones/{zone_id}/rulesets/{entrypoint['id']}/rules", headers=self._headers(), json=rule)
            ruleset = self._unwrap(resp)
        added = next((r for r in ruleset.get("rules") or [] if r.get("ref") == ref), None)
        if added is None or not added.get("id"):
            raise CloudflareError("Cloudflare accepted the rule but the ruleset it returned does not contain it")
        return {"ruleset_id": ruleset.get("id"), "rule_id": added["id"], "ref": ref}

    async def delete_zone_custom_rule(self, zone_id: str, rule_id: str, ruleset_id: str | None = None) -> dict[str, Any]:
        """Delete one custom rule. Resolves the entry point ruleset when its id is not known."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            if not ruleset_id:
                entrypoint = await self._entrypoint(client, zone_id)
                if entrypoint is None:
                    raise CloudflareError(f"zone {zone_id} has no custom rules, so rule {rule_id} cannot be there")
                ruleset_id = str(entrypoint["id"])
            resp = await client.delete(f"{_BASE}/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}", headers=self._headers())
            self._unwrap(resp)
        return {"success": True, "rule_id": rule_id, "ruleset_id": ruleset_id}

    async def zone_custom_rule_present(self, zone_id: str, rule_id: str) -> bool:
        """Whether the zone's custom rules still contain ``rule_id``. The verification read."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            entrypoint = await self._entrypoint(client, zone_id)
        if entrypoint is None:
            return False
        return any(r.get("id") == rule_id for r in entrypoint.get("rules") or [])

    async def block_ip_zone(self, ip: str, zone_id: str, description: str = "AiSOC block") -> dict[str, Any]:
        """Add a zone-level WAF custom rule that blocks ``ip``."""
        added = await self.add_zone_custom_rule(zone_id, f"(ip.src eq {ip})", description)
        logger.info("cloudflare.block_ip_zone.success", ip=ip, zone_id=zone_id)
        return {
            "success": True,
            "action": "block_ip",
            "ip": ip,
            "zone_id": zone_id,
            "rule_id": added["rule_id"],
            "ruleset_id": added["ruleset_id"],
        }

    async def unblock_ip_zone(self, rule_id: str, zone_id: str, ruleset_id: str | None = None) -> dict[str, Any]:
        """Remove a WAF custom rule by rule_id."""
        await self.delete_zone_custom_rule(zone_id, rule_id, ruleset_id)
        logger.info("cloudflare.unblock_ip_zone.success", rule_id=rule_id, zone_id=zone_id)
        return {"success": True, "action": "unblock_ip", "rule_id": rule_id}

    async def sinkhole_domain(self, domain: str, account_id: str, list_id: str) -> dict[str, Any]:
        """Append ``domain`` to a Cloudflare Gateway destination list.

        The list must already be attached to a Gateway "Block" DNS
        policy (security teams own the policy layer; we just feed
        domains to its target list).
        """
        async with httpx.AsyncClient(timeout=30.0) as client:
            url = f"{_BASE}/accounts/{account_id}/gateway/lists/{list_id}/items"
            payload = {
                "append": [{"value": domain}],
                "remove": [],
            }
            resp = await client.patch(url, headers=self._headers(), json=payload)
            result = self._unwrap(resp)
            logger.info("cloudflare.sinkhole_domain.success", domain=domain, list_id=list_id)
            return {
                "success": True,
                "action": "block_domain",
                "domain": domain,
                "list_id": list_id,
                "result": result,
            }

    async def unsinkhole_domain(self, domain: str, account_id: str, list_id: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            url = f"{_BASE}/accounts/{account_id}/gateway/lists/{list_id}/items"
            payload = {
                "append": [],
                "remove": [domain],
            }
            resp = await client.patch(url, headers=self._headers(), json=payload)
            result = self._unwrap(resp)
            logger.info("cloudflare.unsinkhole_domain.success", domain=domain, list_id=list_id)
            return {
                "success": True,
                "action": "unblock_domain",
                "domain": domain,
                "list_id": list_id,
                "result": result,
            }

    # ------------------------------------------------------------------
    # Wave-2 Phase 6.1: Gateway URL lists
    # ------------------------------------------------------------------
    #
    # `sinkhole_domain` above feeds a DOMAIN-typed Gateway list. A URL list
    # is the same endpoint against a list whose type is URL, which is what
    # contains a single phishing page without taking down everything else
    # on the host.
    #
    # Reference, fetched before these were written:
    #   https://developers.cloudflare.com/api/resources/zero_trust/subresources/gateway/subresources/lists/methods/edit/
    #   https://developers.cloudflare.com/cloudflare-one/traffic-policies/lists/

    async def _edit_gateway_list(self, account_id: str, list_id: str, *, append: list[str], remove: list[str]) -> dict[str, Any]:
        """PATCH a Gateway list incrementally.

        Incremental rather than replace: two concurrent containments that
        each read, modify and write a shared list lose one of the two
        entries, and the losing action still reports success.
        """
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.patch(
                f"{_BASE}/accounts/{account_id}/gateway/lists/{list_id}/items",
                headers=self._headers(),
                json={"append": [{"value": value} for value in append], "remove": remove},
            )
            return self._unwrap(resp)

    async def block_url(self, url: str, account_id: str, list_id: str) -> dict[str, Any]:
        result = await self._edit_gateway_list(account_id, list_id, append=[url], remove=[])
        logger.info("cloudflare.block_url.success", url=url, list_id=list_id)
        return {"success": True, "action": "block_url", "url": url, "list_id": list_id, "result": result}

    async def allow_url(self, url: str, account_id: str, list_id: str) -> dict[str, Any]:
        result = await self._edit_gateway_list(account_id, list_id, append=[], remove=[url])
        logger.info("cloudflare.allow_url.success", url=url, list_id=list_id)
        return {"success": True, "action": "allow_url", "url": url, "list_id": list_id, "result": result}

    async def get_gateway_list_items(self, account_id: str, list_id: str) -> list[str]:
        """Read a Gateway list's entries back. The probe for the arms above."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(
                f"{_BASE}/accounts/{account_id}/gateway/lists/{list_id}/items",
                headers=self._headers(),
            )
            result = self._unwrap(resp)
        rows = result if isinstance(result, list) else (result or {}).get("result") or []
        return [str(row.get("value")) for row in rows if isinstance(row, dict) and row.get("value")]
