"""Read explicit actor and source-address dimensions, never titles or search queries."""

import ipaddress
import re
from typing import Any

_PRINCIPAL = re.compile(r"arn:aws(?:-us-gov|-cn)?:(?:iam|sts)::([0-9]{12}):[^\s:]+")
_USERS = ("properties.userPrincipalName", "protoPayload.authenticationInfo.principalEmail", "cx_security.username")


def _single(values: set[str]) -> str | None:
    return next(iter(values)) if len(values) == 1 else None


def case_entities(indicators: list[dict[str, Any]]) -> tuple[str | None, str | None, str | None]:
    """Collapse repeated observations, preserving account context even for multiple AWS principals."""
    actors: set[str] = set()
    addresses: set[str] = set()
    accounts: set[str] = set()
    for indicator in indicators:
        entries = indicator.get("permutations")
        for entry in entries if isinstance(entries, list) else []:
            dims = entry.get("permutation") if isinstance(entry, dict) else None
            if not isinstance(dims, dict):
                continue
            arn = dims.get("userIdentity.arn")
            match = _PRINCIPAL.fullmatch(arn) if isinstance(arn, str) and len(arn) <= 512 else None
            if match:
                accounts.add(match[1])
                actors.add(match[0])
            # A short IAM username is account-local. Never join it to another account by name.
            for key in _USERS:
                value = dims.get(key)
                if isinstance(value, str) and 0 < len(value.strip()) <= 254 and value.isprintable():
                    actors.add(value.strip())
            for key in ("cx_security.source_ip", "Fortigate.srcip"):
                value = dims.get(key)
                if isinstance(value, str) and "%" not in value:
                    try:
                        addresses.add(str(ipaddress.ip_address(value.strip())))
                    except ValueError:
                        continue
    return _single(actors), _single(addresses), _single(accounts)
