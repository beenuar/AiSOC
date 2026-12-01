"""The observed-URL envelope key (`http_url`), per connector (issue #2139).

A retro-hunt can only match a URL indicator against the lake if some
connector put the URL a user actually touched onto the canonical envelope.
The key is deliberately NOT `url`: three connectors (ExtraHop, GitLab,
Vectra) already emit `url` meaning *console permalink* — a link to the
vendor's own UI — and a permalink in an observed-URL column is junk that
reads as telemetry. `http_url` carries exactly one meaning: the URL the
vendor says was visited, clicked, or served, taken from the field the
vendor's published contract gives that meaning, and absent when the vendor
record carries none.

Per-vendor sources, each from the vendor's published schema:

* Netskope — alert/event field ``url``: "URL of the application that the
  user visited as provided by the log or data plane traffic"
  (docs.netskope.com, REST API events-and-alerts response descriptions).
* Mimecast — TTP URL Protect ``get-logs`` field ``url``: the clicked URL.
* Proofpoint TAP — SIEM ``threatsInfoMap[].threat`` is "the artifact which
  was condemned by Proofpoint: the malicious URL, hash of the attachment
  threat, or email address of the impostor sender", discriminated by
  ``threatType``; only ``threatType == "url"`` rows carry a URL there.
  ``threatUrl`` is a TAP *dashboard permalink* and must never be emitted.
* Cisco Umbrella — Reporting v2 ``/activity`` proxy records carry ``url``;
  DNS records carry only ``domain``.
* Cisco Meraki — appliance security events carry ``uri`` (the URI of the
  scanned file / destination).

Scoped out, with the reasons recorded where a reader will look for them:
Zscaler's one pullable feed is the ZIA admin audit log report, which is
policy-change records with no web-transaction URL (the connector's own
module docstring documents that ZIA publishes no pull API for web traffic);
ExtraHop / GitLab / Vectra ``url`` values are console permalinks.
"""

from __future__ import annotations

from app.connectors.cisco_meraki import CiscoMerakiConnector
from app.connectors.cisco_umbrella import CiscoUmbrellaConnector
from app.connectors.mimecast import MimecastConnector
from app.connectors.netskope import NetskopeConnector
from app.connectors.proofpoint import ProofpointConnector

_PERMALINK = "https://threatinsight.proofpoint.com/12345/threat/email/abcdef"


# ── Netskope ────────────────────────────────────────────────────────────────


def _netskope() -> NetskopeConnector:
    return NetskopeConnector(tenant_url="https://tenant.goskope.example", api_token="t")


def test_netskope_emits_the_visited_url_when_the_alert_carries_one() -> None:
    env = _netskope().normalize(
        {
            "alert_name": "Malware detected",
            "alert_type": "malware",
            "severity": "high",
            "_id": "a-1",
            "user": "alice@example.invalid",
            "srcip": "10.0.0.7",
            "timestamp": "2026-11-30T10:00:00Z",
            "url": "www.evil.example.invalid/shard/s231/payload.exe",
        }
    )
    # The raw string the vendor published — Netskope URLs often carry no
    # scheme, and prepending one would be inventing data the vendor did not
    # send. Exact-match semantics are documented at the sweep.
    assert env["http_url"] == "www.evil.example.invalid/shard/s231/payload.exe"


def test_netskope_emits_no_url_when_the_alert_has_none() -> None:
    env = _netskope().normalize(
        {"alert_name": "Compromised credential", "alert_type": "compromised_credential", "_id": "a-2", "user": "bob@example.invalid"}
    )
    assert "http_url" not in env


# ── Mimecast ────────────────────────────────────────────────────────────────


def _mimecast() -> MimecastConnector:
    return MimecastConnector(region="eu", client_id="c", client_secret="s")


def test_mimecast_emits_the_clicked_url() -> None:
    env = _mimecast().normalize({"url": "https://phish.example.invalid/login", "action": "blocked", "category": "phishing", "id": "m-1"})
    assert env["http_url"] == "https://phish.example.invalid/login"


def test_mimecast_emits_no_url_when_the_log_has_none() -> None:
    env = _mimecast().normalize({"action": "blocked", "category": "phishing", "id": "m-2"})
    assert "http_url" not in env


# ── Proofpoint TAP ──────────────────────────────────────────────────────────


def _proofpoint() -> ProofpointConnector:
    return ProofpointConnector(service_principal="p", service_secret="s")


def test_proofpoint_emits_the_condemned_url_from_threats_info_map() -> None:
    env = _proofpoint().normalize(
        {
            "GUID": "g-1",
            "subject": "Invoice",
            "sender": "mal@example.invalid",
            "recipients": ["victim@example.invalid"],
            "senderIP": "203.0.113.5",
            "messageTime": "2026-11-30T10:00:00Z",
            "threatsInfoMap": [
                # An attachment threat first, so the test proves type
                # discrimination rather than first-element luck.
                {"threatType": "attachment", "threat": "b" * 64, "classification": "malware", "threatUrl": _PERMALINK},
                {"threatType": "url", "threat": "https://evil.example.invalid/doc", "classification": "phish", "threatUrl": _PERMALINK},
            ],
        }
    )
    assert env["http_url"] == "https://evil.example.invalid/doc"


def test_proofpoint_never_emits_the_dashboard_permalink() -> None:
    """`threatUrl` is a link to the TAP console, not an observed URL."""
    env = _proofpoint().normalize(
        {
            "GUID": "g-2",
            "subject": "Invoice",
            "threatsInfoMap": [
                {"threatType": "attachment", "threat": "c" * 64, "classification": "malware", "threatUrl": _PERMALINK},
            ],
        }
    )
    assert "http_url" not in env
    assert _PERMALINK not in str(env.get("http_url", ""))


def test_proofpoint_threat_type_is_matched_case_insensitively() -> None:
    """The SIEM API has published both `url` and `URL` across doc versions."""
    env = _proofpoint().normalize(
        {
            "GUID": "g-3",
            "threatsInfoMap": [{"threatType": "URL", "threat": "https://evil.example.invalid/x", "classification": "phish"}],
        }
    )
    assert env["http_url"] == "https://evil.example.invalid/x"


# ── Cisco Umbrella ──────────────────────────────────────────────────────────


def _umbrella() -> CiscoUmbrellaConnector:
    return CiscoUmbrellaConnector(api_key="k", api_secret="s")


def test_umbrella_emits_the_proxy_url_when_the_record_carries_one() -> None:
    env = _umbrella().normalize(
        {
            "verdict": "blocked",
            "domain": "evil.example.invalid",
            "url": "https://evil.example.invalid/malware.js",
            "internalIp": "10.1.1.9",
            "id": "u-1",
        }
    )
    assert env["http_url"] == "https://evil.example.invalid/malware.js"


def test_umbrella_dns_records_carry_no_url_and_none_is_invented() -> None:
    env = _umbrella().normalize({"verdict": "blocked", "domain": "evil.example.invalid", "id": "u-2"})
    assert "http_url" not in env


# ── Cisco Meraki ────────────────────────────────────────────────────────────


def _meraki() -> CiscoMerakiConnector:
    return CiscoMerakiConnector(region="global", organization_id="123456", api_key="k")


def test_meraki_emits_the_scanned_uri() -> None:
    env = _meraki().normalize(
        {"ts": "2026-11-30T10:00:00Z", "eventType": "File Scanned", "uri": "http://evil.example.invalid/drop.exe", "row_id": "r-1"}
    )
    assert env["http_url"] == "http://evil.example.invalid/drop.exe"
    # The pre-existing `url` envelope key stays for whatever reads it today.
    assert env["url"] == "http://evil.example.invalid/drop.exe"


def test_meraki_emits_no_url_for_an_event_without_a_uri() -> None:
    env = _meraki().normalize({"ts": "2026-11-30T10:00:00Z", "eventType": "IDS Alert", "row_id": "r-2"})
    assert "http_url" not in env
