"""Brand-protection and dark-web context survives fusion's enrichment merge.

The enrichment service is stood up as a real HTTP server on loopback answering
``POST /enrich/bulk`` with the JSON its Go types serialise
(``services/enrichment/internal/enricher/types.go``: ``brand_risk``,
``dark_web``, ``sources``), as the Cyble Vision client fills them. Fusion's own
client calls it, and what comes back is what the alert row stores as
``enrichment_data`` and what the API's intel-actions sweep reads.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from app.models.alert import RawAlert
from app.services.alert_enricher import AlertEnricher

RESULTS: list[dict[str, Any]] = [
    {
        "ioc_type": "domain",
        "value": "examp1e-login.com",
        "risk_score": 20,
        "malicious_votes": 0,
        "classification": {},
        "brand_risk": {
            "score": 85,
            "lookalike_of": "example.com",
            "phishing": True,
            "defacement": False,
            "indicators": ["examp1e-login.com"],
        },
        "sources": [{"name": "cyble-vision", "tier": "commercial", "timestamp": "2026-12-22T00:00:00Z", "cached": False}],
    },
    {
        "ioc_type": "domain",
        "value": "example.com",
        "risk_score": 0,
        "malicious_votes": 0,
        "classification": {},
        "dark_web": {"mentions": 3, "sources": ["forum-a"], "categories": ["credential-dump"]},
        "sources": [{"name": "cyble-vision", "tier": "commercial", "timestamp": "2026-12-22T00:00:00Z", "cached": False}],
    },
    {
        "ioc_type": "domain",
        "value": "quiet.example",
        "risk_score": 0,
        "malicious_votes": 0,
        "classification": {},
        "brand_risk": {"score": 0, "lookalike_of": "", "phishing": False, "defacement": False},
        "sources": [],
    },
]


@pytest.fixture
def enrichment_service():
    seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = json.dumps({"results": RESULTS, "total": len(RESULTS), "errors": 0}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


@pytest.mark.asyncio
async def test_brand_and_dark_web_context_reach_the_enrichments(enrichment_service) -> None:
    url, seen = enrichment_service
    alert = RawAlert(tenant_id="11111111-1111-1111-1111-111111111111", title="Phish", domain="examp1e-login.com", source="email")
    enrichments = await AlertEnricher(base_url=url).enrich(alert)
    assert seen and seen[0]["items"][0]["value"] == "examp1e-login.com"

    assert enrichments["brand_risk"] == [
        {
            "value": "examp1e-login.com",
            "ioc_type": "domain",
            "lookalike_of": "example.com",
            "phishing": True,
            "defacement": False,
            "score": 85,
            "providers": ["cyble-vision"],
        }
    ], "a result with no brand signal is not carried"
    assert enrichments["dark_web"] == [
        {
            "value": "example.com",
            "ioc_type": "domain",
            "mentions": 3,
            "categories": ["credential-dump"],
            "sources": ["forum-a"],
            "providers": ["cyble-vision"],
        }
    ]
    assert "threat_intel" not in enrichments or enrichments["threat_intel"]["iocs"] == [], "no TI hit is invented from brand context"
