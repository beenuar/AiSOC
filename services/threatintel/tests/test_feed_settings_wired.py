"""Feed settings the service documents are the ones its clients use.

`CISA_KEV_URL`, `OTX_BASE_URL` and `MISP_VERIFY_SSL` were declared and read
by nothing: the KEV client always fetched cisa.gov, so an air-gapped
deployment could not point it at a mirror (and the air-gap check judged the
hard-coded public host, so the feed was simply skipped), OTX always called
the public host, and MISP always verified TLS. `CISA_POLL_INTERVAL`, the
documented legacy name for the KEV poll interval, was a separate field that
nothing read.
"""

from __future__ import annotations

import pytest
from app.clients import cisa_kev
from app.clients.cisa_kev import kev_client_from_settings
from app.config import Settings


def test_a_mirror_is_used_alone() -> None:
    client = kev_client_from_settings("https://mirror.internal/kev.json")
    assert client._url == "https://mirror.internal/kev.json"  # noqa: SLF001
    assert client._fallback_url is None  # noqa: SLF001


def test_the_public_default_keeps_its_fallback() -> None:
    client = kev_client_from_settings(Settings().CISA_KEV_URL)
    assert client._url == cisa_kev._KEV_URL  # noqa: SLF001
    assert client._fallback_url == cisa_kev._KEV_FALLBACK_URL  # noqa: SLF001


def test_the_legacy_poll_interval_name_is_honoured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CISA_POLL_INTERVAL", "3600")
    monkeypatch.delenv("CISA_KEV_POLL_INTERVAL", raising=False)
    assert Settings().CISA_KEV_POLL_INTERVAL == 3600


def test_the_service_builds_its_clients_from_the_settings() -> None:
    from pathlib import Path

    main = (Path(__file__).resolve().parents[1] / "app" / "main.py").read_text(encoding="utf-8")
    assert "verify_ssl=settings.MISP_VERIFY_SSL" in main
    assert "base_url=settings.OTX_BASE_URL" in main
    assert "kev_client_from_settings(settings.CISA_KEV_URL)" in main
    assert '_airgap_check_feed_url("cisa-kev", settings.CISA_KEV_URL)' in main
