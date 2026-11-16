"""SEC-4: inbox_itsm HMAC verification is fail-closed outside dev."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints.inbox_itsm import _verify_hmac


def test_unsigned_token_refused_outside_dev(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("AISOC_INBOX_ALLOW_UNSIGNED", raising=False)
    with pytest.raises(HTTPException) as ei:
        _verify_hmac(secret=None, raw_body=b"{}", signature_header=None)
    assert ei.value.status_code == 503


def test_unsigned_token_allowed_in_dev(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "dev")
    _verify_hmac(secret=None, raw_body=b"{}", signature_header=None)  # no raise


def test_unsigned_token_allowed_with_explicit_opt_in(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.setenv("AISOC_INBOX_ALLOW_UNSIGNED", "1")
    _verify_hmac(secret=None, raw_body=b"{}", signature_header=None)  # no raise


def test_signed_token_still_verified():
    import hashlib
    import hmac as _hmac

    body = b'{"issue": {"key": "ABC-1"}}'
    sig = _hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    _verify_hmac(secret="s3cret", raw_body=body, signature_header=f"sha256={sig}")
    with pytest.raises(HTTPException) as ei:
        _verify_hmac(secret="s3cret", raw_body=body, signature_header="sha256=deadbeef")
    assert ei.value.status_code == 401
