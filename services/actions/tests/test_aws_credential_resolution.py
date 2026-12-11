"""Keys stored on an AWS connector reach the AWS response verbs.

The AWS executors are registered as vendor ``aws`` and read
``aws_access_key_id`` / ``aws_secret_access_key`` / ``aws_region``. The
connector a tenant saves for AWS (``aws_cloudtrail``, ``aws_guardduty``,
``aws_security_hub``) stores ``access_key`` / ``secret_key`` / ``region``.
``resolve_params`` had a translation for ``aws_security_groups`` only, and
drops any field its map does not name, so a tenant that had configured keys
still saw every AWS verb end "credentials not configured".
"""

from __future__ import annotations

from app.services.credential_resolver import resolve_params


def test_connector_keys_translate_to_the_aws_executor_params() -> None:
    params = resolve_params(
        "aws",
        {"access_key": "AKIAEXAMPLE0000000001", "secret_key": "unit-test-placeholder", "region": "us-east-1"},
    )

    assert params["aws_access_key_id"] == "AKIAEXAMPLE0000000001"
    assert params["aws_secret_access_key"] == "unit-test-placeholder"
    assert params["aws_region"] == "us-east-1"


def test_a_connector_with_blank_keys_contributes_none() -> None:
    """Blank keys mean "use the runtime identity"; they must not arrive as empty strings that look configured."""
    params = resolve_params("aws", {"access_key": "", "secret_key": "", "region": "eu-west-1"})

    assert not params.get("aws_access_key_id")
    assert not params.get("aws_secret_access_key")
    assert params["aws_region"] == "eu-west-1"
