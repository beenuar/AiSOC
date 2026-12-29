"""Path segments are folded into templates without a slow regex on request data."""

from __future__ import annotations

import time

from app.services.shadow_apis import segment, template


def test_an_email_segment_is_folded() -> None:
    assert segment("a@b.co") == "{email}"
    assert segment("first.last@mail.example.com") == "{email}"


def test_what_is_not_an_email_stays() -> None:
    for value in ("a@b", "a@.co", "a@b.", "@b.co", "a@b..co", "users"):
        assert segment(value) != "{email}", value


def test_a_crafted_segment_is_read_in_linear_time() -> None:
    # The shape CodeQL flagged: '!@!.' then many '!.', made to fail only at the
    # last character. The old pattern backtracked polynomially on it, and
    # request paths are attacker-controlled.
    crafted = "!@!." + "!." * 20_000 + "@"
    started = time.perf_counter()
    assert segment(crafted) == crafted
    assert time.perf_counter() - started < 0.5


def test_templates_still_fold_emails_inside_paths() -> None:
    assert template("/v1/users/ann@example.com/keys?x=1") == "/v1/users/{email}/keys"
