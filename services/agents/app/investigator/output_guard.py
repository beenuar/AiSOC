"""Instructions in a model's OWN output: the check behind prompt infection.

Evidence is fenced and scanned on the way into a prompt
(``app.prompting.envelope``); this is the other side. An agent that read a
poisoned alert can repeat the attacker's instructions in what it writes,
and what it writes is what the next agent, or the next person, reads. The
auto-triage ledger quarantines a verdict that trips this
(``ledger.persist_auto_triage``), and the report writer rejects a narrative
that does for its deterministic fallback.
"""

from __future__ import annotations

from typing import Any


def output_infection(rationale: str, findings: list[str] | None, proposed_actions: list[dict[str, Any]] | None) -> list[str]:
    """High-severity injection signals in a model's OWN output, as ``kind`` names.

    Evidence is fenced and scanned on the way into a prompt; this is the
    other side. An agent that read a poisoned alert can write the attacker's
    instructions into its rationale or its recommended actions, and stored on
    the alert that text is what the next agent reads. Only high-severity
    signals count: they are the ones the guard trusts enough to demote on.
    A verdict that quotes an injection payload it found is caught too, on
    purpose: the quote reaches the next agent all the same, and an alert
    that carried a payload is one a person should look at.
    """
    # Imported here: the envelope module reaches the ledger through its own
    # imports, so a module-level import is circular for some import orders.
    from app.prompting.envelope import PromptInjectionGuard  # noqa: PLC0415

    verdict = PromptInjectionGuard().scan(
        {"rationale": rationale or "", "findings": list(findings or []), "proposed_actions": list(proposed_actions or [])}
    )
    return sorted({s.kind for s in verdict.signals if s.severity == "high"})
