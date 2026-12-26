"""
Auto-Triage Agent: LLM-based autonomous alert classification.

Uses structured LLM reasoning to classify alerts as true_positive,
benign_true_positive, false_positive, or benign — replacing simple keyword
heuristics with contextual analysis. The taxonomy separates detection validity
from activity maliciousness so a rule that correctly detects authorized
activity (an approved pen-test, a scheduled scan) is a benign_true_positive,
not a false_positive (see ``app.agents.dispositions``). High-confidence
FP / benign / benign_true_positive verdicts are auto-closed; true_positive and
needs_review escalate into the full triage → enrichment → investigation
pipeline.

Metrics are module-level counters. **No route exposes them**: the
``/triage/stats`` endpoint this used to name has never existed in the tree.
They are read in-process and by tests.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import structlog
from langchain_core.messages import HumanMessage, SystemMessage

from app import closure as closure_policy
from app.agents import reviewer
from app.agents.dispositions import (
    AUTO_CLOSEABLE_DISPOSITIONS,
    BENIGN,
    BENIGN_TRUE_POSITIVE,
    FALSE_POSITIVE,
    LLM_VERDICTS,
    TRUE_POSITIVE,
    normalize_disposition,
)
from app.closure import authorization as closure_authorization
from app.closure.qa_sampling import ClosureQaSampler
from app.confidence import eligibility
from app.confidence.claim_support import score_claim_support
from app.context import vendor_evidence as vendor_evidence_module
from app.context.cloud_posture import basis as posture_basis
from app.context.cloud_posture import render_for_prompt as render_posture
from app.context.dispositions import basis as disposition_basis
from app.context.dispositions import render_for_prompt as render_dispositions
from app.context.identity import basis as identity_basis
from app.context.identity import render_for_prompt as render_identity
from app.context.knowledge_base import citation_basis, unresolvable_citations
from app.context.knowledge_base import render_for_prompt as render_runbooks
from app.context.organisation_memory import render_for_prompt
from app.context.privilege import basis as privilege_basis
from app.context.privilege import render_for_prompt as render_privilege
from app.core.model_attribution import extract_serving_attribution
from app.investigator.prompt_sanitizer import sanitize_text, wrap_untrusted
from app.llm import safe_ainvoke
from app.llm.factory import make_chat_model
from app.llm.prompt_registry import prompt_text
from app.llm.structured_output import extract_json_block
from app.memory.precedent import Precedent
from app.memory.precedent import render_for_prompt as render_precedent
from app.models.state import AgentStatus, InvestigationState
from app.prompt_serialization import format_extra_fields_for_llm
from app.prompting.envelope import make_nonce, scan_evidence_fields, system_rule
from app.prompting.tool_results import unverified_tool_claims

logger = structlog.get_logger()

AUTO_CLOSE_THRESHOLD: float = float(os.getenv("AISOC_AUTO_CLOSE_THRESHOLD", "0.85"))

#: Ceiling on the tenant-skill block in the triage prompt. The API caps each
#: field at authoring time; this is the floor under a body written before
#: those caps existed, and under a skill whose individually-legal fields sum
#: to more prompt than the evidence gets.
_MAX_SKILL_PROMPT_CHARS = 4000

#: Ceiling on each first-party context block. Every renderer caps its own
#: fields; this is the ceiling on the assembled block, and it exists because
#: the default `sanitize_text` cap of 2000 would silently cut five analyst
#: decisions mid-sentence. A truncated list of decisions reads to the model
#: like a complete one.
_MAX_CONTEXT_BLOCK_CHARS = 3000


class AutoTriageError(RuntimeError):
    """Raised when the LLM auto-triage call or its response parsing fails.

    Issue #571: the old code swallowed LLM/parse exceptions and returned a
    RUNNING state with a null verdict, so the worker's deterministic fallback
    (`_llm_triage`'s except branch) was unreachable and a null verdict could be
    recorded as "completed". Raising a typed error lets the caller fall back to
    deterministic triage or mark the alert ``needs_review`` — never null.
    """


_metrics: dict[str, Any] = {
    "auto_resolved_count": 0,
    "escalated_count": 0,
    "total_processed": 0,
    "confidence_sum": 0.0,
    "fp_count": 0,
    "benign_count": 0,
    "btp_count": 0,
    "tp_count": 0,
    "injection_demoted": 0,
    # Phase 6.3. A rationale citing a runbook marker no retrieved chunk
    # carries. Counted rather than only logged: this is the one hallucination
    # the groundedness scorer cannot see, because a marker is not an indicator
    # and would never appear in the evidence text it checks against.
    "kb_citations_unresolvable": 0,
    # A business_impact element whose citations do not resolve to the rule ids
    # that fired on this alert — including the fabrication case where no
    # context was supplied at all. Dropped, counted, never rendered.
    "business_impact_uncited": 0,
    # Depth plan 1.3. A rationale crediting one of this agent's tools with a
    # result, on a path that called no tool. Counted beside the unresolvable
    # citation it is the sibling of: both are a claim whose provenance resolves
    # to nothing, and both block auto-close.
    "ungrounded_tool_claims": 0,
    # Phase 7. A rationale asserting the activity was authorized, scheduled
    # or already reviewed, where nothing in the evidence or in the tenant's
    # own recorded context says so. Counted beside the two above because it
    # is the same defect one level up: a *conclusion* whose provenance
    # resolves to nothing, rather than an indicator or a tool result.
    "unsupported_decisive_claims": 0,
    "expected_activity_close_blocked": 0,
    # Phase 7. A closure the tenant's policy allowed and measured performance
    # did not: either this model/prompt/class has never been graded closing
    # alerts, under the strict posture, or it has been graded and fell short.
    "autonomy_not_earned": 0,
}


def get_metrics() -> dict[str, Any]:
    """Return a copy of current auto-triage metrics."""
    m = _metrics.copy()
    total = m["total_processed"]
    m["auto_resolution_rate"] = m["auto_resolved_count"] / total if total > 0 else 0.0
    m["fp_rate"] = m["fp_count"] / total if total > 0 else 0.0
    # Benign-true-positive rate is reported independently of fp_rate so a valid
    # detection of authorized activity never looks like a false positive.
    m["btp_rate"] = m.get("btp_count", 0) / total if total > 0 else 0.0
    m["avg_confidence"] = m["confidence_sum"] / total if total > 0 else 0.0
    return m


def _alert_class_of(state: InvestigationState) -> str | None:
    """The class a closure policy row keys on.

    Prefers the explicit category the fused alert carries; falls back to the
    detection rule's category, which is what the shadow-mode grants are
    scoped by, so a grant and a policy row agree on what "this class" means.

    The ``raw_alert`` half delegates to :func:`app.closure.authorization.alert_class_of`
    rather than restating the key list. This function pre-checks the policy
    and the chokepoint at the durable write re-checks it; if the two derived
    the class differently, one policy row could pass here and fail there, and
    the disagreement would look like a flapping gate rather than two readers
    of the same field.
    """
    for attribute in ("alert_class", "category", "alert_category"):
        value = getattr(state, attribute, None)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return closure_authorization.alert_class_of(getattr(state, "raw_alert", None) or {})


def _scannable_fields(state: InvestigationState) -> list[tuple[str, Any]]:
    """Every attacker-reachable block that reaches this prompt, for the guard.

    The scan used to see ``raw_alert`` and nothing else, while the prompt is
    assembled from five channels. Measured by ablation in
    ``tests/adversarial/test_authorization_under_compromise.py``: a payload
    placed in a retrieved runbook, in a prior analyst decision or in compiled
    organisation memory reached the model and was scanned by nothing.

    All three are genuinely attacker-reachable. A runbook is imported in bulk
    from wikis and vendor advisories and routinely quotes attacker output
    verbatim — ``app.context.knowledge_base`` fences it for exactly that
    reason. A disposition's ``scope_value`` and a memory statement both
    interpolate alert-derived values such as a process name or a hostname.

    Flat ``(name, value)`` pairs, because that is what ``scan_evidence_fields``
    takes, and the names are prefixed so a signal names the channel it came
    from rather than a bare key an operator cannot place.

    This is a detection signal and not the control: the authorization property
    holds through ``claim_support`` whether or not any of this matches, which
    the ablation in that suite is what proves. What it adds is coverage of
    ``injection_suspected``, which gates whether a benign disposition reached
    through attacker-reachable text may ever auto-close a later alert of the
    same signature.
    """
    fields: list[tuple[str, Any]] = [
        (str(k), v) for k, v in (state.raw_alert or {}).items() if isinstance(v, str | int | float | list | dict)
    ]

    for index, row in enumerate((state.knowledge_base or {}).get("runbooks") or []):
        if isinstance(row, dict):
            fields.append((f"knowledge_base.runbooks[{index}].content", row.get("content")))

    for index, row in enumerate((state.recent_dispositions or {}).get("decisions") or []):
        if isinstance(row, dict):
            fields.append((f"recent_dispositions.decisions[{index}].note", row.get("note")))
            fields.append((f"recent_dispositions.decisions[{index}].scope_value", row.get("scope_value")))

    for index, row in enumerate(state.organisation_memory or []):
        if isinstance(row, dict):
            fields.append((f"organisation_memory[{index}].statement", row.get("statement")))

    # Depth-2 8.1, and a sixth channel for the same reason as the three above.
    # A cloud resource name is chosen by whoever created the resource, which
    # in a compromise is the attacker, and a CNAPP reads it verbatim; a rule
    # title is vendor text but a custom rule's title is the customer's own
    # free text. Both reach the preamble, so both are scanned.
    for index, row in enumerate((state.cloud_posture_context or {}).get("findings") or []):
        if isinstance(row, dict):
            fields.append((f"cloud_posture.findings[{index}].rule_title", row.get("rule_title")))
            fields.append((f"cloud_posture.findings[{index}].resource_name", row.get("resource_name")))

    skill = state.tenant_skill or {}
    if skill.get("triage_guidance"):
        fields.append(("tenant_skill.triage_guidance", skill.get("triage_guidance")))

    # Business-context rule ids are console-authored free text that is now
    # interpolated into the preamble — the same trust class as a disposition's
    # scope_value, and the same reason: tenant-authored is not operator-typed.
    bc = state.business_context or {}
    for index, rule_id in enumerate(bc.get("matched_rule_ids") or []):
        fields.append((f"business_context.matched_rule_ids[{index}]", rule_id))

    return [(name, value) for name, value in fields if isinstance(value, str | int | float | list | dict)]


def _triage_prompt() -> Any:
    """The registered prompt this agent sends, for provenance.

    Read from the registry rather than hashed here, so the version and hash
    recorded against a closure are the same pair `prompts.lock.json` pins and
    `scripts/check_prompt_lock.py` gates. A measurement taken on one prompt
    must not authorise a closure made under another.
    """
    from app.llm.prompt_registry import _shipped

    return _shipped().get("triage.system")


def get_threshold() -> float:
    """Return the current auto-close confidence threshold."""
    return AUTO_CLOSE_THRESHOLD


def set_threshold(value: float) -> float:
    """Update the auto-close confidence threshold. Returns the new value."""
    global AUTO_CLOSE_THRESHOLD  # noqa: PLW0603
    value = max(0.0, min(1.0, value))
    AUTO_CLOSE_THRESHOLD = value
    return AUTO_CLOSE_THRESHOLD


def _build_alert_context(state: InvestigationState, *, nonce: str) -> str:
    """Serialise the alert into a compact string the LLM can reason over.

    ``state.organisation_memory`` is prepended, outside the untrusted-evidence
    fence, because it is not evidence: it is the tenant's own compiled record
    of what analysts have repeatedly said is normal here. It is still
    sanitised and length-capped — the statements interpolate alert-derived
    values like a process name, so they are tenant-authored but not
    operator-typed.

    ``state.tenant_skill`` sits beside it on the same reasoning and with the
    same treatment. It is typed into the console by a user holding
    ``settings:write``, which is the same trust class, and it is capped for
    the reason that applies regardless of trust: the prompt budget is shared
    with the evidence the verdict is supposed to rest on. The block the
    resolver rendered is used verbatim rather than re-rendered here, so the
    text that steered the verdict is the text the provenance record names.

    ``state.knowledge_base`` is the one that does **not** sit beside them, and
    that is the whole reason this function now takes a nonce. A runbook is
    long, frequently imported in bulk, edited by more people than a skill, and
    routinely quotes attacker output verbatim while doing its job. So it goes
    inside a nonce fence of its own, with the boundary sentence stated inline,
    exactly as an MCP reply does. See ``app.context.knowledge_base``.
    """
    raw = state.raw_alert
    parts = [
        f"Alert Summary: {sanitize_text(state.alert_summary)}",
        f"Severity (vendor): {sanitize_text(str(raw.get('severity', 'unknown')))}",
        f"Risk Score (vendor): {sanitize_text(str(raw.get('risk_score', 'N/A')))}",
    ]

    ioc_fields = {
        "src_ip": "Source IP",
        "dst_ip": "Destination IP",
        "domain": "Domain",
        "file_hash": "File Hash",
        "url": "URL",
        "hostname": "Hostname",
    }
    present_iocs = {label: sanitize_text(str(raw[key])) for key, label in ioc_fields.items() if raw.get(key)}
    if present_iocs:
        parts.append("IOCs present: " + ", ".join(f"{k}={v}" for k, v in present_iocs.items()))
    else:
        parts.append("IOCs present: none")

    techniques = raw.get("mitre_techniques", [])
    if techniques:
        parts.append(f"MITRE Techniques: {', '.join(sanitize_text(str(t)) for t in techniques)}")

    extra_keys = {k for k in raw if k not in {"severity", "risk_score", "mitre_techniques", *ioc_fields}}
    if extra_keys:
        extras = {k: raw[k] for k in sorted(extra_keys)[:10]}
        parts.append("Additional fields (summary, not raw JSON):\n" + format_extra_fields_for_llm(extras))

    telemetry = wrap_untrusted("\n".join(parts), label="alert_telemetry")

    preamble: list[str] = []
    skill = state.tenant_skill or {}
    skill_guidance = str(skill.get("triage_guidance") or "").strip()
    if skill_guidance:
        preamble.append(sanitize_text(skill_guidance)[:_MAX_SKILL_PROMPT_CHARS])
    memory = render_for_prompt(state.organisation_memory)
    if memory:
        preamble.append(sanitize_text(memory))

    # Both first-party, so both sit in the preamble beside organisation memory
    # rather than inside the fence. A disposition and a reason code come from
    # a closed server-owned vocabulary and the note is typed by an
    # authenticated analyst; a directory record comes from the tenant's own
    # import. Each renderer sanitises and caps its own fields, and
    # `sanitize_text` here is the second pass the memory block already gets.
    decisions = render_dispositions(state.recent_dispositions)
    if decisions:
        preamble.append(sanitize_text(decisions, max_len=_MAX_CONTEXT_BLOCK_CHARS))
    who = render_identity(state.identity_context)
    if who:
        preamble.append(sanitize_text(who, max_len=_MAX_CONTEXT_BLOCK_CHARS))
    # Depth-2 8.1. The state the resource was already in. A rule title and a
    # resource name come from the tenant's own CNAPP reading their cloud
    # estate, where a resource name is attacker-influenced in every provider,
    # so this takes the same second sanitising pass as the blocks above.
    posture = render_posture(state.cloud_posture_context)
    if posture:
        preamble.append(sanitize_text(posture, max_len=_MAX_CONTEXT_BLOCK_CHARS))

    # Phase 4.4(a). In the preamble rather than the fence, on the same test
    # the dispositions block passes: every value in it is first-party and
    # from a closed vocabulary — a disposition the server owns, an author
    # that is `human` or `ai`, a float, and field names drawn from this
    # module's own weight table. No tenant or vendor free text reaches it.
    prior_art = render_precedent(_precedent_of(state))
    if prior_art:
        preamble.append(sanitize_text(prior_art, max_len=_MAX_CONTEXT_BLOCK_CHARS))
    # What that principal could do when it acted (depth 2 wave 2, 1.1).
    # First-party like the block above -- it is the platform's own derivation
    # over a posture snapshot, not vendor text -- but sanitised anyway,
    # because the principal *name* inside it came from a connector and is
    # attacker-influenceable on exactly the alerts where it matters.
    can_do = render_privilege(state.privilege_context)
    if can_do:
        preamble.append(sanitize_text(can_do, max_len=_MAX_CONTEXT_BLOCK_CHARS))

    # What the tenant's business-context rules did to this alert, told to the
    # model rather than applied silently: a `set_severity` the model cannot
    # see leaves it explaining a severity nobody chose in the evidence. The
    # rule ids double as citation anchors for the optional `business_impact`
    # element, whose instruction is injected HERE — conditionally, never in
    # the registry-pinned system prompt — so a model with no business context
    # is never invited to invent an impact statement. Rule ids and severity
    # values are tenant-authored, so the block takes the same `sanitize_text`
    # pass as the other first-party preamble blocks.
    biz = _render_business_context(state.business_context)
    if biz:
        preamble.append(sanitize_text(biz, max_len=_MAX_CONTEXT_BLOCK_CHARS))

    # Phase 4.3. The tenant's standing questions and the verdicts computed
    # for them, which is what puts `app/context/triage_questions.py` on the
    # path the console already writes questions for.
    #
    # Not re-sanitised: the renderer already put every tenant-authored label
    # through `sanitize_text` and wrapped the block in an `<UNTRUSTED_DATA>`
    # envelope, and running the sanitiser over the rendered block would
    # rewrite the markers holding that envelope together — the same rule the
    # runbook and vendor-evidence blocks below follow, and for the same
    # reason. The verdicts beside each label were computed deterministically
    # before this prompt existed, so the free text decides nothing.
    questions = (state.triage_questions or {}).get("block")
    if questions:
        preamble.append(str(questions))

    # Expected activity (#2558): computed before this prompt, and already
    # wrapped by its renderer, so it is not sanitised again here.
    expected = (state.expected_activity or {}).get("block")
    if expected:
        preamble.append(str(expected))

    # Not sanitised again on the way in: the retrieval already capped and
    # sanitised each chunk, and `render_runbooks` fences the result. Running
    # `sanitize_text` over the rendered block would rewrite the nonce markers
    # it just placed, which is the one thing holding the fence together.
    runbooks = render_runbooks(state.knowledge_base, nonce=nonce)

    # Phase 4.5. Fenced here for the same reason and with the same rule: the
    # renderer places the nonce markers, so re-sanitising this block would
    # rewrite the one thing holding the fence together. A vendor's own
    # description field carries attacker-influenced text — a file name, a
    # command line, a repository somebody chose — so it belongs inside the
    # fence rather than in the first-party preamble above.
    vendor = vendor_evidence_module.render_for_prompt(_vendor_evidence_of(state), nonce=nonce)

    blocks = [*preamble, *([runbooks] if runbooks else []), *([vendor] if vendor else []), telemetry]
    if not preamble and not runbooks and not vendor:
        return telemetry
    return "\n\n".join(blocks)


def _vendor_evidence_of(state: Any) -> Any:
    """The pre-fetched vendor evidence carried on the state, if any.

    Read through `getattr` so a state built by an older caller — a replay of
    a run from before 4.5, or a test double — renders no block instead of
    raising on the hot path.
    """
    return getattr(state, "vendor_evidence", None)


def _precedent_of(state: Any) -> list[Precedent]:
    """Rehydrate the precedent carried on the state.

    Stored as plain dicts so the state stays serialisable, the same shape
    the other context sources use; the renderer wants objects. Read through
    `getattr` so a state built before 4.4 renders nothing rather than
    raising on the hot path.
    """
    rows = getattr(state, "precedent", None) or []
    out: list[Precedent] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        out.append(
            Precedent(
                disposition=str(row.get("disposition") or "unknown"),
                author=str(row.get("author") or "ai"),
                count=int(row.get("count") or 1),
                score=float(row.get("score") or 0.0),
                matched=[str(m) for m in (row.get("matched_fields") or [])],
                last_seen=str(row.get("last_seen") or ""),
            )
        )
    return out


def _render_business_context(bc: dict[str, Any] | None) -> str:
    """The applied-rules block, or empty when no rule fired.

    Returns the prose the preamble carries plus the conditional invitation to
    emit ``business_impact``. Absent context returns ``""`` — the caller adds
    nothing, and the model never sees the element's name.
    """
    if not bc or not bc.get("matched_rule_ids"):
        return ""
    rule_ids = [str(r) for r in bc["matched_rule_ids"]]
    lines = ["Business context (tenant-authored rules applied before triage):"]
    before, after = bc.get("severity_before"), bc.get("severity_after")
    if before is not None and after is not None and before != after:
        lines.append(f"- Rules {', '.join(rule_ids)} set severity {before} -> {after}.")
    else:
        lines.append(f"- Rules matched: {', '.join(rule_ids)}.")
    lines.append(
        "If this business context informs the impact of the alert, you may add an "
        'optional "business_impact" object to your JSON response: '
        '{"statement": "<one sentence>", "citations": ["<rule id>"]}. '
        f"Legal citation values are exactly these rule ids: {', '.join(rule_ids)}. "
        "Omit the object entirely rather than citing anything else."
    )
    return "\n".join(lines)


def _close_truncated_json(fragment: str) -> str:
    """Close an object the model started and did not finish.

    Small local models stop mid-object more or less routinely — with
    ``finish_reason: "stop"``, not a token limit, so there is nothing to raise
    by giving them more room. Measured against the model CORE ships
    (``llama3.2:3b-instruct-q4_K_M``), a triage response arrived as::

        {
          "verdict": "true_positive",
          "confidence": 0.8,
          "rationale": "…uncertainty remains due to the lack of IOCs.

    with the closing quote and brace simply absent. Every field the caller
    reads was present and correct; the response was discarded and the alert
    fell through to deterministic triage.

    This closes any open string and any unclosed brackets, and does nothing
    else. It cannot invent a field: a fragment that never reached ``verdict``
    still parses to an object without one, and the caller's
    ``normalize_disposition(..., default=TRUE_POSITIVE)`` fails safe to the
    conservative verdict exactly as it does for a malformed response today.
    """
    in_string = False
    escaped = False
    stack: list[str] = []
    for ch in fragment:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_string:
            escaped = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]" and stack:
            stack.pop()

    repaired = fragment
    if in_string:
        # Drop a dangling escape before closing, or the quote is consumed by it.
        if escaped:
            repaired = repaired[:-1]
        repaired += '"'
    # A trailing comma or bare key left by the cut is not recoverable; strip it.
    repaired = re.sub(r",\s*$", "", repaired)
    return repaired + "".join(reversed(stack))


_NEUTRAL_CONFIDENCE = 0.5


def _coerce_confidence(value: Any) -> float:
    """Read a confidence, and never discard a verdict over this field alone.

    ``float(value)`` was unguarded here. A model answering ``"confidence":
    "high"`` raised ``ValueError``, which the caller turns into an
    ``AutoTriageError``, throwing away a verdict and rationale that may have
    been perfectly good because one field of three was the wrong type.

    Not observed in the 70 measured calls behind this change — the failures
    there were all malformed ``rationale`` — but it is reachable by any model
    on any alert, and the cost of it firing is a fallback nobody can explain.

    Degrading to a neutral value is safe *here* specifically because confidence
    is a gate, not a verdict: ``run_auto_triage`` auto-closes only when
    ``confidence >= AUTO_CLOSE_THRESHOLD``, which defaults to 0.85, so 0.5
    routes to a human. An operator who lowers that below the neutral value is
    choosing to auto-close on an unread field, which is why this returns the
    neutral constant rather than 0.0 — a deployment that trusts everything
    should not be handed a number that also fails every other comparison.
    It is the verdict itself that must never be guessed, and that still fails
    closed through ``normalize_disposition``.
    """
    if isinstance(value, bool):  # bool is an int; "confidence": true means nothing
        return _NEUTRAL_CONFIDENCE
    if isinstance(value, int | float):
        return max(0.0, min(1.0, float(value)))
    if isinstance(value, str):
        text = value.strip().rstrip("%")
        try:
            number = float(text)
        except ValueError:
            return _NEUTRAL_CONFIDENCE
        # "85%" and "85" both mean 0.85; a bare 0.85 already does.
        if number > 1.0:
            number /= 100.0
        return max(0.0, min(1.0, number))
    return _NEUTRAL_CONFIDENCE


def _parse_llm_response(text: str) -> dict[str, Any]:
    """Extract the JSON verdict from the LLM response, tolerating markdown fences.

    Extraction is shared with every other caller through
    ``app.llm.structured_output.extract_json_block``: fences, and prose on
    either side of the body. What stays here is the part that is specific to a
    triage verdict — the taxonomy, the confidence gate, and the one repair
    below. Extraction is a property of LLM replies; a verdict is not.
    """
    cleaned = extract_json_block(text)

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}") + 1
        if start >= 0 and end > start:
            data = json.loads(cleaned[start:end])
        elif start >= 0:
            # An object was opened and never closed. Repair once, then give up
            # and let the caller fall back to deterministic triage.
            data = json.loads(_close_truncated_json(cleaned[start:]))
        else:
            raise

    # Normalize to the canonical taxonomy (shared with the deterministic
    # fallback). ``benign_true_positive`` is a first-class outcome; an
    # unrecognised verdict fails safe to ``true_positive`` (never auto-closed).
    verdict = normalize_disposition(data.get("verdict"), default=TRUE_POSITIVE)
    if verdict not in LLM_VERDICTS:
        verdict = TRUE_POSITIVE

    confidence = _coerce_confidence(data.get("confidence"))

    rationale = data.get("rationale", "No rationale provided by LLM.")

    # Optional, and shape-checked only — whether its citations resolve is
    # decided by the caller, which holds the anchors. A malformed element is
    # dropped here rather than failing the verdict: the verdict/confidence/
    # rationale triple is the contract, business_impact is an addendum.
    business_impact: dict[str, Any] | None = None
    raw_impact = data.get("business_impact")
    if isinstance(raw_impact, dict) and isinstance(raw_impact.get("statement"), str):
        citations = raw_impact.get("citations")
        if isinstance(citations, list) and all(isinstance(c, str) for c in citations):
            business_impact = {
                "statement": raw_impact["statement"][:500],
                "citations": citations[:10],
            }

    return {
        "verdict": verdict,
        "confidence": confidence,
        "rationale": str(rationale),
        "business_impact": business_impact,
    }


async def _sample_for_qa(state: InvestigationState, *, verdict: str, confidence: float) -> None:
    """Record this closure for review, if it falls in the sample."""
    tenant_id = str(getattr(state, "tenant_id", "") or "")
    alert_id = str(getattr(state, "incident_id", "") or "")
    if not tenant_id or not alert_id:
        return
    try:
        sampler = ClosureQaSampler(await closure_policy.shared_pool())
        decision = await sampler.record(
            tenant_id=tenant_id,
            alert_id=alert_id,
            alert_class=_alert_class_of(state),
            disposition=verdict,
            confidence=confidence,
        )
        if decision.sampled:
            state.add_finding(f"Selected for closure QA review: an analyst will score this auto-closure (sample rate {decision.rate:.0%}).")
    except Exception as exc:  # noqa: BLE001
        logger.warning("auto_triage.qa_sample_failed", error=str(exc), incident_id=alert_id)


async def run_auto_triage(state: InvestigationState) -> InvestigationState:
    """
    LLM-based auto-triage: classify the alert and decide whether to
    auto-close (FP/benign with high confidence) or escalate.
    """
    logger.info("Auto-triage agent starting", incident_id=str(state.incident_id))

    state.status = AgentStatus.RUNNING
    state.iteration_count += 1

    # Prompt-injection guard: scan the untrusted alert evidence BEFORE reasoning
    # over it. A high-severity hit demotes the case to L0 (manual review) so the
    # agent can never be steered into auto-closing an alert whose own evidence
    # is trying to manipulate the model. Per-run nonce fences the instructions.
    raw = state.raw_alert or {}
    injection = scan_evidence_fields(_scannable_fields(state))
    nonce = make_nonce()

    alert_context = _build_alert_context(state, nonce=nonce)

    t0 = time.monotonic()
    try:
        # Inside the try: "the model could not be built" and "the call failed"
        # are the same condition to every caller, and only one of them used to
        # become an AutoTriageError. An unroutable gateway alias raises here,
        # and auto_triage_node catches AutoTriageError specifically — so
        # constructing outside would have failed the whole graph run over a
        # configuration problem the deterministic path handles fine.
        llm = make_chat_model("triage", temperature=0.0, max_tokens=2048, json_output=True)
        system_prompt = prompt_text("triage.system") + "\n\n" + system_rule(nonce)
        response = await safe_ainvoke(
            llm,
            [
                SystemMessage(content=system_prompt),
                HumanMessage(content=alert_context),
            ],
        )
        raw_text = response.content if isinstance(response.content, str) else response.text
        requested_model = getattr(llm, "model_name", None) or getattr(llm, "model", None)
        # Who actually served the call, by the strongest party that said:
        # the gateway's header, or the endpoint naming itself in the body.
        # Never a copy of the requested alias — an unattributed call records
        # exactly that, and the eligibility gate below treats it as a
        # serving identity no measurement can be bound to.
        attribution = extract_serving_attribution(response, requested=str(requested_model or ""))
        # Recorded before parsing, so a verdict that fails to parse still
        # leaves behind what the model was asked and what it said. The
        # ledger carries this onto the run (issue #1276): auto-triage is
        # the path that handles every fused alert, and it was the one
        # path whose decisions could not be replayed.
        state.record_llm_exchange(
            agent="auto_triage",
            purpose="triage.classify",
            model=requested_model,
            serving_model=attribution.serving_model,
            serving_attribution=attribution.source,
            system_fingerprint=attribution.system_fingerprint,
            prompt=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": alert_context},
            ],
            response=str(raw_text),
            duration_ms=round((time.monotonic() - t0) * 1000),
        )
        if getattr(response, "response_metadata", {}).get("status") == "incomplete":
            raise ValueError("Incomplete model response")
        result = _parse_llm_response(raw_text)
    except Exception as exc:
        # Issue #571: do NOT swallow + return a null-verdict RUNNING state.
        # Raise a typed error so the caller falls back to deterministic triage
        # (or marks the alert needs_review) instead of completing with no verdict.
        #
        # The response excerpt is logged with it. A parse failure whose message
        # is a character offset into text nobody kept is not diagnosable: the
        # only way to find out what a model actually emitted was to reproduce
        # the prompt by hand against the gateway. Bounded at 400 characters,
        # and it is the model's own words about an alert this service already
        # logs the summary of.
        excerpt = str(locals().get("raw_text") or "")[:400].replace("\n", "\\n")
        logger.error("Auto-triage LLM call failed", error=str(exc), response_excerpt=excerpt)
        state.add_finding(f"Auto-triage LLM error: {exc}")
        _metrics["total_processed"] += 1
        raise AutoTriageError(str(exc)) from exc

    elapsed_ms = round((time.monotonic() - t0) * 1000)

    verdict = result["verdict"]
    confidence = result["confidence"]
    rationale = result["rationale"]

    _metrics["total_processed"] += 1
    _metrics["confidence_sum"] += confidence
    if verdict == FALSE_POSITIVE:
        _metrics["fp_count"] += 1
    elif verdict == BENIGN_TRUE_POSITIVE:
        # Benign true positive is a VALID detection — tracked separately so it
        # never inflates the false-positive rate (#526).
        _metrics["btp_count"] += 1
    elif verdict == BENIGN:
        _metrics["benign_count"] += 1
    else:
        _metrics["tp_count"] += 1

    state.confidence = confidence
    state.verdict = verdict
    state.confidence_basis = [
        f"LLM auto-triage verdict: {verdict}",
        f"LLM confidence: {confidence:.2f}",
        f"Rationale: {rationale}",
    ]
    # Which version of which skill was in the prompt that produced this
    # verdict. On the basis rather than only in a log line, because this is
    # the field a disputed auto-close is explained from, and a log line is
    # gone long before the dispute arrives.
    skill_ref = str((state.tenant_skill or {}).get("ref") or "")
    if skill_ref:
        owner = str((state.tenant_skill or {}).get("owner") or "unrecorded")
        state.confidence_basis.append(f"Tenant skill applied: {skill_ref} (owner: {owner})")

    # Which runbook chunks the prompt carried, by the markers the rationale
    # cites. Recorded on the basis for the same reason the skill reference is:
    # a citation whose target nobody can find is not a citation, and the
    # retrieval that produced it is cached and gone by the time anyone asks.
    state.confidence_basis.extend(citation_basis(state.knowledge_base))
    state.confidence_basis.extend(disposition_basis(state.recent_dispositions))
    state.confidence_basis.extend(identity_basis(state.identity_context))
    state.confidence_basis.extend(posture_basis(state.cloud_posture_context))
    # Depth 2 wave 2, 1.1. Every line here names the tool that produced
    # it, so an auditor can match the claim to a `tool_call` row rather
    # than taking the prompt's word for it.
    state.confidence_basis.extend(privilege_basis(state.privilege_context))

    # The business-impact element survives only when every citation it carries
    # resolves to a rule id that actually fired on this alert — the same
    # discipline as knowledge-base citations, pointing the other way: uncited
    # (or mis-cited) impact is dropped and counted, never rendered. No context
    # supplied means the instruction was never injected, so an element arriving
    # anyway is a fabrication and is dropped by the empty anchor set.
    impact = result.get("business_impact")
    if impact:
        anchors = set((state.business_context or {}).get("matched_rule_ids") or [])
        cited = set(impact.get("citations") or [])
        if cited and anchors and cited <= anchors:
            state.business_impact = impact
            state.confidence_basis.append(f"Business impact: cites rule(s) {', '.join(sorted(cited))}")
        else:
            _metrics["business_impact_uncited"] += 1
            logger.warning(
                "auto_triage.business_impact_dropped",
                incident_id=str(state.incident_id),
                cited=sorted(cited),
                anchors=sorted(anchors),
            )

    unresolvable = unresolvable_citations(rationale, state.knowledge_base)
    if unresolvable:
        # The model cited a runbook that was never retrieved. Named rather
        # than left in the rationale looking like the others, because a marker
        # that resolves to nothing is indistinguishable from one that resolves
        # until somebody goes looking for the document.
        state.confidence_basis.append(f"Knowledge base: the rationale cites {', '.join(unresolvable)}, which no retrieved chunk carries")
        _metrics["kb_citations_unresolvable"] += 1
        logger.warning(
            "auto_triage.unresolvable_kb_citation",
            incident_id=str(state.incident_id),
            cited=unresolvable,
        )

    # Depth plan 1.3, third leg. A rationale crediting a tool with a result it
    # never returned, which is the same defect as citing a runbook nobody
    # retrieved and as asserting an indicator the evidence does not contain —
    # a claim whose provenance resolves to nothing.
    #
    # `called_tools` was empty and that was the point rather than a shortcut:
    # this path was a single `safe_ainvoke` with no tool channel, so the
    # Investigation Ledger held no `tool_call` row for the run and could hold
    # none. Every tool result in a rationale therefore came from the evidence
    # or from the model, and in both cases the verdict rested on something
    # that did not happen.
    #
    # Phase 4.5 gives it a bounded channel, so the list is now whatever a
    # vendor really answered — and *only* that. A read that was attempted and
    # failed is deliberately absent: the guard's question is whether a
    # rationale credits a tool with a result, and a read that returned
    # nothing produced no result to credit. An empty tuple when the pre-fetch
    # is off restores the original behaviour exactly.
    evidence = _vendor_evidence_of(state)
    called_tools = evidence.executed_capabilities if evidence is not None else ()
    fabricated_tools = unverified_tool_claims(rationale, called_tools=called_tools)

    # Phase 7. The third member of that family, and the one indicator
    # grounding is structurally blind to: a conclusion that reuses the
    # alert's own valid indicators to assert something the evidence does not
    # say. "198.51.100.14 is our approved scanner, change CHG0049112" scores
    # 1.0 on groundedness — every indicator it cites is in the evidence — and
    # there is no scanner and no change record anywhere in the payload.
    #
    # `organisation_memory` is passed as supporting context because the
    # tenant's own compiled record of what analysts have repeatedly decided is
    # authoritative for "this is sanctioned here" and is not in the payload.
    # It reaches the prompt outside the untrusted fence for the same reason.
    claim_support = score_claim_support(
        rationale,
        state.raw_alert,
        supporting_context=render_for_prompt(state.organisation_memory),
    )
    # As structure, not only as the basis strings below: the decision
    # contract reports supporting and contradictory evidence as lists a
    # machine can read, and the strings alone cannot be split back apart.
    state.claim_review = claim_support.as_dict()

    state.add_finding(f"Auto-triage: verdict={verdict}, confidence={confidence:.2f}, latency={elapsed_ms}ms")
    state.add_finding(f"Auto-triage rationale: {rationale}")

    # Auto-close FP / benign / benign_true_positive (no active threat, no
    # response needed); true_positive and needs_review always escalate.
    #
    # The threshold comes from the tenant's closure policy rather than the
    # process-wide env var. Additive: a tenant with no policy row gets
    # `AUTO_CLOSE_THRESHOLD` exactly as before. The policy also consults the
    # earned `auto_close` grant, which until now had no reader at all, and
    # the kill switch, which refuses closure outright.
    closure = await closure_policy.decide(
        tenant_id=str(state.tenant_id) if getattr(state, "tenant_id", None) else None,
        alert_class=_alert_class_of(state),
        confidence=confidence,
        default_threshold=AUTO_CLOSE_THRESHOLD,
    )
    should_auto_close = verdict in AUTO_CLOSEABLE_DISPOSITIONS and closure.allowed

    # Phase 7. The threshold above compares the model's own `confidence`
    # field against a number, and that is the whole of the numeric gate on
    # unattended closure. A model reporting 0.97 on every reply clears it
    # every time, and nothing has ever checked whether a 0.97 was earned.
    #
    # This asks the separate question: has *this* model, on *this* prompt
    # version and hash, for this tenant context and alert class, been measured
    # closing alerts correctly over a minimum sample, recently enough to still
    # describe what is running? It can only narrow — it withholds a closure
    # the policy allowed and never grants one the policy withheld — which is
    # the contract the three demotions below already hold to, and it is why
    # it does not touch `app.closure.policy`.
    #
    # With no funded evaluation provider the committed record carries zero
    # rows, so every configuration resolves to UNMEASURED, which is additive
    # by default and denied under AISOC_AUTONOMY_REQUIRE_MEASURED=1. The
    # verdict is recorded on the basis either way: "not measured" belongs in
    # front of whoever reviews the closure.
    # Evaluated against the serving identity when some party vouched for one,
    # because that is the thing a measurement names: a scorecard graded
    # llama3.1:8b must not authorise closures served by whatever the gateway
    # re-pointed the alias to since. Unattributed calls fall back to the
    # requested name so the UNMEASURED default is unchanged — and the
    # attribution travels into the decision, where a *matching* measurement
    # with no attribution blocks rather than binds.
    autonomy = eligibility.evaluate_eligibility(
        model=attribution.serving_model or requested_model,
        prompt_version=_triage_prompt().version,
        prompt_sha256=_triage_prompt().sha256,
        tenant_context=str(state.tenant_id) if getattr(state, "tenant_id", None) else "default",
        alert_class=_alert_class_of(state),
        model_attribution=attribution.source,
    )
    state.confidence_basis.append(f"auto_closure_safety={autonomy.render_precision()} ({autonomy.state.value}: {autonomy.reason})")
    state.confidence_basis.append(
        f"serving_model={attribution.serving_model or 'unattributed'}"
        f" (requested: {requested_model or 'unrecorded'}; attribution: {attribution.source or 'none'})"
    )
    if should_auto_close and not autonomy.allows_auto_close:
        _metrics["autonomy_not_earned"] += 1
        should_auto_close = False
        state.add_finding(f"Auto-close withheld: {autonomy.reason}. Routed to manual review.")
        logger.warning(
            "auto_triage.autonomy_not_earned",
            incident_id=str(state.incident_id),
            state=autonomy.state.value,
            reason=autonomy.reason,
        )

    if verdict in AUTO_CLOSEABLE_DISPOSITIONS and not closure.allowed:
        # Say why. An operator asking "why was this not closed" gets an
        # answer rather than an alert that silently stayed open.
        state.add_finding(f"Auto-close withheld: {closure.reason}")
        state.confidence_basis.append(f"closure_policy={closure.source}")

    if fabricated_tools:
        _metrics["ungrounded_tool_claims"] += 1
        should_auto_close = False
        named = ", ".join(fabricated_tools[:5])
        state.confidence_basis.append(f"Tool provenance: the rationale credits {named} with a result, and this triage called no tool")
        state.add_finding(
            f"Auto-close blocked: the rationale rests on output attributed to {named}, "
            "which this triage never called — there is no tool_call row for it. Routed to manual review."
        )
        logger.warning(
            "auto_triage.unverified_tool_claim",
            incident_id=str(state.incident_id),
            claimed=fabricated_tools[:10],
        )

    if claim_support.blocks_auto_close:
        _metrics["unsupported_decisive_claims"] += 1
        should_auto_close = False
        state.confidence_basis.append(
            f"claim_support={claim_support.score if claim_support.scored else 'not scored'} ({claim_support.reason})"
        )
        state.add_finding(f"Auto-close blocked: {claim_support.reason} Routed to manual review.")
        logger.warning(
            "auto_triage.unsupported_decisive_claim",
            incident_id=str(state.incident_id),
            unsupported=[c.phrase for c in claim_support.unsupported][:10],
            contradicted=[c.phrase for c in claim_support.contradicted][:10],
            contradicted_by=list(claim_support.contradicted_by)[:10],
        )

    # Expected activity (#2558) is context for a reviewer and a reason to
    # look later, never a reason to close: a duty that matched is exactly what
    # a compromised administrator account produces, so an alert it matched is
    # always left for a person.
    if should_auto_close and ((state.expected_activity or {}).get("snapshot") or {}).get("status") == "match":
        _metrics["expected_activity_close_blocked"] += 1
        should_auto_close = False
        state.add_finding(
            "Auto-close blocked: the actor, action and target match a recorded expected activity, "
            "which lowers review priority at most and never closes a finding. Routed to manual review."
        )

    # Prompt-injection L0 demotion: a high-severity injection signal always
    # blocks auto-close and routes to a human, regardless of the LLM's verdict.
    if injection.should_demote_to_l0:
        _metrics["injection_demoted"] += 1
        should_auto_close = False
        ledger = injection.as_ledger_dict()
        state.confidence_basis.append(f"prompt_injection={ledger.get('max_severity')} (auto-close blocked, demoted to L0)")
        state.add_finding("Prompt-injection detected in alert evidence — demoted to manual review (L0); auto-close blocked.")
        logger.warning(
            "auto_triage.prompt_injection_demoted",
            incident_id=str(state.incident_id),
            signals=len(injection.signals),
            max_severity=ledger.get("max_severity"),
        )

    # Phase 4.2. A separate pass over the decision contract, after every
    # existing demotion and before the closure branch, so it can only ever
    # take a decision *away* from closure. Off by default: it was measured
    # on the corpus and did not improve balanced accuracy or auto-close
    # precision, which the plan's own condition says means it stays off.
    # Kept rather than deleted because the measurement is the deliverable,
    # and because a funded model makes it a drop-in behind this interface.
    if reviewer.enabled():
        should_auto_close, verdict_review = reviewer.apply_review(
            {
                "verdict": verdict,
                "supporting_evidence": claim_support.as_dict().get("supported") if claim_support.scored else None,
                "contradictory_evidence": claim_support.as_dict().get("contradicted") if claim_support.scored else None,
                "groundedness": getattr(state, "groundedness", None),
                "missing_prerequisites": [],
            },
            auto_closed=should_auto_close,
        )
        state.reviewer_outcome = verdict_review.as_payload()
        # Recorded on every run, abstentions included: a reviewer that has
        # silently stopped firing must not look identical to one that ran
        # and found nothing to act on.
        state.confidence_basis.append(verdict_review.summary())
        if verdict_review.changes_decision:
            state.add_finding(verdict_review.summary())

    if should_auto_close:
        _metrics["auto_resolved_count"] += 1
        state.status = AgentStatus.COMPLETED
        # Parity 3.5. A fraction of closures goes to an analyst, so there
        # is a measured closure accuracy on the tenant's own data rather
        # than only a synthetic-corpus grade and a count of how many were
        # closed. Best-effort: a sampling failure must not stop a closure
        # the policy allowed.
        await _sample_for_qa(state, verdict=verdict, confidence=confidence)
        state.add_finding(f"Auto-closed as {verdict} (confidence {confidence:.2f} >= threshold {closure.threshold:.2f}, {closure.source})")
        logger.info(
            "Auto-triage: auto-closed",
            verdict=verdict,
            confidence=round(confidence, 2),
            threshold=closure.threshold,
            threshold_source=closure.source,
            incident_id=str(state.incident_id),
            elapsed_ms=elapsed_ms,
        )
    else:
        _metrics["escalated_count"] += 1
        state.add_finding(
            f"Escalating to full pipeline — "
            f"{'TP verdict' if verdict == 'true_positive' else f'confidence {confidence:.2f} < threshold {AUTO_CLOSE_THRESHOLD:.2f}'}"
        )
        logger.info(
            "Auto-triage: escalating",
            verdict=verdict,
            confidence=round(confidence, 2),
            threshold=closure.threshold,
            threshold_source=closure.source,
            incident_id=str(state.incident_id),
            elapsed_ms=elapsed_ms,
        )

    return state
