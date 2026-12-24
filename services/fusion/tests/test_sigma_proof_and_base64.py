"""Two gaps between the imported Sigma corpus and what the engine runs.

1. ``all of selection_* and not 1 of filter_*`` is the most common condition
   tail in the corpus. The proof-event builder read its ``not 1 of`` as a
   positive ``1 of``, kept one selection and dropped the rest, and the rule
   then failed its own proof and was refused as unable to fire.
2. ``|base64offset|contains`` had no translation. Sigma defines it as the three
   encodings a value can take inside base64 text; the compiler now produces
   exactly those, case-sensitively.

Both are driven through the real compiler, the real proof builder and the
real matcher.
"""

from __future__ import annotations

import base64
import sys
from pathlib import Path
from typing import Any

from app.services.detection_matcher import matches

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))

from sigma_compiler import base64_variants, compile_rule  # noqa: E402
from sigma_proof_event import build_vendor_event, required_selection_keys  # noqa: E402

CSVDE: dict[str, Any] = {
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection_img": [{"Image|endswith": "\\csvde.exe"}, {"OriginalFileName": "csvde.exe"}],
        "selection_remote": {"CommandLine|contains": " -f"},
        "filter_import": {"CommandLine|contains": " -i"},
        "condition": "all of selection_* and not 1 of filter_*",
    },
}


def _flat(event: dict) -> dict:
    return {**event.get("System", {}), **event.get("EventData", {})}


def test_a_negated_one_of_keeps_every_selection_the_rule_needs() -> None:
    keys = required_selection_keys(CSVDE["detection"], CSVDE["detection"]["condition"])
    assert keys == ["selection_img", "selection_remote"]
    event = build_vendor_event(CSVDE, "windows_event")
    assert event is not None
    assert matches(compile_rule(CSVDE).match_when, _flat(event)), "the proof event satisfies the whole rule"


def test_a_positive_one_of_still_needs_only_one() -> None:
    detection = {
        "selection_a": {"Image|endswith": "\\a.exe"},
        "selection_b": {"Image|endswith": "\\b.exe"},
        "condition": "1 of selection_*",
    }
    assert required_selection_keys(detection, detection["condition"]) == ["selection_a"]


BASE64: dict[str, Any] = {
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {"selection": {"CommandLine|base64offset|contains": "Invoke-Mimikatz"}, "condition": "selection"},
}


def test_base64offset_finds_the_value_at_every_offset_and_nothing_else() -> None:
    match_when = compile_rule(BASE64).match_when
    for prefix in ("", "a", "ab", "abc", "abcd"):
        encoded = base64.b64encode(f"{prefix}Invoke-Mimikatz -DumpCreds".encode()).decode()
        assert matches(match_when, {"CommandLine": f"powershell -enc {encoded}"}), prefix
    assert not matches(match_when, {"CommandLine": "powershell Invoke-Mimikatz"}), "plain text is not base64"
    lowered = base64.b64encode(b"Invoke-Mimikatz").decode().lower()
    assert not matches(match_when, {"CommandLine": lowered}), "base64 is case-sensitive"


def test_base64offset_variants_follow_the_sigma_definition() -> None:
    assert base64_variants("ab", offset=False) == [base64.b64encode(b"ab").decode()]
    variants = base64_variants("Invoke-Mimikatz", offset=True)
    assert len(variants) == 3 and all(len(v) >= 16 for v in variants)


def test_the_proof_event_carries_the_encoded_value() -> None:
    event = build_vendor_event(BASE64, "windows_event")
    assert event is not None
    assert matches(compile_rule(BASE64).match_when, _flat(event))
