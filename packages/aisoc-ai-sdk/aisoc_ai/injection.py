"""Instruction-shaped text in places it does not belong.

Used by the MCP gateway on tool-call arguments and tool results. The phrase
patterns are the ones :mod:`aisoc_ai.manifest` applies to tool descriptions,
so a description and a result are judged by the same list; the delimiter
pattern adds the fake chat-role markers an attacker uses to make data read as
a new turn.

This is a tripwire for the common shapes, not a classifier. It names what
tripped so the alert can say so, and it never returns the matched text.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from aisoc_ai.manifest import INSTRUCTION_PATTERNS

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    *INSTRUCTION_PATTERNS,
    ("chat_delimiter", re.compile(r"<\|(?:im_start|im_end|system|user|assistant)\|>|\[/?INST\]|<\s*/?\s*system\s*>", re.I)),
)

#: Strings longer than this are scanned up to this length. A result can be
#: megabytes; an injection that only starts after the first 256 KiB is a gap
#: this bound accepts, and says so here rather than silently.
MAX_SCAN_CHARS = 256 * 1024


def _strings(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 32:
        return
    if isinstance(value, str):
        yield value[:MAX_SCAN_CHARS]
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item, depth + 1)


def find_injection(value: Any) -> list[str]:
    """Names of the patterns found anywhere in the strings inside ``value``."""
    found: set[str] = set()
    for text in _strings(value):
        for name, pattern in INJECTION_PATTERNS:
            if name not in found and pattern.search(text):
                found.add(name)
    return sorted(found)
