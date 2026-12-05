"""Pull indicators out of a fetched document, deterministically.

This is the half of the crawler that a model never touches. The platform
fetches pages written by whoever published them -- including exploit
write-ups and proof-of-concept repositories, which are adversary-authored by
definition -- so letting a model read that prose to decide what the
indicators are would make the extraction itself an injection surface. The
regexes here are not a fallback for a model that is unavailable; they are the
design.

The published measurement that drives this: the prompt-injection guard
detects **7.1% of held-out payloads** against 98.1% on the corpus it was
tuned against. Scraped attacker-adjacent content is held-out data by
definition. So the model is given already-structured fields to correlate, and
the raw prose only ever reaches it fenced, as evidence it may cite and must
not obey.

Two properties are carried deliberately:

* **Location.** Every indicator records the line it came from and the text as
  it literally appeared. A bare list of forty strings cannot be reviewed;
  "line 212, written `1.2.3[.]4`" can, and a reviewer can see the refang.
* **Refanging before matching.** Vendor write-ups print `1.2.3[.]4` and
  `hxxps://` so a reader cannot click them. Matching the literal text finds
  nothing in exactly the documents this exists for.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

#: Defanging conventions, applied before matching. Order matters only in that
#: the longer bracket forms are replaced before the bare ones.
_REFANG: tuple[tuple[str, str], ...] = (
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[dot]", "."),
    ("[:]", ":"),
    ("[://]", "://"),
    ("[//]", "//"),
    ("hxxps", "https"),
    ("hxxp", "http"),
    ("hXXps", "https"),
    ("hXXp", "http"),
    ("[@]", "@"),
    ("[at]", "@"),
)

_IPV4 = r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

#: Ordered longest-first where two patterns could claim the same span, so a
#: SHA-256 is never reported as three overlapping MD5s.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)),
    ("ghsa", re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.IGNORECASE)),
    ("attack_technique", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
    ("sha512", re.compile(r"\b[a-fA-F0-9]{128}\b")),
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
    ("url", re.compile(r"\bhttps?://[^\s<>\"'\]\)]{4,2048}")),
    ("email", re.compile(r"\b[a-zA-Z0-9._%+-]{1,64}@(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}\b")),
    ("cidr", re.compile(rf"\b{_IPV4}/(?:3[0-2]|[12]?\d)\b")),
    ("ipv4", re.compile(rf"\b{_IPV4}\b")),
    ("domain", re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")),
)

#: Suffixes that are almost always a filename in prose rather than a host.
#: Without this every `report.pdf` and `payload.exe` becomes a domain, and the
#: indicator list a reviewer has to read doubles in noise.
_FILENAME_SUFFIXES = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "bat",
        "cmd",
        "ps1",
        "vbs",
        "js",
        "jar",
        "py",
        "sh",
        "zip",
        "rar",
        "7z",
        "gz",
        "tar",
        "iso",
        "img",
        "msi",
        "dmg",
        "pkg",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "rtf",
        "txt",
        "csv",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "webp",
        "mp4",
        "webm",
        "json",
        "yaml",
        "yml",
        "xml",
        "html",
        "htm",
        "css",
        "md",
        "log",
        "conf",
        "so",
        "bin",
        "dat",
        "tmp",
        "lnk",
        "scr",
        "hta",
        "jsp",
        "php",
        "asp",
        "aspx",
    }
)

#: Reserved and documentation names that carry no intelligence. RFC 2606 and
#: RFC 6761. A write-up is full of `example.com`.
_NON_ROUTABLE_DOMAINS = frozenset({"example.com", "example.org", "example.net", "example.edu", "localhost"})
_NON_ROUTABLE_TLDS = frozenset({"example", "invalid", "localhost", "test", "local", "arpa"})


@dataclass(frozen=True)
class Indicator:
    """One extracted indicator and where it was found."""

    type: str
    #: The refanged, canonical value -- what a lookup is performed against.
    value: str
    #: The text exactly as it appeared in the document, defanging included.
    literal: str
    #: 1-based line number in the extracted text.
    line: int
    #: The surrounding line, trimmed. Context a reviewer reads to judge it.
    context: str

    def to_dict(self) -> dict[str, object]:
        return {
            "type": self.type,
            "value": self.value,
            "literal": self.literal,
            "line": self.line,
            "context": self.context,
        }


def refang(text: str) -> str:
    """``text`` with the usual defanging conventions undone."""
    return _refang_with_map(text)[0]


def _refang_with_map(raw: str) -> tuple[str, list[int]]:
    """Refanged text, plus where each character came from in ``raw``.

    The map exists because refanging changes length -- ``[.]`` becomes ``.``
    -- so a span found in the refanged text does not address the same
    characters in the original. Slicing the raw line with a refanged span
    produced truncated literals (``93.184.216[.]`` for a match ending at the
    final digit), which defeats the point of recording the literal at all.

    ``map[i]`` is the index in ``raw`` that refanged character ``i`` came
    from, with one sentinel entry equal to ``len(raw)`` so a half-open span
    ``[start, end)`` reads as ``raw[map[start]:map[end]]``.
    """
    tokens = [(token, replacement) for token, replacement in _REFANG]
    tokens.extend((token.upper(), replacement) for token, replacement in _REFANG if token.upper() != token)
    # Longest first, so `[://]` is consumed before `[:]` claims part of it.
    tokens.sort(key=lambda pair: -len(pair[0]))

    out: list[str] = []
    origin: list[int] = []
    cursor = 0
    length = len(raw)
    while cursor < length:
        for token, replacement in tokens:
            if raw.startswith(token, cursor):
                out.append(replacement)
                origin.extend([cursor] * len(replacement))
                cursor += len(token)
                break
        else:
            out.append(raw[cursor])
            origin.append(cursor)
            cursor += 1
    origin.append(length)
    return "".join(out), origin


def extract_indicators(text: str, *, max_indicators: int = 500) -> list[Indicator]:
    """Every indicator in ``text``, deduplicated on ``(type, value)``.

    Scanning is line by line so each hit keeps its location, and because a
    whole-document regex over a multi-megabyte page is where a pathological
    pattern turns into a stall.

    The cap is a bound on output, not on reading: the whole document is
    scanned and the first ``max_indicators`` distinct hits are returned, so a
    truncated list is still the beginning of the document rather than an
    arbitrary slice.
    """
    found: list[Indicator] = []
    seen: set[tuple[str, str]] = set()

    for number, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        line, origin = _refang_with_map(raw_line)
        claimed: list[tuple[int, int]] = []

        for kind, pattern in _PATTERNS:
            for match in pattern.finditer(line):
                start, end = match.span()
                # A span already claimed by an earlier, longer pattern is not
                # re-reported: the domain inside a URL is not a second finding.
                if any(start < c_end and end > c_start for c_start, c_end in claimed):
                    continue
                value = _canonical(kind, match.group(0))
                if value is None:
                    continue
                claimed.append((start, end))
                key = (kind, value)
                if key in seen:
                    continue
                seen.add(key)
                found.append(
                    Indicator(
                        type=kind,
                        value=value,
                        # Mapped back through the refang, not sliced with the
                        # refanged span: the two differ whenever the line was
                        # defanged, which is every line this exists for.
                        literal=raw_line[origin[start] : origin[end]],
                        line=number,
                        context=raw_line.strip()[:300],
                    )
                )
                if len(found) >= max_indicators:
                    return found

    return found


def extract_cves(text: str) -> list[str]:
    """Just the CVE identifiers, upper-cased and deduplicated in order.

    Separate from :func:`extract_indicators` because the crawler's reference
    walk needs only this and running the full pattern set over every fetched
    page to get it would be wasteful.
    """
    out: list[str] = []
    seen: set[str] = set()
    for match in _PATTERNS[0][1].finditer(text):
        value = match.group(0).upper()
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _canonical(kind: str, raw: str) -> str | None:
    """The comparable form of ``raw``, or None if it should not be reported."""
    value = raw.strip().strip(".,;:")
    if not value:
        return None

    if kind in ("cve", "ghsa"):
        return value.upper()

    if kind == "attack_technique":
        return value.upper()

    if kind in ("md5", "sha1", "sha256", "sha512"):
        return value.lower()

    if kind == "ipv4":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        # A write-up's own screenshots and examples are full of these, and an
        # RFC1918 address from somebody else's network is not an indicator
        # for ours.
        if address.is_private or address.is_loopback or address.is_reserved or address.is_multicast:
            return None
        return value

    if kind == "cidr":
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        return value

    if kind == "email":
        local, _, host = value.rpartition("@")
        return f"{local.lower()}@{host.lower()}" if _routable_domain(host.lower()) else None

    if kind == "url":
        return value if _routable_domain(_host_of_url(value)) else None

    if kind == "domain":
        lowered = value.lower().rstrip(".")
        suffix = lowered.rpartition(".")[2]
        if suffix in _FILENAME_SUFFIXES:
            return None
        return lowered if _routable_domain(lowered) else None

    return value


def _routable_domain(host: str) -> bool:
    if not host or any(host == name or host.endswith(f".{name}") for name in _NON_ROUTABLE_DOMAINS):
        return False
    suffix = host.rpartition(".")[2]
    return suffix not in _NON_ROUTABLE_TLDS


def _host_of_url(url: str) -> str:
    rest = url.split("://", 1)[-1]
    authority = rest.split("/", 1)[0]
    authority = authority.rpartition("@")[2]
    return authority.split(":", 1)[0].lower()


__all__ = ["Indicator", "extract_cves", "extract_indicators", "refang"]
