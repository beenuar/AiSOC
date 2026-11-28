"""Turn a fetched body into plain text and links, with no third-party parser.

Two formats matter to the crawler and both are handled here with the standard
library only: XML feeds (RSS and Atom, which is how most vendors publish
advisories) and HTML (which is how the rest do).

Why stdlib rather than a parser library
----------------------------------------
``xml.etree`` is documented as vulnerable to entity-expansion attacks -- the
billion-laughs family -- and the usual answer is to add ``defusedxml``. The
answer taken here instead is to **refuse any document carrying a DOCTYPE or an
ENTITY declaration before parsing begins**. That removes the entire attack
class rather than mitigating it, costs no dependency, and is directly
testable: :mod:`tests.test_crawl_extract` feeds this a real billion-laughs
document and a real external-entity document and asserts both are refused.
``xml.etree`` has no external-entity resolver at all, so with declarations
refused there is nothing left for an attacker to expand.

No legitimate RSS or Atom feed needs a DOCTYPE. Refusing them costs nothing
real and the refusal is reported as its own outcome rather than as an empty
feed, because "this document was rejected" and "this feed has no entries" are
different facts.

For HTML the need is modest -- text and links, not a DOM -- so
``html.parser.HTMLParser`` is enough, with ``script`` and ``style`` content
dropped because a page's JavaScript is not its prose and would otherwise fill
the indicator list with minified noise.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin

# Parsed only through `parse_feed`, which calls `guard_xml` to refuse a
# document-type or entity declaration on the raw bytes before any parser
# sees them. That is stronger than defusedxml rather than weaker:
# defusedxml parses a document carrying a DOCTYPE and refuses the
# expansion, while this refuses the document. xml.etree has no
# external-entity resolver at all, so with declarations refused there is
# nothing left to expand. Pinned by real billion-laughs, external-entity
# and external-DTD payloads in tests/test_crawl_extract.py.
# nosemgrep: use-defused-xml
from xml.etree import ElementTree

#: Any of these appearing before the root element means the document declares
#: entities. Matched case-insensitively against the head of the document.
_DECLARATION_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)

#: How far into the document declarations are looked for. They are only legal
#: in the prolog, so this is generous rather than tight.
_PROLOG_BYTES = 8192

#: Elements whose text is markup machinery, not content.
_NON_PROSE = frozenset({"script", "style", "noscript", "template", "svg", "head"})

#: Elements after which a newline is inserted, so line-based indicator
#: extraction keeps separate list items on separate lines.
_BLOCK_LEVEL = frozenset(
    {
        "p",
        "div",
        "br",
        "li",
        "tr",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "pre",
        "section",
        "article",
        "header",
        "footer",
        "blockquote",
        "td",
        "th",
    }
)


class MalformedDocument(ValueError):
    """The document could not be parsed, with a reason worth logging."""


class UnsafeDocument(MalformedDocument):
    """The document declares entities and was refused before parsing.

    Its own class so a caller can record a refusal distinctly from a parse
    failure: one is a hostile or broken publisher, the other is a document we
    simply could not read.
    """


@dataclass(frozen=True)
class FeedEntry:
    """One item from an RSS or Atom feed."""

    title: str
    link: str
    summary: str
    published: str

    def text(self) -> str:
        """Title and summary as one block, for indicator extraction."""
        return f"{self.title}\n{self.summary}".strip()


@dataclass
class ParsedDocument:
    """Plain text plus the links found in a document."""

    text: str
    links: list[str] = field(default_factory=list)
    #: Feed self-advertisements found in HTML ``<link rel="alternate">``.
    #: This is how the crawler finds a vendor's advisory feed without anyone
    #: configuring it.
    feed_links: list[str] = field(default_factory=list)
    title: str = ""


def guard_xml(body: bytes | str) -> None:
    """Raise :class:`UnsafeDocument` if ``body`` declares entities."""
    raw = body.encode("utf-8", errors="replace") if isinstance(body, str) else body
    head = raw[:_PROLOG_BYTES]
    match = _DECLARATION_RE.search(head)
    if match is not None:
        kind = match.group(1).decode("ascii", errors="replace").upper()
        raise UnsafeDocument(
            f"the document declares a {kind}; entity declarations are refused before parsing "
            "because expanding them is the billion-laughs family, and no legitimate feed needs one"
        )


def parse_feed(body: str) -> list[FeedEntry]:
    """Entries from an RSS 2.0 or Atom document.

    Both formats in one function because the crawler does not know which it
    has until it looks, and a caller that had to choose would have to sniff
    the same bytes twice.
    """
    guard_xml(body)
    try:
        root = ElementTree.fromstring(body)  # noqa: S314 — declarations refused above
    except ElementTree.ParseError as exc:
        raise MalformedDocument(f"not well-formed XML: {exc}") from exc

    entries: list[FeedEntry] = []

    # RSS: <rss><channel><item>. Atom: <feed><entry>, namespaced.
    for item in root.iter():
        tag = _local(item.tag)
        if tag not in ("item", "entry"):
            continue
        entries.append(
            FeedEntry(
                title=_child_text(item, "title"),
                link=_entry_link(item),
                summary=_first_child_text(item, ("description", "summary", "content")),
                published=_first_child_text(item, ("pubDate", "published", "updated", "date")),
            )
        )
    return entries


def parse_html(body: str, *, base_url: str = "") -> ParsedDocument:
    """Visible text, links and any advertised feeds from an HTML document."""
    parser = _TextAndLinks(base_url=base_url)
    try:
        parser.feed(body)
        parser.close()
    except Exception as exc:  # noqa: BLE001 — HTMLParser raises assorted types on broken markup
        raise MalformedDocument(f"could not parse HTML: {exc}") from exc

    text = re.sub(r"\n{3,}", "\n\n", "".join(parser.chunks))
    text = "\n".join(line.rstrip() for line in text.splitlines())
    return ParsedDocument(
        text=text.strip(),
        links=_dedupe(parser.links),
        feed_links=_dedupe(parser.feed_links),
        title=parser.title.strip(),
    )


def to_text(body: str, content_type: str, *, base_url: str = "") -> ParsedDocument:
    """Dispatch on content type, falling back to treating the body as text.

    The fallback is deliberate: a server that mislabels an advisory as
    ``application/octet-stream`` should still have its CVE identifiers read,
    and plain text costs nothing to scan.
    """
    kind = (content_type or "").lower()
    if "html" in kind or "xhtml" in kind:
        return parse_html(body, base_url=base_url)
    if "xml" in kind or "rss" in kind or "atom" in kind:
        entries = parse_feed(body)
        return ParsedDocument(
            text="\n\n".join(entry.text() for entry in entries),
            links=_dedupe([entry.link for entry in entries if entry.link]),
        )
    return ParsedDocument(text=body)


# ── internals ───────────────────────────────────────────────────────────────


class _TextAndLinks(HTMLParser):
    """Collects prose, hrefs and advertised feeds in one pass."""

    def __init__(self, *, base_url: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.chunks: list[str] = []
        self.links: list[str] = []
        self.feed_links: list[str] = []
        self.title = ""
        self._suppress_depth = 0
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _NON_PROSE:
            self._suppress_depth += 1
            return
        attributes = {name.lower(): (value or "") for name, value in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "a" and attributes.get("href"):
            self._record_link(attributes["href"])
        elif tag == "link":
            rel = attributes.get("rel", "").lower()
            link_type = attributes.get("type", "").lower()
            href = attributes.get("href", "")
            if href and ("rss" in link_type or "atom" in link_type) and "alternate" in rel:
                self.feed_links.append(self._absolute(href))
        if tag in _BLOCK_LEVEL:
            self.chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _NON_PROSE:
            self._suppress_depth = max(0, self._suppress_depth - 1)
            return
        if tag == "title":
            self._in_title = False
        if tag in _BLOCK_LEVEL:
            self.chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._suppress_depth:
            return
        if self._in_title:
            self.title += data
        self.chunks.append(data)

    def _record_link(self, href: str) -> None:
        resolved = self._absolute(href)
        if resolved:
            self.links.append(resolved)

    def _absolute(self, href: str) -> str:
        candidate = unescape(href.strip())
        if not candidate or candidate.startswith(("#", "javascript:", "mailto:", "data:")):
            return ""
        if not self.base_url:
            return candidate
        try:
            return urljoin(self.base_url, candidate)
        except ValueError:
            return ""


def _local(tag: str) -> str:
    """An element name with any XML namespace stripped."""
    return tag.rpartition("}")[2] if "}" in tag else tag


def _child_text(element: ElementTree.Element, name: str) -> str:
    for child in element:
        if _local(child.tag) == name:
            return (child.text or "").strip()
    return ""


def _first_child_text(element: ElementTree.Element, names: tuple[str, ...]) -> str:
    for name in names:
        value = _child_text(element, name)
        if value:
            return value
    return ""


def _entry_link(element: ElementTree.Element) -> str:
    """RSS puts the URL in the element text; Atom puts it in ``href``."""
    for child in element:
        if _local(child.tag) != "link":
            continue
        href = child.attrib.get("href")
        if href:
            rel = child.attrib.get("rel", "alternate")
            if rel in ("alternate", ""):
                return href.strip()
            continue
        if child.text and child.text.strip():
            return child.text.strip()
    return ""


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


__all__ = [
    "FeedEntry",
    "MalformedDocument",
    "ParsedDocument",
    "UnsafeDocument",
    "guard_xml",
    "parse_feed",
    "parse_html",
    "to_text",
]
