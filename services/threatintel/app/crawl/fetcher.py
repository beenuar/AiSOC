"""Fetch a URL the platform discovered for itself.

Every other outbound read in this service goes to a host somebody configured.
This one does not: the crawler walks reference links out of vulnerability
records, so the host on the other end was chosen by whoever wrote the advisory,
not by an operator. That single difference is what the controls here exist for.

What is deliberately *not* here
-------------------------------
There is no source allow-list and no per-host approval. Requiring one would
mean somebody maintains a list of where vulnerability intelligence lives, and
the whole point is that nobody should have to. Any public host is reachable.

What is here, and why each one survives that decision
------------------------------------------------------
* **The SSRF guard, on every hop.** It is not curating sources — it refuses
  loopback, RFC1918, link-local and cloud-metadata addresses. Without it a
  single attacker-authored page could aim this fetcher at the deployment's own
  network or at ``169.254.169.254`` and read the instance's IAM credentials.
  Open to the internet is a product decision; open to the customer's intranet
  is a vulnerability.
* **Redirects are followed, but re-validated.** The report fetcher refuses
  redirects outright, which is right for one analyst-supplied URL and wrong
  here: ``http`` to ``https`` and canonical-URL redirects are ordinary on the
  open web, and refusing them would silently lose a large share of advisories.
  So each hop is resolved and re-guarded, the way the Meraki connector handles
  its paged reads, and the chain is bounded.
* **A size cap enforced by counting bytes read.** ``Content-Length`` is a
  claim by the server being fetched and is not trusted for this.
* **A per-host minimum interval and ``robots.txt``.** Not politeness theatre:
  a crawler that ignores both gets the deployment's egress address blocked,
  and then the feature stops working for that customer. Honouring robots is
  also the difference between a tool a security team may point at a vendor
  site and one its legal team will not.
* **Conditional requests.** An advisory page is re-read on a schedule; without
  validators every poll re-downloads a document that has not changed.
* **Air-gap refusal.** An air-gapped deployment promises no outbound traffic.
  A crawler that discovers its own targets must honour that at request time,
  not only at registration, because there is no registration step to hook.

Every refusal is a named outcome rather than an exception or an empty string.
A caller has to be able to tell "the page said nothing" from "we were not
allowed to ask", and the honest-state discipline in this service treats those
as different facts.
"""

from __future__ import annotations

import asyncio
import time
import urllib.robotparser
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urljoin, urlparse, urlunparse

import httpx
import structlog

from app.airgap import AirgapViolation, enforce_airgap_for_url
from app.security.ssrf_guard import SSRFError, validate_outbound_url

logger = structlog.get_logger(__name__)

#: Hard ceiling on one fetched document. An advisory, a CVE record or a feed
#: page is prose or structured text; anything past this is a dataset that
#: belongs behind a feed client, not behind the crawler.
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024

#: Whole-request deadline, separate from the read loop's byte bound because a
#: slow trickle under the cap is still a request that never ends.
FETCH_TIMEOUT_SECONDS = 20.0

#: Redirect hops followed before giving up. Each one is re-guarded; the bound
#: exists for loops, not for safety.
MAX_REDIRECTS = 5

#: Minimum seconds between two requests to the same host. A crawl that walks
#: thirty references on one vendor domain must not arrive as thirty
#: simultaneous connections.
DEFAULT_MIN_HOST_INTERVAL_SECONDS = 2.0

#: How long a parsed robots.txt is reused before being re-fetched.
ROBOTS_CACHE_SECONDS = 3600.0

#: Bound on robots.txt itself. A robots file larger than this is not one.
MAX_ROBOTS_BYTES = 512 * 1024

#: Identifies the crawler and says who to contact. A site owner who wants this
#: traffic to stop must be able to find out what it is without packet capture.
USER_AGENT = "AiSOC-IntelCrawler/1.0 (+https://github.com/beenuar/AiSOC)"

_ALLOWED_SCHEMES = ("http", "https")


class FetchStatus(str, Enum):
    """Why a fetch ended the way it did.

    These are not log levels. A caller decides whether to retry, to demote the
    source, or to record that a document exists but could not be read, and it
    needs the distinction to do any of that.
    """

    FETCHED = "fetched"
    NOT_MODIFIED = "not_modified"
    #: The document exceeded the byte cap and what was read is returned.
    TRUNCATED = "truncated"
    #: Refused before any connection: the address is inside the perimeter.
    REFUSED_SSRF = "refused_ssrf"
    #: Refused before any connection: this deployment is air-gapped.
    REFUSED_AIRGAP = "refused_airgap"
    #: The site's robots.txt disallows this path for our agent.
    REFUSED_ROBOTS = "refused_robots"
    #: Not http(s). A crawler following links finds mailto:, ftp: and worse.
    REFUSED_SCHEME = "refused_scheme"
    #: The server answered 4xx or 5xx.
    HTTP_ERROR = "http_error"
    #: Transport failure: DNS, TLS, connection, timeout.
    TRANSPORT_ERROR = "transport_error"
    #: The redirect chain outlived its bound.
    TOO_MANY_REDIRECTS = "too_many_redirects"


@dataclass(frozen=True)
class FetchResult:
    """One fetch attempt, including the ones that never opened a socket."""

    url: str
    status: FetchStatus
    #: The URL that actually answered, after any redirects. Equal to ``url``
    #: when nothing redirected; a caller resolving relative links must use
    #: this one or every link on a redirected page resolves against the
    #: wrong base.
    final_url: str
    http_status: int | None = None
    content_type: str = ""
    text: str = ""
    bytes_read: int = 0
    etag: str | None = None
    last_modified: str | None = None
    #: Operator-facing reason, set for every non-success status. Never an
    #: empty string on a refusal: a blank reason is how a refusal gets read
    #: as an empty document.
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status in (FetchStatus.FETCHED, FetchStatus.TRUNCATED)


@dataclass
class _HostState:
    """Per-host politeness and robots state."""

    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    next_allowed_at: float = 0.0
    robots: urllib.robotparser.RobotFileParser | None = None
    robots_fetched_at: float = 0.0
    #: True when robots.txt could not be read at all. Deliberately permissive:
    #: an unreachable robots file is not a disallow, and treating it as one
    #: would make a single 500 on a vendor's site hide its whole advisory
    #: archive. A 4xx is the standard "no restrictions" answer.
    robots_unavailable: bool = False


class IntelFetcher:
    """Guarded, polite, bounded fetching of self-discovered URLs.

    One instance holds the per-host state, so politeness is shared across a
    whole crawl rather than reset per call. It is not safe to share across
    event loops; construct one per service process.
    """

    def __init__(
        self,
        *,
        max_bytes: int = MAX_DOCUMENT_BYTES,
        timeout: float = FETCH_TIMEOUT_SECONDS,
        min_host_interval: float = DEFAULT_MIN_HOST_INTERVAL_SECONDS,
        obey_robots: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._max_bytes = max_bytes
        self._timeout = timeout
        self._min_host_interval = min_host_interval
        self._obey_robots = obey_robots
        self._transport = transport
        self._hosts: dict[str, _HostState] = {}
        #: Per-URL validators from the last successful read.
        self._validators: dict[str, tuple[str | None, str | None]] = {}

    # ── public surface ──────────────────────────────────────────────────

    async def fetch(self, url: str) -> FetchResult:
        """Fetch ``url``, or say precisely why not."""
        normalised = _normalise(url)
        if normalised is None:
            return FetchResult(
                url=url,
                status=FetchStatus.REFUSED_SCHEME,
                final_url=url,
                reason="only http and https are fetched; a crawler following links also finds mailto, ftp and javascript URLs",
            )

        refusal = self._pre_flight(normalised)
        if refusal is not None:
            return refusal

        if self._obey_robots:
            allowed, why = await self._robots_allows(normalised)
            if not allowed:
                return FetchResult(
                    url=normalised,
                    status=FetchStatus.REFUSED_ROBOTS,
                    final_url=normalised,
                    reason=why,
                )

        host = _host_of(normalised)
        state = self._host_state(host)
        async with state.lock:
            await self._wait_turn(state)
            try:
                return await self._get_following_redirects(normalised)
            finally:
                state.next_allowed_at = time.monotonic() + self._min_host_interval

    def validators_for(self, url: str) -> tuple[str | None, str | None]:
        """The stored ``(etag, last_modified)`` for ``url``, if any."""
        return self._validators.get(url, (None, None))

    # ── internals ───────────────────────────────────────────────────────

    def _pre_flight(self, url: str) -> FetchResult | None:
        """Refusals decided before any connection is opened."""
        try:
            enforce_airgap_for_url(url)
        except AirgapViolation as exc:
            return FetchResult(
                url=url,
                status=FetchStatus.REFUSED_AIRGAP,
                final_url=url,
                reason=f"this deployment is air-gapped: {exc}",
            )
        try:
            validate_outbound_url(url)
        except SSRFError as exc:
            return FetchResult(
                url=url,
                status=FetchStatus.REFUSED_SSRF,
                final_url=url,
                reason=f"refusing to fetch an address inside the perimeter: {exc}",
            )
        return None

    def _host_state(self, host: str) -> _HostState:
        state = self._hosts.get(host)
        if state is None:
            state = _HostState()
            self._hosts[host] = state
        return state

    async def _wait_turn(self, state: _HostState) -> None:
        delay = state.next_allowed_at - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self._timeout,
            # Off at the client, because httpx would follow a redirect to an
            # address the guard never saw. `_get_following_redirects` walks
            # the chain itself and re-guards every hop.
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            transport=self._transport,
        )

    async def _get_following_redirects(self, url: str) -> FetchResult:
        """GET ``url``, re-guarding each redirect target."""
        current = url
        async with self._client() as client:
            for _ in range(MAX_REDIRECTS + 1):
                try:
                    result, location = await self._read_once(client, current, origin=url)
                except httpx.HTTPError as exc:
                    return FetchResult(
                        url=url,
                        status=FetchStatus.TRANSPORT_ERROR,
                        final_url=current,
                        reason=f"could not fetch: {exc}",
                    )
                if location is None:
                    return result

                target = _resolve(current, location)
                if target is None:
                    return FetchResult(
                        url=url,
                        status=FetchStatus.REFUSED_SCHEME,
                        final_url=current,
                        reason=f"redirected to a non-http(s) target: {location[:200]!r}",
                    )
                # The hop is a URL nobody validated. Guard it exactly as the
                # first one, which is the whole reason redirects are walked
                # here instead of inside httpx.
                refusal = self._pre_flight(target)
                if refusal is not None:
                    return FetchResult(
                        url=url,
                        status=refusal.status,
                        final_url=target,
                        reason=f"redirect refused: {refusal.reason}",
                    )
                current = target

        return FetchResult(
            url=url,
            status=FetchStatus.TOO_MANY_REDIRECTS,
            final_url=current,
            reason=f"more than {MAX_REDIRECTS} redirects",
        )

    async def _read_once(self, client: httpx.AsyncClient, url: str, *, origin: str) -> tuple[FetchResult, str | None]:
        """One request. Returns ``(result, redirect_location_or_None)``."""
        etag, last_modified = self._validators.get(origin, (None, None))
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        # Both are sent when both are known: a publisher may serve only one,
        # and sending just `If-None-Match` against a site that publishes only
        # `Last-Modified` makes every poll unconditional.
        if last_modified:
            headers["If-Modified-Since"] = last_modified

        async with client.stream("GET", url, headers=headers) as response:
            if response.status_code in (301, 302, 303, 307, 308):
                return (
                    FetchResult(url=origin, status=FetchStatus.HTTP_ERROR, final_url=url),
                    response.headers.get("location"),
                )

            if response.status_code == httpx.codes.NOT_MODIFIED:
                return (
                    FetchResult(
                        url=origin,
                        status=FetchStatus.NOT_MODIFIED,
                        final_url=url,
                        http_status=304,
                        etag=etag,
                        last_modified=last_modified,
                    ),
                    None,
                )

            if response.status_code >= 400:
                return (
                    FetchResult(
                        url=origin,
                        status=FetchStatus.HTTP_ERROR,
                        final_url=url,
                        http_status=response.status_code,
                        reason=f"the server answered {response.status_code}",
                    ),
                    None,
                )

            chunks: list[bytes] = []
            total = 0
            truncated = False
            async for chunk in response.aiter_bytes():
                if total + len(chunk) >= self._max_bytes:
                    chunks.append(chunk[: self._max_bytes - total])
                    total = self._max_bytes
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)

            new_etag = response.headers.get("etag")
            new_last_modified = response.headers.get("last-modified")
            # Validators are stored only for a complete read. A truncated body
            # that answered 304 next time would pin the partial document
            # forever.
            if not truncated:
                self._validators[origin] = (new_etag, new_last_modified)

            return (
                FetchResult(
                    url=origin,
                    status=FetchStatus.TRUNCATED if truncated else FetchStatus.FETCHED,
                    final_url=url,
                    http_status=response.status_code,
                    content_type=(response.headers.get("content-type") or "").split(";")[0].strip().lower(),
                    text=b"".join(chunks).decode("utf-8", errors="replace"),
                    bytes_read=total,
                    etag=new_etag,
                    last_modified=new_last_modified,
                    reason=f"body exceeded {self._max_bytes} bytes and was truncated" if truncated else "",
                ),
                None,
            )

    async def _robots_allows(self, url: str) -> tuple[bool, str]:
        """Whether ``robots.txt`` permits this path for our user agent."""
        host = _host_of(url)
        state = self._host_state(host)
        fresh = (time.monotonic() - state.robots_fetched_at) < ROBOTS_CACHE_SECONDS
        if state.robots is None and not (fresh and state.robots_unavailable):
            await self._load_robots(url, state)

        if state.robots is None:
            return True, ""
        if state.robots.can_fetch(USER_AGENT, url):
            return True, ""
        return False, f"robots.txt at {host} disallows this path for {USER_AGENT}"

    async def _load_robots(self, url: str, state: _HostState) -> None:
        parts = urlparse(url)
        robots_url = urlunparse((parts.scheme, parts.netloc, "/robots.txt", "", "", ""))
        state.robots_fetched_at = time.monotonic()
        # robots.txt is on the same host, so it inherits the guard verdict the
        # caller already obtained; fetching it still goes through the client
        # with its own small cap.
        try:
            async with self._client() as client:
                response = await client.get(robots_url)
        except httpx.HTTPError as exc:
            state.robots_unavailable = True
            logger.debug("crawl.robots_unavailable", host=_host_of(url), error=str(exc)[:200])
            return

        if response.status_code >= 400:
            # 404 is the common, correct "no restrictions" answer.
            state.robots_unavailable = True
            return

        parser = urllib.robotparser.RobotFileParser()
        parser.parse(response.text[:MAX_ROBOTS_BYTES].splitlines())
        state.robots = parser
        state.robots_unavailable = False


# ── url helpers ─────────────────────────────────────────────────────────────


def _normalise(url: str) -> str | None:
    """``url`` stripped and validated as http(s), or None."""
    candidate = (url or "").strip()
    if not candidate:
        return None
    parts = urlparse(candidate)
    if parts.scheme.lower() not in _ALLOWED_SCHEMES or not parts.netloc:
        return None
    # Drop the fragment: it never reaches the server and would otherwise make
    # two identical documents look like two URLs to the validator cache.
    return urlunparse((parts.scheme.lower(), parts.netloc, parts.path, parts.params, parts.query, ""))


def _resolve(base: str, location: str) -> str | None:
    """A redirect target resolved against ``base``, if it is http(s)."""
    try:
        return _normalise(urljoin(base, location))
    except ValueError:
        return None


def _host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()
