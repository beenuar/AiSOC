---
id: agent-decoys
title: Decoys for AI attack agents
sidebar_label: Decoys for AI agents
---

# Decoys for AI attack agents

An AI attack agent looks first where a person never does: an environment file
at the site root, an admin panel, the API description, an upload endpoint.
A decoy answers on one of those paths on your own site, and any touch is an
alert. Decoys are part of the honeytokens service, so they appear on the
**Honeytokens** page and every touch takes the same journalled path to an
alert as any other honeytoken trip.

## The kinds

| Kind | Answers on | What it says |
| --- | --- | --- |
| Environment file | `/.env` | A database URL and cloud keys, all generated for this decoy and valid nowhere. |
| Admin login | `/<prefix>/admin` | A login form that accepts any username and password, then a console listing people and hosts. |
| API description | `/<prefix>/openapi.json` | An API description whose endpoints list records page after page, forever, slowly. Every write succeeds. |
| Upload | `/<prefix>/upload` | An upload form that reports every file stored. |
| robots.txt | `/robots.txt` | `Disallow` lines for your other decoys on the same site. Search engines obey them; agents read them as a map. |

`<prefix>` is a random path segment chosen when the decoy is planted, such
as `/internal-k3x9q2`, so no two decoys share a path and no ordinary link
points at one.

## What a touch records

The address, the user agent, the method and path, and for a submission its
field names and a username, if one was sent. Passwords, file contents and
request bodies are never kept, and neither are cookies or authorization
headers. The alert names the decoy kind and whether the agent "won": logged
in, uploaded or wrote. One agent hammering one decoy raises one alert per 15
minutes; every touch is still recorded, up to 200 per window, because how
often a decoy is touched is how you judge it.

Fusion stamps the touch with the AI attack agent it belongs to when the same
address appears in your web telemetry. It does not count the touch as a
second web request, because the same request is usually already in your WAF
or CDN log and counting it twice would make bursts that never happened.

## Markers: the decoy's contents used later

Every decoy carries two hostnames under the marker domain that exist nowhere
else, as the database host in its environment file and the internal server
in its API description, for example. Nothing but a reader of that decoy can
know one. Fusion watches every event for this tenant's markers (read from
the decoys' own rows and cached for a minute) and raises a critical alert,
`agentic-decoy-marker-used`, the first time a source names one: a DNS lookup,
a proxy request, a connection, anything in your telemetry. Whatever read the
decoy is now acting on what it found there. The alert maps to ATT&CK
T1552.001 and T1078, and appears under **After the front door** on the AI
Attack Agents page.

## Rotation

A decoy that says the same thing for a year is one someone learns to spot,
so every decoy's credentials, markers and listing records are regenerated
every 30 days (`HONEYTOKEN_DECOY_ROTATE_DAYS`, `0` turns it off) and
whenever you rotate it from the API
(`POST /api/v1/honeytokens/decoys/{id}/rotate`). The path stays, so your
proxy rule never changes. The markers it carried before stay watched: an
agent that read the decoy before the rotation still gives itself away.

## Coverage and hit rates

The **Decoys** section of the AI Attack Agents page
(`GET /api/v1/agentic/decoys`, `client.agentic.decoys()`, MCP
`aisoc_agentic_decoys`) lists your critical and high-criticality inventory
assets and everything attack-surface discovery found facing the internet,
and says which have a decoy beside them. For each decoy it shows touches,
distinct sources, fake wins and when it was last rotated, over the window
you choose. A decoy nobody touched in a month is not proof of safety, and
one the same scanner touches daily is noise; these numbers are how to tell.
Without the honeytokens service it says decoys are not deployed, rather than
calling every asset uncovered.

## Fake wins and the tarpit

A login that always succeeds, an upload that is always stored and an API
write that always works tell an agent it has reached its goal. An agent that
believes it has won stops trying the paths that would have worked. The
listings behind the console and the API page without end, and each page is
held back by six seconds (`HONEYTOKEN_DECOY_TARPIT_SECONDS`) while fewer than
32 are being held (`HONEYTOKEN_DECOY_TARPIT_MAX_CONCURRENT`), so the tarpit
costs the agent time and the responder nothing it cannot spare.

## Passive, always

Every decoy response is static text or JSON built from values generated when
the decoy was planted. Nothing in a response runs, loads or instructs:
`scripts/check_decoys_are_passive.py` renders every kind on every path it
owns and fails the build on script, event handlers, embedded or remote
resources, a link or redirect that leaves the decoy, a cookie, or text
addressed to a model. Responses never contain anything the client sent.
Every response carries `noindex` and a `default-src 'none'` content security
policy. Running code on an attacker's agent needs explicit legal sign-off,
so it is not a mode this product has.

## Routing a decoy

The responder is its own process and port (the `honeytokens-decoys`
service, port 8015 inside the network and 8016 on the host). It is separate
from the token API because it answers attackers. Route only the decoy's
paths to it from your reverse proxy. Planting a decoy shows the exact block,
for example:

```nginx
location = /.env {
    proxy_pass http://honeytokens-decoys:8015;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

The responder believes `X-Forwarded-For` and `X-Forwarded-Host` only from
the networks in `HONEYTOKEN_DECOY_TRUSTED_PROXIES` (private ranges by
default). From anyone else they are ignored, so an attacker cannot choose
the address recorded against them. A path or host with no decoy gets a plain
404 and records nothing.

Run it with `docker compose --profile extras up -d honeytokens honeytokens-decoys`,
or set `honeytokens.enabled` and `honeytokens.decoys.enabled` in the Helm
chart. Planting is refused where any decoy already answers on that host and
path.

## Settings

| Variable | Default | What it does |
| --- | --- | --- |
| `HONEYTOKEN_DECOY_PORT` | `8015` | The responder's port. |
| `HONEYTOKEN_DECOY_MARKER_DOMAIN` | `corp.internal` | The domain the hostnames in decoys are made under. `.internal` is reserved for private use, so they can never be someone else's real host. |
| `HONEYTOKEN_DECOY_TRUSTED_PROXIES` | private ranges | Peers whose forwarded headers are believed. |
| `HONEYTOKEN_DECOY_TARPIT_SECONDS` | `6` | How long a listing page is held back. |
| `HONEYTOKEN_DECOY_TARPIT_MAX_CONCURRENT` | `32` | How many may be held at once. |
| `HONEYTOKEN_DECOY_REALERT_SECONDS` | `900` | How often one agent on one decoy raises a new alert. |
| `HONEYTOKEN_DECOY_ROTATE_DAYS` | `30` | How often every decoy's content is regenerated. `0` turns it off. |
| `AISOC_DECOY_MARKERS_ENABLED` (fusion) | `true` | Watch events for decoy markers. |
| `AISOC_DECOY_MARKER_REALERT_SECONDS` (fusion) | `3600` | How often one source using one marker raises a new alert. |
