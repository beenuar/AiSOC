---
id: public-url
title: Install address (AISOC_PUBLIC_URL)
sidebar_label: Install address
---

# Telling AiSOC where it lives

AiSOC runs wherever you put it: a laptop, a VM reached by a private IP, a
cluster behind an internal hostname, or a public domain. It needs to know the
address people open the console at, because several things are built from it:

- links AiSOC sends: sign-in and invite links, Slack, Teams and escalation
  cards, playbook verification links and shared replays;
- the browser checks: the CORS allow-list of every service and the passkey
  relying party;
- the OAuth callback an identity provider redirects back to.

All of them come from one setting, `AISOC_PUBLIC_URL`.

## Setting it

Give the address as a browser origin: scheme, host and, if it isn't the
default, port. No path.

```bash
# Reached by IP only
AISOC_PUBLIC_URL=https://10.20.0.5

# Reached by an internal name and by IP; the first is used in links
AISOC_PUBLIC_URL=https://aisoc.corp.internal,https://10.20.0.5
```

- **Docker Compose:** put it in `.env`. Left empty, Compose uses
  `http://localhost:3000`, which is right for a laptop and nothing else.
- **Helm:** set `global.publicUrl`. Every service receives it as
  `AISOC_PUBLIC_URL`.

In production the API refuses to start if neither `AISOC_PUBLIC_URL` nor
`AISOC_CONSOLE_URL` is set, and the error names the setting. Without it every
link would point at `localhost`, which on any other machine is that machine.

## What derives from it

| Setting | Derived value | Set it yourself when |
|---|---|---|
| `AISOC_CONSOLE_URL` | the first entry | links should use a different address |
| `AISOC_CORS_ORIGINS` | every entry | another site of yours calls the API from a browser |
| `PASSKEY_RP_ID` | the host of the first entry that has a name | passkeys should be scoped to a parent domain |
| `PASSKEY_RP_ORIGINS` | every entry that has a name | |
| `OAUTH_PUBLIC_BASE_URL` | the first entry | the API is published on an address of its own |

A setting you give a value always wins over the derived one. A setting passed
empty counts as not set.

## Installs without a domain name

Everything works when the console is reached by IP, with one exception:
**passkeys**. Browsers bind a passkey to a domain name and refuse to create
one for an IP address. On an install whose `AISOC_PUBLIC_URL` holds only IP
addresses, passkey sign-in is unavailable and the API says so; sign in with a
password and an authenticator app instead. Adding an internal host name to
`AISOC_PUBLIC_URL` makes passkeys available.
