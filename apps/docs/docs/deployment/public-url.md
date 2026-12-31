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

Outside development the API logs a `public_url_unset` warning at startup if
neither `AISOC_PUBLIC_URL` nor `AISOC_CONSOLE_URL` is set. It still starts,
but every link it sends then points at `localhost`, which on any other
machine is that machine.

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

## HTTPS without a domain

For an install other machines reach, put the console behind the HTTPS front
door:

```bash
# .env
AISOC_PUBLIC_URL=https://10.20.0.5

make up-https
```

It adds one container publishing port 443 (and 80, which only redirects) in
front of the console. Its certificate is issued by an internal certificate
authority the front door creates on first start, for exactly the names and IP
addresses in `AISOC_PUBLIC_URL`, so it needs neither a domain nor internet
access. Browsers warn until that authority is trusted: download its root from
`https://<address>/aisoc-root-ca.crt` and add it to the trusted roots of the
machines that open the console, or push it with your device management.

To use a certificate you already have, put `cert.pem` and `key.pem` in a
directory, then set:

```bash
AISOC_TLS_CERT_DIR=/etc/aisoc/certs
AISOC_TLS="/certs/cert.pem /certs/key.pem"
```

Keep the default HTTPS port in `AISOC_PUBLIC_URL`: the front door listens on
443.
