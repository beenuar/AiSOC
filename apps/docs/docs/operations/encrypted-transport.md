---
title: Encrypted transport profile
sidebar_label: Encrypted transport
sidebar_position: 7
---

# Encrypted transport profile

On the default stack, traffic between the services and their datastores
crosses the container network in plaintext. The encrypted-transport profile
changes that for every connection to Postgres, Redis and Kafka: each one is
TLS, verified against a private certificate authority, and the datastores
refuse anything that is not.

```bash
make up-tls
# or
docker compose -f docker-compose.yml -f infra/compose/docker-compose.tls.yml up -d
```

## What it does

| Datastore | Refuses | Accepts |
|-----------|---------|---------|
| Postgres | Any network connection that is not TLS, and any TLS connection without a client certificate signed by the profile's CA | TLS, a CA-signed client certificate, and the role's password |
| Redis | The plaintext port is closed | TLS, and the password |
| Kafka | Plaintext, and TLS without a CA-signed client certificate | Mutual TLS |

Each service connects with `sslmode=verify-full`, `rediss://` and
`KAFKA_SECURITY_PROTOCOL=SSL`, so it also checks the datastore's certificate
against the hostname it dialled. No datastore port is published to the host.
Kafka keeps a plaintext listener bound to the broker's own loopback, so its
health check works; nothing outside the broker's container can reach it.

## Certificates

`pki-init` runs once before anything that needs a certificate
(`services/api/app/scripts/generate_internal_pki.py`). It creates a private CA
and issues a certificate to each datastore and to each service that talks to
them. Every consumer has its own volume holding only its own key, owned by the
user its image runs as and readable by no one else. The CA's key stays in a
volume mounted into `pki-init` alone.

Services trust `trust.pem`, the public roots plus this CA, so a connector that
calls a vendor over HTTPS still verifies the vendor.

Re-running keeps the CA and any certificate that is valid for more than 30
days, and reissues the rest. To rotate everything, remove the `pki-authority`
volume and restart: every certificate is reissued under a new CA.

## How it is kept true

`infra/compose/docker-compose.tls.yml` is generated from `docker-compose.yml`
by `scripts/generate_tls_overlay.py`, which finds every datastore setting by
its value. `tests/test_tls_profile_overlay.py` fails if the committed overlay
is out of date, or if any client in the base stack would still connect to a
datastore without TLS once the overlay is applied, so a service added later
cannot join in the clear.

`.github/workflows/tls-profile.yml` runs the profile on a real Docker host:
one real event goes through ingest, Kafka, fusion and Postgres, Postgres
confirms every network session is encrypted, and each datastore refuses a
plaintext and a certificate-less connection while the same probe with the
right certificate succeeds.

## What it does not cover

HTTP between AiSOC's own services is authenticated (each service presents its
own credential, see workload identities) but is not encrypted by this profile.
Terminate TLS for the console and API at your reverse proxy as before.
