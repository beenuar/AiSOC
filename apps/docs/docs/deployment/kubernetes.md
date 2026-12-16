---
sidebar_position: 2
---

# Kubernetes Deployment

The supported way to run AiSOC on Kubernetes is the Helm chart shipped at [`infra/helm/aisoc/`](https://github.com/beenuar/AiSOC/tree/main/infra/helm/aisoc) in the repo. It deploys the CORE services (api, ingest, enrichment, alert-fusion, agents, actions, connectors, threatintel, realtime, web) and the LLM gateway, with Kafka as a StatefulSet and optional bundled Postgres and Redis via subcharts. UEBA, honeytokens, purple team and the MCP server are optional components, and so are the Slack bot, the Teams bot, the escalation bridge and the osquery TLS server under `optionalServices`; all of these are off by default.

## Helm chart (in-repo)

```bash
git clone https://github.com/beenuar/AiSOC.git
cd AiSOC

# The chart depends on the Bitnami postgresql and redis charts. A clean
# machine has no repository definitions, so `helm dependency update` fails
# with "no repository definition for https://charts.bitnami.com/bitnami"
# before it starts. This line was missing, which meant the documented
# Kubernetes path failed at its first command.
helm repo add bitnami https://charts.bitnami.com/bitnami
helm repo update

helm dependency update infra/helm/aisoc

helm install aisoc infra/helm/aisoc \
  --namespace aisoc --create-namespace \
  --set secrets.openai.apiKey=sk-... \
  --set postgresql.auth.password=changeme
```

## The `aisoc-secrets` Secret the chart expects you to create

Every service reads `envFrom` a Secret named `aisoc-secrets` that the chart
deliberately does **not** create — secret material belongs to the operator,
not to a values file that lands in a Helm release record. A chart install
sets `global.environment` to `production`, and in production the API
**refuses to boot on placeholder or missing secrets** (by design: the
alternative is a deployment that silently runs with a known `SECRET_KEY`).
Found live on a 2026-12-08 kind bring-up: the literal install above crashes
every Python service until this Secret exists.

```bash
kubectl -n aisoc create secret generic aisoc-secrets \
  --from-literal=DATABASE_URL='postgresql+asyncpg://aisoc:<password>@<host>:5432/aisoc?sslmode=require' \
  --from-literal=database-url='postgresql+asyncpg://aisoc:<password>@<host>:5432/aisoc' \
  --from-literal=REDIS_URL='redis://:<password>@<host>:6379/0' \
  --from-literal=SECRET_KEY="$(openssl rand -hex 32)" \
  --from-literal=JWT_SECRET="$(openssl rand -hex 32)" \
  --from-literal=AISOC_CREDENTIAL_KEY="$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')" \
  --from-literal=METRICS_TOKEN="$(openssl rand -hex 24)" \
  --from-literal=REALTIME_INTERNAL_TOKEN="$(openssl rand -hex 24)" \
  --from-literal=AISOC_REALTIME_JWT_SECRET="$(openssl rand -hex 32)" \
  --from-literal=AISOC_SERVICE_TOKEN="$(openssl rand -hex 24)" \
  --from-literal=AISOC_THREATINTEL_SERVICE_TOKEN="$(openssl rand -hex 24)"
```

The sharp edges, each learned by hitting it:

- **`AISOC_CREDENTIAL_KEY` must be a Fernet key** (32 url-safe base64
  bytes, generated above with `cryptography`), not arbitrary hex — the
  connectors service refuses anything else at vault construction.
- **`database-url` (kebab-case) is a second, separate key**: the UEBA
  deployment maps it explicitly rather than inheriting `DATABASE_URL`, and
  UEBA's asyncpg path does not accept an `sslmode` query parameter — give
  it the bare URL and let the cluster's network policy carry the transport
  guarantee, or terminate TLS in front of Postgres.
- **`DATABASE_URL` must name an explicit `sslmode`** in production — the
  API refuses the libpq default (`prefer`), and refuses `disable` outright.
  `sslmode=require` is the floor; a test cluster whose Postgres has no TLS
  must run with `global.environment=development` (which is what the chart's
  own `ci/` overlays do) rather than weaken the production gate.
- **Kafka is not deployed by default** (`kafka.deploy.enabled=false`): the
  chart points every consumer at an external broker you provide. Set
  `kafka.deploy.enabled=true` to run the chart's own StatefulSet, and on a
  cleartext in-cluster broker set `AISOC_ALLOW_CLEARTEXT_KAFKA=1` in
  `aisoc-secrets`, or the realtime service refuses to read security
  telemetry in the clear (its error names the variable).
- For a disposable test cluster, `infra/helm/aisoc/ci/datastores.yaml`
  ships a single-pod Postgres and Redis with the two-role split the RLS
  policies require — explicitly not a production shape.

The image tags come from the chart's `appVersion`, so there is nothing to
override for a working install. To pin a different release, note that every
service lives under `services.<name>` — `--set api.image.tag=...` addresses a
path no template reads and silently changes nothing:

```bash
  --set services.api.image.tag=v12.0.0 \
  --set services.web.image.tag=v12.0.0
```

Override any of the defaults in [`infra/helm/aisoc/values.yaml`](https://github.com/beenuar/AiSOC/blob/main/infra/helm/aisoc/values.yaml). For production deployments, walk through the [Hardening Runbook](https://github.com/beenuar/AiSOC/blob/main/docs/runbooks/HARDENING.md) before exposing the platform on the public internet.

## Schema migrations and upgrades

A chart install sets `global.environment` to production, and the API only
applies migrations at boot when the environment is dev-class. So **`helm
upgrade` on its own does not migrate**: it rolls new code onto the previous
release's schema, every probe passes, and the first symptom is a request
failing on a column that does not exist.

Ask for the migration explicitly:

```bash
helm upgrade aisoc infra/helm/aisoc --set runMigrations=true
```

That renders
[`templates/migrations-job.yaml`](https://github.com/beenuar/AiSOC/blob/main/infra/helm/aisoc/templates/migrations-job.yaml),
a `pre-install,pre-upgrade` hook at weight `-10` — ahead of anything else a
hook might do, because nothing should touch the new schema before it exists.
Four properties worth knowing:

- **Off by default.** `runMigrations: false`. A schema change is the one
  operation with no undo, so the flag is your consent — the same role
  `make upgrade` plays on the Compose side. Take a database backup first; the
  hook cannot roll a migration back.
- **Strict.** The Job sets `AISOC_MIGRATIONS_STRICT=1`. Without it the runner
  logs each failure and returns normally, so the Job exits 0, the hook passes,
  and the upgrade proceeds onto a partially-applied schema. It is set in the
  template rather than left to you, because the one thing this must never do is
  report success over a broken schema.
- **A hook, not an init container.** An init container runs once per pod: with
  `replicaCount: 2` that is two concurrent migration runs racing on every
  rollout, restart and reschedule — and it would migrate on a node drain. The
  hook runs once, before the Deployment is patched, and its failure aborts the
  upgrade with the old pods still serving the schema they match.
- **One source of connection detail.** The Job reads the same Secret and
  ConfigMap the API Deployment does, so it cannot end up migrating a different
  database from the one the application talks to.

The previous run's Job is deleted as the next one is created, so a failed
upgrade leaves its Job and its logs in the namespace:

```bash
kubectl -n aisoc logs job/aisoc-migrations
```

To migrate on your own schedule instead of at upgrade time, run the chain by
hand as the **owner** role:

```bash
kubectl -n aisoc exec deploy/aisoc-api -- python -m app.scripts.run_migrations
```

Either way, migrate before or during the rollout, never after. The full
procedure, the per-major breaking-change table and what upgrade testing does
and does not cover are in [Upgrades](../operations/upgrades.md); the
replica-level detail is in [HA deployment](../operations/ha-deployment.md).

## Container images

All images are published to GHCR and Cosign-signed:

```
ghcr.io/beenuar/aisoc-core-api:v12.0.0
ghcr.io/beenuar/aisoc-agents:v12.0.0
ghcr.io/beenuar/aisoc-realtime:v12.0.0
ghcr.io/beenuar/aisoc-ingest:v12.0.0
ghcr.io/beenuar/aisoc-enrichment:v12.0.0
ghcr.io/beenuar/aisoc-web:v12.0.0
```

The tags above are an example pinned to a release. The current one is whatever
the chart's `appVersion` says, and a default install needs no tag at all.

The chart itself is published to an OCI registry from v11.3.0 onward:

```bash
helm show chart oci://ghcr.io/beenuar/charts/aisoc
```

This page previously named `oci://ghcr.io/beenuar/aisoc`, where no chart has
ever been pushed: the command answered `not found`. A published command is a
claim like any other, so `release.yml` now packages, lints and pushes the
chart on every tag, and re-checks that its `appVersion` names images that
exist. Until the first release carrying that job, install from a checkout as
shown below.

### The chart's version, and one coordinate that meant two things

`Chart.yaml` carries two versions. `appVersion` is the application, and is
what every unpinned `tag:` in `values.yaml` falls back to. `version` is the
chart's own, and it is what `--version` selects.

**If you pinned `--version 5.9.2`, pull it again and check what you have.**
v12.3.2 published chart 5.9.2 with `appVersion: v12.3.2`; v13.0.0 bumped
`appVersion` and left the chart version alone, and `helm push` overwrote the
existing version rather than refusing it. `charts/aisoc:5.9.2` therefore names
`v13.0.0` today and named `v12.3.2` before 29 September 2026. The replaced
bytes are gone and cannot be restored — the coordinate is honest from 6.0.0
onward, and 5.9.2 stays ambiguous forever.

`scripts/check_chart_version.py` is what stops the next one. It refuses a
release whose `appVersion` moved while the chart version did not, refuses a
chart edit with no version bump, and asks GHCR whether the version about to be
pushed already exists holding different content — comparing the unpacked
files, because `helm package` output is not byte-reproducible. What it does
not decide is whether a bump is a major, a minor or a patch: nothing in a diff
knows whether a renamed `values.yaml` key breaks your values file, so that
judgement stays with a human.

`scripts/check_published_images.py` resolves every one of these against GHCR
daily, so a name or tag that stops existing fails a build rather than a
`helm install`. It asks whether the tag exists and whether the image behind it
holds the version its tag names — not whether the page names the newest
release, which is why this list can lag one and still pass. This list read `v5.2.0` until v11.1.0 — a tag no image has
ever carried — and two of the names, `aisoc-api` and `aisoc-mcp`, have never
been published at all. The API image is `aisoc-core-api`; the MCP server ships
inside it rather than as its own image.

Verify a signature before deploying:

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/beenuar/AiSOC' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/beenuar/aisoc-core-api:v12.0.0
```

## Scaling

The chart deploys `api`, `ingest`, `enrichment`, `alert-fusion`, `agents`,
`actions`, `connectors`, `threatintel`, `web` and `realtime`. `ueba`,
`honeytokens`, `purpleTeam` and `mcp` are off by default, as are the four
`optionalServices`:

| Component | Enable with | Needs |
| --- | --- | --- |
| Slack bot | `--set optionalServices.slack-bot.enabled=true` | `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`, the API and actions service tokens, `AISOC_INTERNAL_TOKEN` |
| Teams bot | `--set optionalServices.teams-bot.enabled=true` | `AISOC_TEAMS_CALLBACK_SECRET`, `TEAMS_APPROVALS_WEBHOOK_URL`, the two service tokens |
| Escalation bridge | `--set optionalServices.escalations.enabled=true` | `DATABASE_URL` (runtime role), `AISOC_ESCALATION_TEAMS_URL`. One replica, state on a 1 Gi volume, so a restart does not page every open case again |
| osquery TLS server | `--set optionalServices.osquery-tls.enabled=true` | `DATABASE_URL`, `DATABASE_MIGRATION_URL`, `AISOC_OSQUERY_TLS_ENROLL_SECRET`, `SECRET_KEY`, `AISOC_SERVICE_TOKEN` |

Each reads its secrets from the release's `<release>-secrets` Secret, or per
variable through `optionalServices.<name>.secretEnv`. The addresses of the
API, actions and ingest are filled in from the release's own Services.

```bash
kubectl scale deployment aisoc-agents --replicas=3 -n aisoc
kubectl scale deployment aisoc-api --replicas=2 -n aisoc
```

Horizontal Pod Autoscaler manifests are included in the chart — enable them
with `--set services.api.autoscaling.enabled=true` (and similarly for
`agents`, `realtime`). As above, the `services.` prefix is load-bearing.

## Ingress

The chart ships an Ingress template. Configure your hostnames via values:

```yaml
ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: aisoc.example.com         # web (Next.js, port 3000)
      paths: [ "/" ]
    - host: api.aisoc.example.com     # api (FastAPI, port 8000)
      # /livez and /readyz, not /healthz — the API serves /health, /livez and
      # /readyz. /healthz belongs to realtime, mcp and osquery-tls, and 404s
      # here. Probe /readyz for readiness and /livez for liveness.
      paths: [ "/api", "/livez", "/readyz" ]
    - host: ws.aisoc.example.com      # realtime (WebSocket + push, port 8002)
      paths: [ "/ws" ]
    - host: mcp.aisoc.example.com     # MCP server (port 8003) — optional
      paths: [ "/mcp" ]
  tls:
    - secretName: aisoc-tls
      hosts:
        - aisoc.example.com
        - api.aisoc.example.com
        - ws.aisoc.example.com
        - mcp.aisoc.example.com
```

## Network policies

The chart includes opinionated `NetworkPolicy` resources that restrict each service to only the dependencies it needs (for example, `agents` can reach Postgres, NATS, and OpenSearch but not the public internet). Enable them with `--set networkPolicies.enabled=true`. They are off by default to keep first-time installs frictionless, and on for any environment that holds real telemetry.
