/** @type {import('next').NextConfig} */

const fs = require('fs');
const path = require('path');

// Repo-root VERSION file is the single source of truth for the app version.
// Baked into the bundle at build time since the browser has no way to read a
// file off the deployed container's disk; `GET /api/runtime-config` serves it
// to the console, and `useConsoleVersion` is the only thing that reads it.
//
// The fallback is an empty string, not "0.0.0". A build context that does not
// carry the file through (a Dockerfile COPY list out of sync, `next build`
// from an unexpected working directory) has not told us the version, and
// "0.0.0" is a version-shaped answer to a question nobody answered — the
// console rendered it as `v0.0.0` beside a real release. It also made the
// runtime route's own "unknown" branch unreachable, because the substituted
// value was always present. Empty means absent, and absent renders as
// "unknown".
let APP_VERSION = '';
try {
  APP_VERSION = fs
    .readFileSync(path.resolve(__dirname, '..', '..', 'VERSION'), 'utf8')
    .trim();
} catch {
  console.warn(
    '[next.config.js] Could not read repo-root VERSION file; this build will report its version as unknown',
  );
}

// ─── Server-side rewrite targets ────────────────────────────────────────────
//
// These are the *origin* URLs the Next.js server uses when proxying
// `/api/v1/*`, `/api/v1/contextual/*`, `/ws/*` and `/sse` to downstream
// services. They never reach the browser — only the Node.js process.
//
// Defaults are localhost for `pnpm --filter @aisoc/web dev` outside Docker.
// In the demo Compose stack the `web` service overrides these via env to
// Docker DNS names (`http://api:8000`, `http://agents:8084`,
// `http://realtime:4000`).
const REALTIME_HOST = process.env.REALTIME_URL || 'http://localhost:8086';
const API_HOST = process.env.API_URL || 'http://localhost:8000';
const AGENTS_HOST = process.env.AGENTS_URL || 'http://localhost:8001';
// Fusion service exposes /entity-risk/*, /ml/*, /metrics, /health at root.
// We surface those to the browser under the same-origin namespace
// /api/v1/fusion/* so the bundle stays host-agnostic.
//
// When FUSION_URL is unset (e.g. the demo Fly.io stack with no fusion
// deployment), the rewrite is omitted entirely so /api/v1/fusion/* falls
// through to the core API catch-all, which exposes a graceful fusion
// gateway (services/api/app/api/v1/endpoints/fusion.py).
const FUSION_HOST = process.env.FUSION_URL || '';
// ENRICHMENT_URL is no longer read: the enrichment rewrites were removed
// (GHSA-qf6m-hgwv-65f9) — see the note in rewrites() below.
const OSQUERY_TLS_HOST = process.env.OSQUERY_TLS_URL || 'http://localhost:8090';
// Both services are `extras`-profile, so the default points at the published
// host port rather than a compose service name: a developer who started them
// gets a working page, and a deployment that did not start them gets a
// connection error rather than a 404 from the console itself.
const HONEYTOKENS_HOST = process.env.HONEYTOKENS_URL || 'http://localhost:8008';
const PURPLE_TEAM_HOST = process.env.PURPLE_TEAM_URL || 'http://localhost:8006';
// Ingest, so a machine outside the host can send events through the console's
// origin (and the HTTPS front door in front of it) instead of someone
// publishing the ingest port. Ingest authenticates every request with its own
// token before reading the body; the proxy adds reach, not access. The default
// is the published host port for a console run outside Docker.
const INGEST_HOST = process.env.INGEST_URL || 'http://localhost:8081';

const nextConfig = {
  reactStrictMode: true,
  // The rewrites below proxy the console to agents, fusion and the rest, and
  // Next's proxy gives up after 30 s by default. Copilot's own model budget
  // is also 30 s (safe_chat_completions_request), after which it answers
  // with a labelled template, so on a slow model the proxy always cut the
  // connection first: "socket hang up" and a bare 500 instead of the honest
  // fallback. Long agent calls (investigations, hunts) hit the same wall.
  experimental: {
    proxyTimeout: Number(process.env.AISOC_PROXY_TIMEOUT_MS) || 120_000,
  },
  transpilePackages: ['@aisoc/ui', '@aisoc/types', '@aisoc/report-card'],
  // pnpm monorepo: anchor Turbopack at the repository root so it can resolve
  // the hoisted `next` package via apps/web/node_modules/next (symlink into
  // the root .pnpm store). Setting this to __dirname caused Turbopack to
  // fail in CI with "We couldn't find the Next.js package (next/package.json)".
  turbopack: {
    root: path.resolve(__dirname, '..', '..'),
  },
  // Mock data in views uses shapes that diverge from the strict typed API
  // contracts. We rely on per-package type-checks (pnpm --filter <pkg> tsc)
  // for correctness; during the production build we skip Next.js's strict
  // gate so the dev container ships even when mock fixtures lag behind a
  // type change. Real API responses are validated at runtime.
  typescript: {
    ignoreBuildErrors: true,
  },
  // ─── Client-side env (baked into the JS bundle at build time) ────────────
  //
  // Defaults are empty strings, which makes every fetch in `lib/api.ts`
  // emit a same-origin path (e.g. `/api/v1/alerts`). Next.js then proxies
  // those paths to the correct service via the rewrites below. This keeps
  // a single image working on:
  //   - localhost:3000 (developer machine)
  //   - https://tryaisoc.com (Cloudflare Tunnel)
  //   - any reverse-proxy in between
  //
  // Override via build args / docker-compose if you ever want the bundle to
  // call a different origin directly (skipping the Next proxy).
  env: {
    NEXT_PUBLIC_API_URL: process.env.NEXT_PUBLIC_API_URL || '',
    NEXT_PUBLIC_AGENTS_URL: process.env.NEXT_PUBLIC_AGENTS_URL || '',
    NEXT_PUBLIC_ACTIONS_URL: process.env.NEXT_PUBLIC_ACTIONS_URL || '',
    NEXT_PUBLIC_FUSION_URL: process.env.NEXT_PUBLIC_FUSION_URL || '',
    NEXT_PUBLIC_THREATINTEL_URL: process.env.NEXT_PUBLIC_THREATINTEL_URL || '',
    NEXT_PUBLIC_ENRICHMENT_URL: process.env.NEXT_PUBLIC_ENRICHMENT_URL || '',
    NEXT_PUBLIC_WS_URL: process.env.NEXT_PUBLIC_WS_URL || '',
    NEXT_PUBLIC_REALTIME_URL: process.env.NEXT_PUBLIC_REALTIME_URL || '',
    // The canonical tenant seeded by migration 001. This defaulted to the
    // *slug* 'default', which every tenant-scoped caller then sent where a
    // UUID was required — `/api/v1/fusion/entity-risk/queue` declares
    // `tenant_id: UUID` and answered 422. It was also invisible: `api.ts`
    // carries the correct UUID as its own fallback, but this inlining runs
    // first, so that fallback could never be reached and reading it suggested
    // the console was already doing the right thing. Worse, the slug is not a
    // reliable handle either — the demo seed renames tenant ...0001's slug
    // from 'default' to 'demo', so the literal matches neither the id nor the
    // slug on a seeded install. Keep this equal to `DEFAULT_TENANT_ID` in
    // `apps/web/src/lib/api.ts`; a test asserts the two agree.
    NEXT_PUBLIC_TENANT_ID:
      process.env.NEXT_PUBLIC_TENANT_ID || '00000000-0000-0000-0000-000000000001',
    NEXT_PUBLIC_PURPLE_TEAM_API: process.env.NEXT_PUBLIC_PURPLE_TEAM_API || '',
    NEXT_PUBLIC_HONEYTOKENS_URL: process.env.NEXT_PUBLIC_HONEYTOKENS_URL || '',
    NEXT_PUBLIC_OSQUERY_TLS_URL: process.env.NEXT_PUBLIC_OSQUERY_TLS_URL || '',
    NEXT_PUBLIC_APP_VERSION: APP_VERSION,
  },
  // ─── Permanent URL redirects (browser-visible) ───────────────────────────
  //
  // These run *before* rewrites and emit real 308 responses (so search
  // engines update their index, cached links retain SEO value, and
  // share-card crawlers follow the redirect). Use this surface only for
  // *retired* public URLs that still get external traffic — every other
  // route should live under apps/web/src/app/.
  async redirects() {
    return [
      // /signup is intentionally not a page. AiSOC is AGPL-3.0-licensed and
      // self-hostable, so the public entry point is the interactive
      // demo at /dashboard (anonymous, demo-tenant, no account needed).
      // The /signup URL still appears in cached search results, old
      // blog posts, and a few external decks, so we 308 it to the
      // intended destination instead of letting Next.js render the
      // bare unbranded 404 page. The /waitlist surface is for the
      // managed-instance invite-only beta — a different flow with its
      // own page.
      {
        source: '/signup',
        destination: '/dashboard',
        permanent: true,
      },
    ];
  },

  // ─── Static asset caching ────────────────────────────────────────────────
  //
  // Self-hosted webfonts live in `public/fonts` rather than going through
  // the bundler, because the `<link rel="preload">` tags need a stable URL
  // to name. `public/` is served with `Cache-Control: public, max-age=0`,
  // which would have browsers revalidate ~780 KB of fonts on every visit —
  // whereas the `_next/static/media` path `next/font` used is immutable.
  //
  // Every filename carries a hash of its own bytes (see
  // scripts/fetch_web_fonts.py), so a changed font is a changed URL and
  // caching it forever cannot serve a stale face.
  async headers() {
    return [
      {
        source: '/fonts/:file*.woff2',
        headers: [
          {
            key: 'Cache-Control',
            value: 'public, max-age=31536000, immutable',
          },
        ],
      },
    ];
  },

  // ─── Same-origin proxy rules ─────────────────────────────────────────────
  //
  // Order matters: more specific paths (contextual, realtime healthz) must
  // come before the generic `/api/v1/:path*` catch-all so they hit the
  // right downstream service.
  async rewrites() {
    return [
      // Identity provider browser flows (/auth/oidc/*, /auth/saml/*). The
      // IdP redirects back to a URL the browser can actually reach; the
      // core API binds to loopback, so the console has to forward these.
      {
        source: '/auth/:path*',
        destination: `${API_HOST}/auth/:path*`,
      },
      // A2A discovery. Other agents look for the Agent Card at this fixed
      // path on the origin they were given, which is the console's; the card
      // is served by the API (services/api/app/api/v1/endpoints/a2a.py).
      {
        source: '/.well-known/agent-card.json',
        destination: `${API_HOST}/.well-known/agent-card.json`,
      },
      // Event ingest and universal capture (HEC, CEF, webhooks), for
      // forwarders on other machines. Outside `/api/` on purpose: these are
      // ingest's own paths, so a forwarder pointed at ingest directly or at
      // the console uses the same URL shape.
      {
        source: '/v1/ingest',
        destination: `${INGEST_HOST}/v1/ingest`,
      },
      {
        source: '/v1/ingest/batch',
        destination: `${INGEST_HOST}/v1/ingest/batch`,
      },
      {
        source: '/v1/inbox/:path*',
        destination: `${INGEST_HOST}/v1/inbox/:path*`,
      },
      // WebSocket / SSE — realtime gateway.
      {
        source: '/ws/:path*',
        destination: `${REALTIME_HOST}/ws/:path*`,
      },
      {
        source: '/sse',
        destination: `${REALTIME_HOST}/sse`,
      },
      // Realtime health probe (used by status pages).
      {
        source: '/api/v1/realtime/healthz',
        destination: `${REALTIME_HOST}/healthz`,
      },
      // Agents service owns contextual actions, playbooks, hunt search,
      // and copilot chat. These must come before the `/api/v1/:path*`
      // catch-all so they don't get sent to the core API.
      //
      // NOTE: `/api/v1/investigations*` is intentionally NOT routed here.
      // The agents service only exposes the *write* side (POST to start a
      // run, GET /{run_id} for the in-memory orchestrator state). The
      // browser-facing *read* side — list runs, replay events, explain
      // step, fetch artifacts, cost aggregates — is owned by the core API
      // (see services/api/app/api/v1/endpoints/investigations.py, backed
      // by the persistent ledger in Postgres). Routing those reads to
      // agents returns 405/404 and breaks the case workspace ledger pane.
      // We let `/api/v1/investigations*` fall through to the core API
      // catch-all at the bottom of this list.
      {
        source: '/api/v1/contextual/:path*',
        destination: `${AGENTS_HOST}/api/v1/contextual/:path*`,
      },
      {
        source: '/api/v1/playbooks/:path*',
        destination: `${AGENTS_HOST}/api/v1/playbooks/:path*`,
      },
      {
        source: '/api/v1/playbooks',
        destination: `${AGENTS_HOST}/api/v1/playbooks`,
      },
      // Honeytokens and purple-team had no rewrite at all. Their pages read a
      // `NEXT_PUBLIC_*` base that defaults to an empty string, so every call
      // went to the console's own origin and Next answered 404. Worse, a
      // `NEXT_PUBLIC_*` value is inlined at build time, so setting it on a
      // published image does nothing: the pages could not be fixed by
      // configuration at all.
      {
        source: '/api/v1/honeytokens/:path*',
        destination: `${HONEYTOKENS_HOST}/api/v1/honeytokens/:path*`,
      },
      {
        source: '/api/v1/honeytokens',
        destination: `${HONEYTOKENS_HOST}/api/v1/honeytokens`,
      },
      {
        source: '/api/v1/purple-team/:path*',
        destination: `${PURPLE_TEAM_HOST}/api/v1/purple-team/:path*`,
      },
      {
        source: '/api/v1/purple-team',
        destination: `${PURPLE_TEAM_HOST}/api/v1/purple-team`,
      },
      // Signed answer links a playbook sends a manager to confirm or deny a
      // step. Agents builds them on the console origin (AISOC_CONSOLE_URL),
      // so the console has to forward them; the API catch-all below does not
      // serve this prefix.
      {
        source: '/api/v1/playbook-verifications/:path*',
        destination: `${AGENTS_HOST}/api/v1/playbook-verifications/:path*`,
      },
      // Hunt search + saved searches (singular /hunt, distinct from /hunts corpus)
      {
        source: '/api/v1/hunt/:path*',
        destination: `${AGENTS_HOST}/api/v1/hunt/:path*`,
      },
      {
        source: '/api/v1/hunt',
        destination: `${AGENTS_HOST}/api/v1/hunt`,
      },
      // Copilot persistent chat conversations
      {
        source: '/api/v1/copilot/:path*',
        destination: `${AGENTS_HOST}/api/v1/copilot/:path*`,
      },
      {
        source: '/api/v1/copilot',
        destination: `${AGENTS_HOST}/api/v1/copilot`,
      },
      // Explain streams are also served by agents.
      {
        source: '/api/v1/explain',
        destination: `${AGENTS_HOST}/api/v1/explain`,
      },
      // Hunt corpus management (plural /hunts)
      {
        source: '/api/v1/hunts/:path*',
        destination: `${AGENTS_HOST}/api/v1/hunts/:path*`,
      },
      {
        source: '/api/v1/hunts',
        destination: `${AGENTS_HOST}/api/v1/hunts`,
      },
      // osquery-TLS service: pack catalog, FIM events, distributed queries
      {
        source: '/api/v1/osquery/:path*',
        destination: `${OSQUERY_TLS_HOST}/api/v1/osquery/:path*`,
      },
      // The enrichment rewrites (`/api/v1/enrichment/lookup` → `/enrich`,
      // `/api/v1/enrichment/bulk` → `/enrich/bulk`) are gone
      // (GHSA-qf6m-hgwv-65f9). Nothing in the console called them —
      // `threatIntelApi.lookup` reads the tenant's own threat-intel store —
      // but the rewrite made two then-unauthenticated internal routes
      // same-origin reachable from any browser that could reach the console,
      // spending the deployment's threat-intel provider quota with no
      // account. The service authenticates now, but a door nothing uses
      // stays closed: a future console feature should reach enrichment with
      // the session bearer token, which the service verifies.
      // Fusion service exposes the Risk-Based Alerting (entity rollup) queue
      // and ML scoring endpoints at its own root (no /api/v1 prefix on the
      // service side). Proxy /api/v1/fusion/:path* → fusion's /:path* so the
      // browser only ever sees same-origin URLs.
      //
      // Only emit the fusion-specific rewrite when FUSION_URL is configured.
      // Without it, /api/v1/fusion/* falls through to the core API, which
      // now hosts a fusion gateway that returns graceful empty payloads
      // when no upstream fusion is reachable.
      ...(FUSION_HOST
        ? [
            {
              source: '/api/v1/fusion/:path*',
              destination: `${FUSION_HOST}/:path*`,
            },
          ]
        : []),
      // Catch-all for the core API.
      {
        source: '/api/v1/:path*',
        destination: `${API_HOST}/api/v1/:path*`,
      },
    ];
  },
};

module.exports = nextConfig;
