/**
 * A machine outside the host can send events through the console's origin.
 *
 * Ingest listens on loopback, and the console proxies most services but not
 * ingest. A reviewer forwarding a Windows client's events had to edit
 * docker-compose.yml to publish the ingest port; the only supported setting
 * for that, AISOC_BIND_ADDR, also publishes Postgres, Redis and Kafka. With
 * these routes, the console (and the HTTPS front door in front of it) carries
 * token-authenticated ingest and universal-capture posts. Ingest authenticates
 * every request itself, so the proxy adds reach, not access.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

type Rewrite = { source: string; destination: string };

async function rewrites(env: Record<string, string | undefined>): Promise<Rewrite[]> {
  vi.resetModules();
  for (const [key, value] of Object.entries(env)) vi.stubEnv(key, value as string);
  const mod = await import('../../next.config.js');
  const config = (mod.default ?? mod) as { rewrites: () => Promise<Rewrite[] | { beforeFiles?: Rewrite[]; afterFiles?: Rewrite[]; fallback?: Rewrite[] }> };
  const out = await config.rewrites();
  return Array.isArray(out) ? out : [...(out.beforeFiles ?? []), ...(out.afterFiles ?? []), ...(out.fallback ?? [])];
}

afterEach(() => vi.unstubAllEnvs());

describe('console ingest routes', () => {
  it('forwards the batch and single-event ingest paths to the ingest service', async () => {
    const table = await rewrites({ INGEST_URL: 'http://ingest-worker:8080' });
    const find = (source: string) => table.find((r) => r.source === source);
    expect(find('/v1/ingest/batch')?.destination).toBe('http://ingest-worker:8080/v1/ingest/batch');
    expect(find('/v1/ingest')?.destination).toBe('http://ingest-worker:8080/v1/ingest');
  });

  it('forwards universal-capture pushes (HEC, CEF, webhooks) to the ingest service', async () => {
    const table = await rewrites({ INGEST_URL: 'http://ingest-worker:8080' });
    expect(table.find((r) => r.source === '/v1/inbox/:path*')?.destination).toBe('http://ingest-worker:8080/v1/inbox/:path*');
  });

  it('leaves the API namespace to the API', async () => {
    const table = await rewrites({ INGEST_URL: 'http://ingest-worker:8080' });
    const apiIngest = table.filter((r) => r.source.startsWith('/api/') && r.destination.includes('ingest-worker'));
    expect(apiIngest).toEqual([]);
  });
});
