/**
 * The console can say which services are still starting.
 *
 * After a reboot the stack takes minutes to come up (Kafka is often last), and
 * in that window the console's pages failed one by one: "Failed to load
 * connector catalog", empty panels. A reviewer could not tell a slow start
 * from a broken install. The console's own server knows every upstream
 * address, so it can ask each one directly even while the API is down.
 *
 * Real HTTP: each upstream is a local server, one of them closed.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

const servers: http.Server[] = [];
const urls: Record<string, string> = {};

async function listen(status: number): Promise<string> {
  const server = http.createServer((_req, res) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  servers.push(server);
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

beforeAll(async () => {
  urls.API_URL = await listen(200);
  urls.AGENTS_URL = await listen(200);
  urls.REALTIME_URL = await listen(503);
  // A port nothing listens on: the service has not started.
  const closed = await listen(200);
  await new Promise<void>((resolve) => servers.pop()!.close(() => resolve()));
  urls.INGEST_URL = closed;
});

afterAll(async () => {
  await Promise.all(servers.map((s) => new Promise<void>((resolve) => s.close(() => resolve()))));
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

async function call() {
  for (const [k, v] of Object.entries(urls)) vi.stubEnv(k, v);
  const { GET } = await import('./route');
  const res = await GET();
  return { status: res.status, body: (await res.json()) as { ready: boolean; services: { name: string; ready: boolean }[] }, cache: res.headers.get('cache-control') };
}

describe('GET /api/startup', () => {
  it('reports each core service, and not ready while any is down', async () => {
    const { status, body, cache } = await call();
    expect(status).toBe(200);
    expect(cache).toContain('no-store');
    const byName = Object.fromEntries(body.services.map((s) => [s.name, s.ready]));
    expect(byName).toEqual({ api: true, agents: true, realtime: false, ingest: false });
    expect(body.ready).toBe(false);
  });

  it('is ready once every service answers', async () => {
    urls.REALTIME_URL = await listen(200);
    urls.INGEST_URL = await listen(200);
    const { body } = await call();
    expect(body.ready).toBe(true);
  });
});
