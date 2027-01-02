/**
 * Which core services are answering yet.
 *
 * After a reboot the stack takes minutes to come up, and until it has the
 * console's pages fail one at a time ("Failed to load connector catalog",
 * empty panels) with nothing that says why. This route asks each upstream's
 * `/health` directly, from the console's own server, using the same
 * addresses the proxy rewrites use. It works while the API is down because
 * it does not go through the API.
 *
 * Unauthenticated on purpose: it returns service names and up/down only,
 * which is what a login page needs to explain itself. No versions, no
 * addresses, no error text.
 */
import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

const PROBE_TIMEOUT_MS = 2_000;

const SERVICES: { name: string; env: string; fallback: string }[] = [
  { name: 'api', env: 'API_URL', fallback: 'http://localhost:8000' },
  { name: 'agents', env: 'AGENTS_URL', fallback: 'http://localhost:8001' },
  { name: 'realtime', env: 'REALTIME_URL', fallback: 'http://localhost:8086' },
  { name: 'ingest', env: 'INGEST_URL', fallback: 'http://localhost:8081' },
];

async function answers(base: string): Promise<boolean> {
  try {
    const res = await fetch(`${base.replace(/\/+$/, '')}/health`, {
      cache: 'no-store',
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function GET() {
  const services = await Promise.all(
    SERVICES.map(async (s) => ({
      name: s.name,
      ready: await answers(process.env[s.env] || s.fallback),
    })),
  );
  return NextResponse.json(
    { ready: services.every((s) => s.ready), services },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
