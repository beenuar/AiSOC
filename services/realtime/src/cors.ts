// Mirror the shared Python helper in services/api/app/core/cors.py:
//   1. AISOC_CORS_ORIGINS (canonical, comma-separated)
//   2. CORS_ORIGINS (legacy alias kept for Helm charts / dev scripts)
//   3. AISOC_PUBLIC_URL (the addresses people open the console at: the one
//      setting an install names its address in)
//   4. Default allow-list (local dev only)
// A browser's Origin never ends in a slash, so one written with it is trimmed
// or it would never match.
export const DEFAULT_CORS_ORIGINS = [
  'http://localhost:3000',
  'http://localhost:3001',
  'http://127.0.0.1:3000',
  'http://127.0.0.1:3001',
];

export function resolveCorsOrigins(): string[] {
  for (const env of ['AISOC_CORS_ORIGINS', 'CORS_ORIGINS', 'AISOC_PUBLIC_URL']) {
    const raw = (process.env[env] || '').trim();
    if (!raw) continue;
    const parts = raw
      .split(',')
      .map((s) => s.trim().replace(/\/+$/, ''))
      .filter(Boolean);
    if (parts.length > 0) return parts;
  }
  return [...DEFAULT_CORS_ORIGINS];
}
