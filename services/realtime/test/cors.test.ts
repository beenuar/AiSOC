/**
 * The install's own address (AISOC_PUBLIC_URL) is the allow-list for the
 * console's SSE and WebSocket connections when none is configured, so a cloud
 * or Kubernetes install names its address once instead of once per service.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { resolveCorsOrigins } from '../src/cors';

function withEnv(values: Record<string, string>, fn: () => void): void {
  const names = ['AISOC_CORS_ORIGINS', 'CORS_ORIGINS', 'AISOC_PUBLIC_URL'];
  const saved = Object.fromEntries(names.map((n) => [n, process.env[n]]));
  try {
    for (const n of names) delete process.env[n];
    Object.assign(process.env, values);
    fn();
  } finally {
    for (const n of names) {
      if (saved[n] === undefined) delete process.env[n];
      else process.env[n] = saved[n];
    }
  }
}

test('the install address is the allow-list when none is configured', () => {
  withEnv({ AISOC_PUBLIC_URL: 'https://10.20.0.5/, https://aisoc.corp.internal' }, () => {
    assert.deepEqual(resolveCorsOrigins(), ['https://10.20.0.5', 'https://aisoc.corp.internal']);
  });
});

test('an explicit allow-list wins over the install address', () => {
  withEnv({ AISOC_PUBLIC_URL: 'https://10.20.0.5', AISOC_CORS_ORIGINS: 'https://tools.corp.internal' }, () => {
    assert.deepEqual(resolveCorsOrigins(), ['https://tools.corp.internal']);
  });
});

test('local development keeps its loopback defaults', () => {
  withEnv({}, () => {
    assert.ok(resolveCorsOrigins().includes('http://localhost:3000'));
  });
});
