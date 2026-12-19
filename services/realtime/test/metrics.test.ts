/**
 * The realtime service answers a Prometheus scrape with the series the alert
 * rules read, through a real express app, and refuses an anonymous scrape
 * outside development.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import express from 'express';

import { RealtimeMetrics, metricsHandler, refuseScrape } from '../src/metrics';

async function withServer(fn: (base: string) => Promise<void>): Promise<void> {
  const app = express();
  const metrics = new RealtimeMetrics();
  app.use(metrics.middleware());
  app.get('/health', (_req, res) => {
    res.json({ ok: true });
  });
  app.get(
    '/metrics',
    metricsHandler(metrics, () => ({
      wsClients: 3,
      subscriptions: [
        { name: 'aisoc.alerts.fused', attached: true },
        { name: 'security.graph_updates', attached: false },
      ],
    })),
  );
  metrics.messageSent('alert.fused', 2);
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    server.close();
  }
}

test('requests are counted by route template and the scrape carries realtime state', async () => {
  const previous = { ...process.env };
  process.env.ENV = 'development';
  delete process.env.METRICS_TOKEN;
  try {
    await withServer(async (base) => {
      assert.equal((await fetch(`${base}/health`)).status, 200);
      await fetch(`${base}/no/such/route/4f1c`);
      // Counted when the response finishes; give the event loop a turn.
      await new Promise((resolve) => setImmediate(resolve));
      const scrape = await fetch(`${base}/metrics`);
      assert.equal(scrape.status, 200);
      const body = await scrape.text();
      assert.match(body, /aisoc_http_requests_total\{endpoint="\/health",method="GET",status="200"\} 1/);
      assert.match(body, /aisoc_http_requests_total\{endpoint="__unmatched__",method="GET",status="404"\} 1/);
      assert.match(body, /aisoc_http_request_duration_seconds_count\{endpoint="\/health",method="GET"\} 1/);
      assert.match(body, /aisoc_realtime_ws_clients 3/);
      assert.match(body, /aisoc_realtime_messages_sent_total\{type="alert.fused"\} 2/);
      assert.match(body, /aisoc_realtime_subscription_attached\{subscription="security.graph_updates"\} 0/);
      assert.doesNotMatch(body, /4f1c/);
    });
  } finally {
    process.env = previous;
  }
});

test('an anonymous scrape is refused outside development', () => {
  assert.equal(refuseScrape(undefined, { ENV: 'development' }), null);
  assert.notEqual(refuseScrape(undefined, { ENV: 'production' }), null);
  assert.notEqual(refuseScrape('Bearer wrong', { METRICS_TOKEN: 'right' }), null);
  assert.equal(refuseScrape('Bearer right', { METRICS_TOKEN: 'right' }), null);
});
