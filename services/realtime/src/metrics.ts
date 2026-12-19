/**
 * GET /metrics for the realtime service.
 *
 * This service had no /metrics, so the bundled Prometheus could not scrape
 * it and nothing alerted when the console stopped receiving live alerts. It
 * now publishes the two request series every other scraped service
 * publishes (`aisoc_http_requests_total`, `aisoc_http_request_duration_seconds`,
 * labelled by method and route template), plus what is specific to it: how
 * many browsers are connected, how many messages went out, and whether each
 * Kafka subscription is attached.
 *
 * Rendered by hand in the text exposition format rather than through a
 * client library. A handful of series does not justify a new dependency, and
 * the format is a stable, documented contract.
 *
 * The scrape is authorised the way `services/api` and `services/ingest` do
 * it: a bearer token when METRICS_TOKEN is set, and a refusal outside a
 * development environment when it is not.
 */
import { timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export const UNMATCHED = '__unmatched__';

export const REQUESTS_METRIC = 'aisoc_http_requests_total';
export const LATENCY_METRIC = 'aisoc_http_request_duration_seconds';

/** client_golang's and prometheus_client's default buckets. */
export const LATENCY_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];

const DEV_ENVIRONMENTS = new Set(['development', 'dev', 'local', 'demo', 'test']);

type Histogram = { counts: number[]; sum: number; total: number };

export type ScrapeState = {
  /** Open WebSocket connections at scrape time. */
  wsClients: number;
  /** Kafka subscription name to whether it is attached right now. */
  subscriptions: Array<{ name: string; attached: boolean }>;
};

function escapeLabel(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

export class RealtimeMetrics {
  private readonly requests = new Map<string, number>();
  private readonly latency = new Map<string, Histogram>();
  private readonly sent = new Map<string, number>();

  observeRequest(method: string, endpoint: string, status: number, seconds: number): void {
    const key = JSON.stringify([method, endpoint, String(status)]);
    this.requests.set(key, (this.requests.get(key) ?? 0) + 1);
    const lkey = JSON.stringify([method, endpoint]);
    let h = this.latency.get(lkey);
    if (!h) {
      h = { counts: LATENCY_BUCKETS.map(() => 0), sum: 0, total: 0 };
      this.latency.set(lkey, h);
    }
    const bucket = LATENCY_BUCKETS.findIndex((upper) => seconds <= upper);
    if (bucket >= 0) h.counts[bucket] += 1;
    h.sum += seconds;
    h.total += 1;
  }

  /** One WebSocket message delivered to one client. */
  messageSent(type: string, count = 1): void {
    if (count <= 0) return;
    this.sent.set(type, (this.sent.get(type) ?? 0) + count);
  }

  /** Express middleware counting every request by its route template. */
  middleware() {
    return (req: Request, res: Response, next: NextFunction): void => {
      const started = process.hrtime.bigint();
      res.on('finish', () => {
        // Read after routing, when express has the matched route. A path that
        // matched nothing shares one series, so random URLs cannot mint one each.
        const template = (req.route as { path?: unknown } | undefined)?.path;
        const endpoint =
          typeof template === 'string' && template ? `${req.baseUrl ?? ''}${template}` : UNMATCHED;
        const seconds = Number(process.hrtime.bigint() - started) / 1e9;
        this.observeRequest(req.method, endpoint, res.statusCode, seconds);
      });
      next();
    };
  }

  render(state: ScrapeState): string {
    const lines: string[] = [];
    lines.push(`# HELP ${REQUESTS_METRIC} Total HTTP requests`);
    lines.push(`# TYPE ${REQUESTS_METRIC} counter`);
    for (const [key, value] of [...this.requests.entries()].sort()) {
      const [method, endpoint, status] = JSON.parse(key) as string[];
      lines.push(
        `${REQUESTS_METRIC}{endpoint="${escapeLabel(endpoint)}",method="${escapeLabel(method)}",status="${status}"} ${value}`,
      );
    }
    lines.push(`# HELP ${LATENCY_METRIC} HTTP request latency`);
    lines.push(`# TYPE ${LATENCY_METRIC} histogram`);
    for (const [key, h] of [...this.latency.entries()].sort()) {
      const [method, endpoint] = JSON.parse(key) as string[];
      const labels = `endpoint="${escapeLabel(endpoint)}",method="${escapeLabel(method)}"`;
      let cumulative = 0;
      LATENCY_BUCKETS.forEach((upper, i) => {
        cumulative += h.counts[i];
        lines.push(`${LATENCY_METRIC}_bucket{${labels},le="${upper}"} ${cumulative}`);
      });
      lines.push(`${LATENCY_METRIC}_bucket{${labels},le="+Inf"} ${h.total}`);
      lines.push(`${LATENCY_METRIC}_sum{${labels}} ${h.sum}`);
      lines.push(`${LATENCY_METRIC}_count{${labels}} ${h.total}`);
    }
    lines.push('# HELP aisoc_realtime_ws_clients Open WebSocket connections on this replica.');
    lines.push('# TYPE aisoc_realtime_ws_clients gauge');
    lines.push(`aisoc_realtime_ws_clients ${state.wsClients}`);
    lines.push('# HELP aisoc_realtime_messages_sent_total WebSocket messages delivered to clients, by message type.');
    lines.push('# TYPE aisoc_realtime_messages_sent_total counter');
    for (const [type, value] of [...this.sent.entries()].sort()) {
      lines.push(`aisoc_realtime_messages_sent_total{type="${escapeLabel(type)}"} ${value}`);
    }
    lines.push('# HELP aisoc_realtime_subscription_attached 1 when the Kafka subscription is consuming, 0 when detached.');
    lines.push('# TYPE aisoc_realtime_subscription_attached gauge');
    for (const { name, attached } of [...state.subscriptions].sort((a, b) => a.name.localeCompare(b.name))) {
      lines.push(`aisoc_realtime_subscription_attached{subscription="${escapeLabel(name)}"} ${attached ? 1 : 0}`);
    }
    return `${lines.join('\n')}\n`;
  }
}

function isDevRuntime(env: NodeJS.ProcessEnv): boolean {
  const value = (env.ENV || env.ENVIRONMENT || env.NODE_ENV || '').trim().toLowerCase();
  return DEV_ENVIRONMENTS.has(value);
}

/** Null when the scrape may proceed, else the reason to refuse it. */
export function refuseScrape(authorization: string | undefined, env: NodeJS.ProcessEnv = process.env): string | null {
  const token = (env.METRICS_TOKEN ?? '').trim();
  if (token) {
    const presented = Buffer.from((authorization ?? '').replace(/^Bearer\s+/i, '').trim());
    const expected = Buffer.from(token);
    if (presented.length !== expected.length || !timingSafeEqual(presented, expected)) {
      return 'invalid metrics token';
    }
    return null;
  }
  return isDevRuntime(env) ? null : 'metrics endpoint requires METRICS_TOKEN outside development';
}

export function metricsHandler(metrics: RealtimeMetrics, state: () => ScrapeState) {
  return (req: Request, res: Response): void => {
    const refusal = refuseScrape(req.headers.authorization);
    if (refusal) {
      res.setHeader('WWW-Authenticate', 'Bearer realm="metrics"');
      res.status(401).type('text/plain').send(refusal);
      return;
    }
    res.type('text/plain; version=0.0.4; charset=utf-8').send(metrics.render(state()));
  };
}
