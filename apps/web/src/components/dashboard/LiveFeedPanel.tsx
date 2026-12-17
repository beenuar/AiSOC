'use client';

/**
 * LiveFeedPanel
 *
 * Subscribes to the realtime `alerts` channel and renders the most recent
 * fused alerts as a live-streaming list.
 *
 * Outside the hosted demo an idle feed renders an empty state naming what
 * would fill it. It used to render seeded events instead; that was gated on
 * `canUseDemoData()`, but the pill was not, so a self-hoster with a healthy
 * socket and no traffic yet saw an empty panel labelled "Demo" over a tooltip
 * reading "showing demo data" — a claim about data that was not on screen.
 *
 * The pill now reports the state the panel is actually in:
 *   - "Live"          → connected, real events received
 *   - "Connected"     → socket open, nothing has arrived yet
 *   - "Connecting…"   → handshake in flight
 *   - "Reconnecting…" → dropped after receiving real events (auto-retry)
 *   - "Offline"       → socket down and nothing to show
 *   - "Demo"          → and only ever → seeded events are on screen
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import clsx from 'clsx';
import { motion } from 'framer-motion';
import { useRealtimeChannel, type RealtimeStatus } from '@/lib/realtime';
import { canUseDemoData } from '@/lib/demoFallback';
import { rowEnter, useConsoleVariants } from '@/lib/motion';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface LiveEvent {
  id: string;
  severity: Severity;
  text: string;
  source: string;
  receivedAt: number; // epoch ms
  isDemo?: boolean;
}

/**
 * Loose shape of the message broadcast by `services/realtime`. The realtime
 * service forwards Kafka messages from `aisoc.alerts.fused` so the inner
 * `payload` may carry either the full envelope or the unwrapped alert.
 */
interface RealtimeAlertMessage {
  type?: string;
  timestamp?: string;
  payload?: {
    alert?: AlertLike;
    tenant_id?: string;
    severity?: string;
    title?: string;
    description?: string;
    source?: string;
    source_system?: string;
  } & AlertLike;
}

interface AlertLike {
  id?: string;
  severity?: string;
  title?: string;
  description?: string;
  source?: string;
  source_system?: string;
}

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: 'bg-red-500/20 text-red-300 border border-red-500/30',
  high: 'bg-orange-500/20 text-orange-300 border border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',
  low: 'bg-blue-500/20 text-blue-300 border border-blue-500/30',
  info: 'bg-gray-500/20 text-gray-300 border border-gray-500/30',
};

// Deterministic base — no Date.now() to avoid SSR hydration mismatches.
// The live-updating clock inside the component handles "X seconds ago" rendering.
const DEMO_BASE = new Date('2026-05-06T12:00:00Z').getTime();
const DEMO_EVENTS: LiveEvent[] = [
  {
    id: 'demo-1',
    severity: 'critical',
    text: 'Ransomware indicators detected on DESKTOP-7892',
    source: 'CrowdStrike',
    receivedAt: DEMO_BASE - 2_000,
    isDemo: true,
  },
  {
    id: 'demo-2',
    severity: 'high',
    text: 'Impossible travel: admin login from US then RU within 4 min',
    source: 'Okta',
    receivedAt: DEMO_BASE - 14_000,
    isDemo: true,
  },
  {
    id: 'demo-3',
    severity: 'high',
    text: 'IAM role assumed from untrusted account 319…847',
    source: 'AWS CloudTrail',
    receivedAt: DEMO_BASE - 28_000,
    isDemo: true,
  },
  {
    id: 'demo-4',
    severity: 'medium',
    text: 'OAuth app granted Mail.ReadWrite across 37 mailboxes',
    source: 'Microsoft 365',
    receivedAt: DEMO_BASE - 42_000,
    isDemo: true,
  },
  {
    id: 'demo-5',
    severity: 'medium',
    text: 'Anomalous GCS bucket policy change in prod project',
    source: 'GCP SCC',
    receivedAt: DEMO_BASE - 58_000,
    isDemo: true,
  },
  {
    id: 'demo-6',
    severity: 'low',
    text: 'New deploy key added to private repo infra-terraform',
    source: 'GitHub Audit',
    receivedAt: DEMO_BASE - 76_000,
    isDemo: true,
  },
  {
    id: 'demo-7',
    severity: 'low',
    text: 'SPL federated search matched 12 indicators across Splunk',
    source: 'Sentinel',
    receivedAt: DEMO_BASE - 95_000,
    isDemo: true,
  },
];

const MAX_VISIBLE = 12;

function normalizeSeverity(value: unknown): Severity {
  const v = String(value ?? '').toLowerCase();
  if (v === 'critical' || v === 'high' || v === 'medium' || v === 'low' || v === 'info') {
    return v;
  }
  return 'info';
}

function relativeTime(receivedAt: number, now: number): string {
  const diff = Math.max(0, Math.floor((now - receivedAt) / 1000));
  if (diff < 1) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  const minutes = Math.floor(diff / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

/**
 * The pill describes what is on screen, not what we wish were on screen.
 *
 * `showingDemo` is the only input that may produce "Demo", so the label can
 * never assert seeded data while the list is empty.
 */
export function statusToLabel(
  status: RealtimeStatus,
  hasReal: boolean,
  showingDemo: boolean,
): {
  label: string;
  tone: 'live' | 'reconnect' | 'demo' | 'idle';
} {
  if (showingDemo) return { label: 'Demo', tone: 'demo' };
  if (hasReal) {
    return status === 'open'
      ? { label: 'Live', tone: 'live' }
      : { label: 'Reconnecting…', tone: 'reconnect' };
  }
  if (status === 'open') return { label: 'Connected', tone: 'idle' };
  if (status === 'connecting') return { label: 'Connecting…', tone: 'reconnect' };
  return { label: 'Offline', tone: 'idle' };
}

function eventFromMessage(msg: RealtimeAlertMessage, fallbackId: number): LiveEvent | null {
  // The realtime service acknowledges every connection, even on an idle
  // channel. That control frame is not a detection or an alert detail link.
  if (!msg || msg.type === 'connected') return null;
  // The realtime service wraps payloads as { type: 'alert.fused', payload, timestamp }
  // but tests / older producers may send the alert directly.
  const payload = msg.payload ?? (msg as unknown as RealtimeAlertMessage['payload']);
  if (!payload) return null;

  const inner: AlertLike = (payload as { alert?: AlertLike }).alert ?? (payload as AlertLike);
  const title =
    inner.title ??
    inner.description ??
    (payload as { title?: string }).title ??
    (payload as { description?: string }).description ??
    'Security event received';
  const source =
    inner.source ??
    inner.source_system ??
    (payload as { source?: string }).source ??
    (payload as { source_system?: string }).source_system ??
    'AiSOC';

  const tsRaw = msg.timestamp ? Date.parse(msg.timestamp) : Date.now();
  const receivedAt = Number.isFinite(tsRaw) ? tsRaw : Date.now();

  return {
    id: inner.id ?? `live-${receivedAt}-${fallbackId}`,
    severity: normalizeSeverity(inner.severity ?? (payload as { severity?: string }).severity),
    text: title,
    source,
    receivedAt,
  };
}

export function LiveFeedPanel() {
  // Ambient feed motion (UI program Phase 1): rows settle in with the shared
  // rowEnter cascade; reduced motion collapses it to an opacity fade.
  const feedRowVariants = useConsoleVariants(rowEnter);
  const { last, status } = useRealtimeChannel<RealtimeAlertMessage>('alerts');

  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [now, setNow] = useState(() => Date.now());
  const counterRef = useRef(0);

  // Append new realtime events to the top of the list, dedup by id.
  useEffect(() => {
    if (!last) return;
    counterRef.current += 1;
    const next = eventFromMessage(last, counterRef.current);
    if (!next) return;
    setEvents((prev) => {
      if (prev.some((e) => e.id === next.id)) return prev;
      return [next, ...prev].slice(0, MAX_VISIBLE);
    });
  }, [last]);

  // Tick the clock every second so relative timestamps stay current.
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(id);
  }, []);

  const hasReal = events.length > 0;
  const visible = useMemo<LiveEvent[]>(() => {
    if (hasReal) return events;
    // An idle feed used to render a synthetic event stream with freshly
    // stamped timestamps, so a tenant with no connected sources — or a broken
    // realtime socket — watched fabricated detections scroll past as though
    // the platform were live. Outside the hosted demo the panel now shows its
    // real state, which the status pill already reports honestly.
    if (!canUseDemoData()) return [];
    // Refresh demo timestamps so they don't drift to "5h ago" while the dev
    // sits on the page with no realtime backend running.
    return DEMO_EVENTS.map((e, i) => ({
      ...e,
      receivedAt: now - (i + 1) * 8_000,
    }));
  }, [events, hasReal, now]);

  const showingDemo = !hasReal && visible.length > 0;
  const pill = statusToLabel(status, hasReal, showingDemo);

  return (
    <div className="bg-[#111620] border border-gray-800/60 rounded-lg p-4">
      <div className="flex items-center justify-between mb-3">
        <h3 className="text-sm font-medium text-gray-200 flex items-center gap-2">
          <span
            className={clsx(
              'w-2 h-2 rounded-full',
              pill.tone === 'live' && 'bg-emerald-400 animate-pulse',
              pill.tone === 'reconnect' && 'bg-amber-400 animate-pulse',
              (pill.tone === 'demo' || pill.tone === 'idle') && 'bg-gray-500',
            )}
          />
          Live Feed
        </h3>
        <span
          data-testid="live-feed-status"
          className={clsx(
            'text-[10px] uppercase tracking-wide px-2 py-0.5 rounded-full border',
            pill.tone === 'live' && 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
            pill.tone === 'reconnect' && 'bg-amber-500/10 text-amber-300 border-amber-500/30',
            (pill.tone === 'demo' || pill.tone === 'idle') &&
              'bg-gray-500/10 text-gray-400 border-gray-700',
          )}
          title={
            pill.tone === 'demo'
              ? 'Showing seeded sample events, not tenant data'
              : `WebSocket: ${status}`
          }
        >
          {pill.label}
        </span>
      </div>

      <div className="space-y-2.5 overflow-y-auto max-h-52 pr-1">
        {visible.length === 0 && (
          <p data-testid="live-feed-empty" className="text-xs text-gray-500 leading-relaxed">
            {status === 'open'
              ? 'No alerts yet. Fused alerts stream in here as your connectors poll and detections fire.'
              : 'Not receiving events. This panel streams fused alerts from the realtime service; check that it is running and reachable.'}
          </p>
        )}
        {visible.map((event, index) => (
          <motion.div
            key={event.id}
            variants={feedRowVariants}
            custom={index}
            initial="hidden"
            animate="visible"
            className="flex items-start gap-2"
          >
            <span
              className={clsx(
                'text-xs px-1.5 py-0.5 rounded font-medium shrink-0 mt-0.5',
                SEVERITY_COLORS[event.severity],
              )}
            >
              {event.severity.toUpperCase().slice(0, 4)}
            </span>
            <div className="min-w-0 flex-1">
              {event.isDemo ? (
                <p className="text-xs text-gray-300 leading-tight truncate">{event.text}</p>
              ) : (
                <Link
                  href={`/alerts/${event.id}`}
                  className="text-xs text-gray-300 leading-tight truncate hover:text-brand-400 hover:underline block focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand-500/50 rounded"
                  title={`Open alert ${event.id}`}
                >
                  {event.text}
                </Link>
              )}
              <p className="text-[11px] text-gray-600 mt-0.5">
                {event.source} · {relativeTime(event.receivedAt, now)}
              </p>
            </div>
          </motion.div>
        ))}
      </div>
    </div>
  );
}
