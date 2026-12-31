'use client';

import useSWR from 'swr';
import { clsx } from 'clsx';
import { threatIntelApi, type FeedSuggestion, type FeedValue } from '@/lib/api';

const SUGGESTION_LABEL: Record<FeedSuggestion, string> = {
  keep: 'Keep',
  watch: 'Watch',
  retire_candidate: 'Consider retiring',
  check_ingest: 'Check ingest',
};

const SUGGESTION_STYLE: Record<FeedSuggestion, string> = {
  keep: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
  watch: 'bg-gray-500/10 text-gray-300 border-gray-500/30',
  retire_candidate: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
  check_ingest: 'bg-blue-500/10 text-blue-300 border-blue-500/30',
};

function Freshness({ feed }: { feed: FeedValue }) {
  if (feed.freshness === 'no_indicators' || feed.days_since_last_indicator === null) {
    return <span className="text-gray-500">No indicators</span>;
  }
  const days = feed.days_since_last_indicator;
  const ago = days === 0 ? 'Today' : days === 1 ? '1 day' : `${days} days`;
  const title = feed.last_indicator_at ? `Newest indicator ${new Date(feed.last_indicator_at).toLocaleString()}` : undefined;
  if (feed.freshness === 'stale') {
    return (
      <span className="text-amber-300" title={title}>
        Stale, {ago}
      </span>
    );
  }
  return <span title={title}>{ago}</span>;
}

function Precision({ feed }: { feed: FeedValue }) {
  if (feed.precision === null) {
    return (
      <span className="text-gray-500" title={feed.precision_note}>
        not measured
      </span>
    );
  }
  return <span title={feed.precision_note}>{Math.round(feed.precision * 100)}%</span>;
}

/**
 * What each feed's indicators did here: matches, how analysts decided them,
 * and a suggestion only where there is evidence for one. Nothing is retired
 * from this panel; it tells the operator where to look.
 */
export function FeedValuePanel({ days = 30 }: { days?: number }) {
  const { data, error, isLoading } = useSWR(['threat-intel-feed-value', days], () => threatIntelApi.feedValue(days));

  return (
    <section aria-labelledby="feed-value-heading" className="bg-gray-900/60 border border-gray-800/60 rounded-xl p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
        <h2 id="feed-value-heading" className="text-sm font-semibold text-gray-200">
          Feed value, last {days} days
        </h2>
        {data ? (
          <p className="text-xs text-gray-500">
            {data.attribution_note} A feed whose newest indicator is older than {data.stale_after_days} days reads stale.
          </p>
        ) : null}
      </div>

      {isLoading ? <p className="text-sm text-gray-500">Loading feed scores…</p> : null}
      {error ? (
        <p role="alert" className="text-sm text-red-300">
          Feed scores could not be loaded: {error instanceof Error ? error.message : String(error)}
        </p>
      ) : null}
      {data && data.feeds.length === 0 ? (
        <p className="text-sm text-gray-500">No feeds are subscribed and no indicators are in the store yet.</p>
      ) : null}

      {data && data.feeds.length > 0 ? (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-gray-500">
                <th className="py-1.5 pr-3 font-medium">Feed</th>
                <th className="py-1.5 pr-3 font-medium text-right">Indicators</th>
                <th className="py-1.5 pr-3 font-medium">Newest indicator</th>
                <th className="py-1.5 pr-3 font-medium text-right">Alerts matched</th>
                <th className="py-1.5 pr-3 font-medium text-right">Confirmed / noise</th>
                <th className="py-1.5 pr-3 font-medium text-right">Precision</th>
                <th className="py-1.5 font-medium">Suggestion</th>
              </tr>
            </thead>
            <tbody>
              {data.feeds.map((feed) => (
                <tr key={feed.source} className="border-t border-gray-800/60 text-gray-300">
                  <td className="py-2 pr-3 font-mono text-xs">{feed.source}</td>
                  <td className="py-2 pr-3 text-right">
                    {feed.indicators}
                    {feed.indicators_marked_false_positive > 0 ? (
                      <span className="text-gray-500"> ({feed.indicators_marked_false_positive} marked FP)</span>
                    ) : null}
                  </td>
                  <td className="py-2 pr-3">
                    <Freshness feed={feed} />
                  </td>
                  <td className="py-2 pr-3 text-right">{feed.alerts_matched}</td>
                  <td className="py-2 pr-3 text-right">
                    {feed.alerts_confirmed} / {feed.alerts_noise}
                  </td>
                  <td className="py-2 pr-3 text-right">
                    <Precision feed={feed} />
                  </td>
                  <td className="py-2">
                    <span
                      className={clsx('inline-block rounded border px-2 py-0.5 text-xs', SUGGESTION_STYLE[feed.suggestion])}
                    >
                      {SUGGESTION_LABEL[feed.suggestion]}
                    </span>
                    <span className="ml-2 text-xs text-gray-500">{feed.reason}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}
