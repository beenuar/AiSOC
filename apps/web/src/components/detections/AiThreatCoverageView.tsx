'use client';

import { useMemo, useState } from 'react';
import useSWR from 'swr';
import clsx from 'clsx';
import { aiThreatCoverageApi, type AiCoverageFramework, type AiCoverageItem, type AiCoverageStatus } from '@/lib/api';

const STATUS_LABEL: Record<AiCoverageStatus, string> = {
  covered: 'Covered',
  indirect: 'Through ATT&CK only',
  gap: 'Gap',
};

const STATUS_STYLE: Record<AiCoverageStatus, string> = {
  covered: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  indirect: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
  gap: 'border-gray-700 bg-gray-900/60 text-gray-400',
};

function Summary({ block }: { block: AiCoverageFramework }) {
  const s = block.summary;
  return (
    <p className="text-sm text-gray-300">
      {s.covered} of {s.total} covered by a loaded rule
      {s.indirect ? `, ${s.indirect} only through the ATT&CK technique ATLAS adapts` : ''}, {s.gap} with no rule.
    </p>
  );
}

function ItemCard({ item, parentName }: { item: AiCoverageItem; parentName?: string }) {
  return (
    <li className={clsx('rounded-lg border p-3', STATUS_STYLE[item.status])}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="font-mono text-xs">{item.id}</span>
        <span className="text-xs">{STATUS_LABEL[item.status]}</span>
      </div>
      <p className="mt-1 text-sm font-medium text-white">{parentName ? `${parentName}: ${item.name}` : item.name}</p>
      {item.rules.length > 0 ? (
        <ul className="mt-2 space-y-0.5 text-xs">
          {item.rules.map((r) => (
            <li key={r.id}>
              <a href={`/detection/catalog?q=${encodeURIComponent(r.id)}`} className="hover:underline">
                {r.name}
              </a>
            </li>
          ))}
        </ul>
      ) : null}
      {item.status === 'indirect' && item.via_attack ? (
        <p className="mt-2 text-xs">
          {item.via_attack.loaded_rules} {item.via_attack.loaded_rules === 1 ? 'rule' : 'rules'} for ATT&CK{' '}
          {item.via_attack.attack_id}; none written for AI systems.
        </p>
      ) : null}
      {item.not_loaded.length > 0 ? (
        <p className="mt-2 text-xs text-amber-300">
          Not loaded: {item.not_loaded.map((r) => r.name).join(', ')}
        </p>
      ) : null}
    </li>
  );
}

/** ATLAS techniques and OWASP LLM risks, with the rules that detect each. */
export function AiThreatCoverageView() {
  const { data, error, isLoading } = useSWR('ai-threat-coverage', () => aiThreatCoverageApi.get(), {
    shouldRetryOnError: false,
  });
  const [framework, setFramework] = useState<'owasp_llm' | 'atlas'>('owasp_llm');
  const [onlyGaps, setOnlyGaps] = useState(false);

  const block = data?.[framework];
  const names = useMemo(
    () => new Map(((block?.techniques ?? []) as AiCoverageItem[]).map((t) => [t.id, t.name])),
    [block],
  );
  const items = useMemo(() => {
    const all = (block?.techniques ?? block?.risks ?? []) as AiCoverageItem[];
    // Covered first, then ATT&CK-only, then gaps, each in framework order, so
    // the twelve covered ATLAS techniques are not buried among 170.
    const rank: Record<AiCoverageStatus, number> = { covered: 0, indirect: 1, gap: 2 };
    const ordered = all
      .map((item, index) => ({ item, index }))
      .sort((a, b) => rank[a.item.status] - rank[b.item.status] || a.index - b.index)
      .map(({ item }) => item);
    return onlyGaps ? ordered.filter((i) => i.status !== 'covered') : ordered;
  }, [block, onlyGaps]);

  return (
    <div className="p-6 lg:p-8">
      <header className="mb-6">
        <h1 className="text-2xl font-bold text-white">AI threat coverage</h1>
        <p className="mt-2 max-w-3xl text-sm text-gray-400">
          Which AI-specific threats the rules AiSOC loads detect. A technique counts as covered only by a loaded rule
          tagged for it. Coverage that comes only from a generic ATT&CK rule is shown separately.
        </p>
      </header>

      {isLoading ? <p className="text-sm text-gray-400">Loading coverage…</p> : null}
      {error ? (
        <p role="alert" className="text-sm text-red-300">
          Coverage could not be loaded: {error instanceof Error ? error.message : String(error)}
        </p>
      ) : null}

      {data && block ? (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <div role="radiogroup" aria-label="Framework" className="inline-flex rounded-lg border border-gray-700 p-0.5">
              {(['owasp_llm', 'atlas'] as const).map((key) => (
                <button
                  key={key}
                  type="button"
                  role="radio"
                  aria-checked={framework === key}
                  onClick={() => setFramework(key)}
                  className={clsx(
                    'rounded-md px-3 py-1 text-xs',
                    framework === key ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-white',
                  )}
                >
                  {key === 'atlas' ? 'MITRE ATLAS' : 'OWASP LLM Top 10'}
                </button>
              ))}
            </div>
            <label className="flex items-center gap-2 text-xs text-gray-300">
              <input type="checkbox" checked={onlyGaps} onChange={(e) => setOnlyGaps(e.target.checked)} />
              Not directly covered only
            </label>
          </div>
          <div className="mb-4">
            <p className="text-xs text-gray-500">
              {block.name} {block.version} ·{' '}
              <a href={block.source} className="hover:underline" rel="noreferrer" target="_blank">
                source
              </a>
            </p>
            <Summary block={block} />
          </div>
          <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {items.map((item) => (
              <ItemCard key={item.id} item={item} parentName={item.parent ? names.get(item.parent) : undefined} />
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}
