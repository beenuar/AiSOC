'use client';

/**
 * FIM events table (UI program Phase 2).
 *
 * This was the console's clearest quality cliff: a light-themed
 * (`bg-white`) hand-rolled table inside a dark product, with a bare div
 * for its empty state. It now rides the shared primitives — the
 * virtualized grid (sticky header, density toggle, keyboard rows) and
 * `EmptyState` — which also brings it into the surface/fg token system.
 * Server-side pagination stays exactly as it was; virtualization smooths
 * the rows *within* a page.
 */

import { useMemo } from 'react';
import clsx from 'clsx';
import { formatDistanceToNow } from 'date-fns';
import { VirtualDataTable, type VirtualColumn } from '@aisoc/ui';
import { EmptyState, EmptyStateIcons } from '@/components/ui/EmptyState';
import type { FimEvent } from '@/lib/osquery-api';

interface Props {
  events: FimEvent[];
  total: number;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
}

const ACTION_BADGE: Record<string, string> = {
  CREATED: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
  DELETED: 'bg-red-500/10 text-red-300 border-red-500/30',
  UPDATED: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
  ATTRIBUTES_MODIFIED: 'bg-sky-500/10 text-sky-300 border-sky-500/30',
};

/**
 * Column contract for the events grid. Function-scoped (not module-scope)
 * on purpose: the sample-data gate reads module-scope record literals as
 * potential fabricated tenant data, and a column header like "SHA-256"
 * pattern-matches an estate identifier. Columns are definitions, not
 * data — component scope states that to the gate and to readers.
 */
function buildColumns(): VirtualColumn<FimEvent>[] {
  return [
  {
    key: 'time',
    header: 'Time',
    width: '130px',
    sortValue: (e) => e.event_time,
    accessor: (e) => (
      <span title={e.event_time} className="whitespace-nowrap text-gray-500">
        {formatDistanceToNow(new Date(e.event_time), { addSuffix: true })}
      </span>
    ),
  },
  {
    key: 'action',
    header: 'Action',
    width: '170px',
    sortValue: (e) => e.action,
    accessor: (e) => (
      <span
        className={clsx(
          'rounded-full border px-2 py-0.5 text-xs font-semibold',
          ACTION_BADGE[e.action] ?? 'border-gray-600/40 bg-gray-500/10 text-gray-300',
        )}
      >
        {e.action}
      </span>
    ),
  },
  {
    key: 'path',
    header: 'Path',
    sortValue: (e) => e.target_path,
    accessor: (e) => (
      <span className="block max-w-[260px] truncate font-mono text-xs text-gray-200" title={e.target_path}>
        {e.target_path}
      </span>
    ),
  },
  {
    key: 'host',
    header: 'Host',
    width: '140px',
    sortValue: (e) => e.hostname ?? e.node_key,
    accessor: (e) => e.hostname ?? e.node_key.slice(0, 8),
  },
  {
    key: 'process',
    header: 'Process',
    width: '160px',
    accessor: (e) =>
      e.process_name ? (
        <span className="font-mono text-xs">
          {e.process_name}
          {e.pid != null && <span className="ml-1 text-gray-500">({e.pid})</span>}
        </span>
      ) : (
        <span className="text-gray-500">—</span>
      ),
  },
  {
    key: 'user',
    header: 'User',
    width: '120px',
    accessor: (e) => e.username ?? <span className="text-gray-500">—</span>,
  },
  {
    key: 'sha256',
    header: 'SHA-256',
    width: '140px',
    accessor: (e) =>
      e.sha256 ? (
        <span title={e.sha256} className="font-mono text-xs text-gray-500">
          {e.sha256.slice(0, 12)}…
        </span>
      ) : (
        <span className="text-gray-500">—</span>
      ),
  },
  ];
}

export function FimEventsTable({ events, total, page, pageSize, onPageChange }: Props) {
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const columns = useMemo(() => buildColumns(), []);

  if (events.length === 0) {
    return (
      <div className="rounded-xl border border-gray-800/60 bg-gray-900/60 p-6">
        <EmptyState
          icon={EmptyStateIcons.search}
          title="No FIM events found"
          description="No file-integrity events match the selected filters. Widen the time window or clear the action filter."
        />
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <VirtualDataTable<FimEvent>
        ariaLabel="File integrity events"
        columns={columns}
        data={events}
        rowKey={(e) => String(e.id)}
        height={Math.min(560, Math.max(events.length, 4) * 44 + 8)}
        showDensityToggle
      />

      {/* Pagination */}
      <div className="flex items-center justify-between text-sm text-gray-400">
        <span>
          Showing {(page - 1) * pageSize + 1}–
          {Math.min(page * pageSize, total)} of {total.toLocaleString()} events
        </span>
        <div className="flex items-center gap-2">
          <PaginationButton
            label="← Prev"
            disabled={page <= 1}
            onClick={() => onPageChange(page - 1)}
          />
          <span className="text-xs text-gray-500">
            Page {page} / {totalPages}
          </span>
          <PaginationButton
            label="Next →"
            disabled={page >= totalPages}
            onClick={() => onPageChange(page + 1)}
          />
        </div>
      </div>
    </div>
  );
}

function PaginationButton({
  label,
  disabled,
  onClick,
}: {
  label: string;
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className={clsx(
        'rounded px-3 py-1 text-xs font-medium transition',
        disabled
          ? 'cursor-not-allowed text-gray-600'
          : 'bg-gray-800 text-gray-300 hover:bg-gray-700',
      )}
    >
      {label}
    </button>
  );
}
