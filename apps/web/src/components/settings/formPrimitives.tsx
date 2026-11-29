'use client';

/**
 * The form primitives the settings surfaces share.
 *
 * Extracted so `BYOKCard` can live in its own file and be rendered from the
 * setup wizard as well as from Settings. Importing them back out of
 * `SettingsView` would be a cycle, and copying them would let the two
 * surfaces drift apart visually.
 */

import clsx from 'clsx';
import type React from 'react';

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-sm font-medium text-gray-300">{label}</span>
      {children}
      {hint ? <span className="text-xs text-gray-500">{hint}</span> : null}
    </label>
  );
}

export function inputClass() {
  return clsx(
    'w-full rounded-lg border border-gray-700 bg-gray-950/60 px-3 py-2 text-sm text-gray-100',
    'placeholder:text-gray-600 focus:border-blue-500/60 focus:outline-none focus:ring-1 focus:ring-blue-500/40',
  );
}

export function KeyValue({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-1">
      <dt className="text-[11px] uppercase tracking-wide text-gray-500">
        {label}
      </dt>
      <dd className="text-sm text-gray-200">{children}</dd>
    </div>
  );
}

export function StatusPill({
  tone,
  label,
}: {
  tone: 'emerald' | 'amber' | 'red' | 'gray';
  label: string;
}) {
  const cls = clsx(
    'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium',
    tone === 'emerald' && 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    tone === 'amber' && 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    tone === 'red' && 'border-red-500/40 bg-red-500/10 text-red-200',
    tone === 'gray' && 'border-gray-700 bg-gray-900 text-gray-300',
  );
  const dotCls = clsx(
    'inline-block h-1.5 w-1.5 rounded-full',
    tone === 'emerald' && 'bg-emerald-400',
    tone === 'amber' && 'bg-amber-400',
    tone === 'red' && 'bg-red-400',
    tone === 'gray' && 'bg-gray-500',
  );
  return (
    <span className={cls}>
      <span aria-hidden className={dotCls} />
      {label}
    </span>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  description,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  description?: string;
}) {
  return (
    <div className="flex items-start justify-between gap-4 rounded-lg border border-gray-800 bg-gray-950/40 p-4">
      <div className="min-w-0">
        <p className="text-sm font-medium text-gray-200">{label}</p>
        {description ? (
          <p className="mt-1 text-xs text-gray-500">{description}</p>
        ) : null}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={clsx(
          'relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500/50',
          checked ? 'bg-blue-500/80' : 'bg-gray-700',
        )}
      >
        <span
          className={clsx(
            'inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform',
            checked ? 'translate-x-5' : 'translate-x-0.5',
          )}
        />
      </button>
    </div>
  );
}
