'use client';

import { useState } from 'react';

export type QuickCreateSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface QuickCreateValues {
  title: string;
  description: string;
  severity: QuickCreateSeverity;
}

interface QuickCreateModalProps {
  open: boolean;
  heading: string;
  submitLabel: string;
  /** Whether `info` is offered. Cases have no info tier; alerts do. */
  allowInfo: boolean;
  descriptionPlaceholder: string;
  onClose: () => void;
  /** Resolves when the record exists; rejects with the reason to show. */
  onSubmit: (values: QuickCreateValues) => Promise<void>;
}

/**
 * The one form behind "New Case" and "+ Create Alert". Both buttons sat
 * disabled behind a "Planned for v1.1" badge while `POST /api/v1/cases` and
 * `POST /api/v1/alerts/submit` already existed, so an analyst could not
 * record an incident reported by a person rather than a connector.
 */
export function QuickCreateModal({
  open,
  heading,
  submitLabel,
  allowInfo,
  descriptionPlaceholder,
  onClose,
  onSubmit,
}: QuickCreateModalProps) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<QuickCreateSeverity>('medium');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const close = () => {
    if (submitting) return;
    setTitle('');
    setDescription('');
    setSeverity('medium');
    setError(null);
    onClose();
  };

  const submit = async () => {
    if (submitting) return;
    if (title.trim().length < 3) {
      setError('Title must be at least 3 characters.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await onSubmit({ title: title.trim(), description: description.trim(), severity });
      setTitle('');
      setDescription('');
      setSeverity('medium');
    } catch (err) {
      setError(err instanceof Error && err.message ? err.message : 'Could not create it. Please try again.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      role="dialog"
      aria-modal="true"
      aria-label={heading}
      onClick={close}
    >
      <div
        className="w-full max-w-lg rounded-xl border border-gray-800 bg-gray-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-gray-800 px-5 py-4">
          <h2 className="text-base font-semibold text-white">{heading}</h2>
          <button type="button" onClick={close} className="text-gray-400 hover:text-white" aria-label="Close">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18" />
              <line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        </div>
        <div className="space-y-4 px-5 py-4">
          <div>
            <label htmlFor="quick-create-title" className="mb-1 block text-xs font-medium text-gray-400">
              Title
            </label>
            <input
              id="quick-create-title"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full rounded-lg border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
              placeholder="Short, specific title"
              autoFocus
            />
          </div>
          <div>
            <label htmlFor="quick-create-description" className="mb-1 block text-xs font-medium text-gray-400">
              Description <span className="text-gray-600">(optional)</span>
            </label>
            <textarea
              id="quick-create-description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              rows={3}
              className="w-full resize-none rounded-lg border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
              placeholder={descriptionPlaceholder}
            />
          </div>
          <div>
            <label htmlFor="quick-create-severity" className="mb-1 block text-xs font-medium text-gray-400">
              Severity
            </label>
            <select
              id="quick-create-severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as QuickCreateSeverity)}
              className="w-full rounded-lg border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              {allowInfo ? <option value="info">Info</option> : null}
            </select>
          </div>
          {error ? (
            <p role="alert" className="text-sm text-red-400">
              {error}
            </p>
          ) : null}
        </div>
        <div className="flex justify-end gap-2 border-t border-gray-800 px-5 py-4">
          <button type="button" onClick={close} className="rounded-lg px-4 py-2 text-sm text-gray-300 hover:text-white">
            Cancel
          </button>
          <button
            type="button"
            onClick={() => void submit()}
            disabled={submitting}
            className="rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60"
          >
            {submitting ? 'Creating…' : submitLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
