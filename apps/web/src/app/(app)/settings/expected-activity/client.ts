import { apiFetch, getActiveTenantId } from '@/lib/api';
/**
 * Expected activity: typed client for `/api/v1/expected-activity` (#2558).
 *
 * Mirrors `services/api/app/api/v1/endpoints/expected_activity.py`. Kept in
 * this directory, like the business-context settings, so the feature can be
 * read in one place.
 */

export interface Duty {
  id: string;
  actor: string;
  actions: string[];
  target_patterns: string[];
  target_exclude: string[];
  source_networks: string[];
  reason: string;
  expires_at: string | null;
  enabled: boolean;
  version: number;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  expired: boolean;
}

export interface DutyInput {
  actor: string;
  actions: string[];
  target_patterns: string[];
  target_exclude: string[];
  source_networks: string[];
  reason: string;
  expires_at: string | null;
  enabled: boolean;
}

/** The assessment the preview returns: the same shape triage records with a verdict. */
export interface PreviewResult {
  status: string;
  effect: string;
  observed: { actor?: string | null; action?: string | null; target?: string | null };
  duty: { id: string; version: number; actor?: string; reason?: string } | null;
  supporting: { fact: string; source: string }[];
  contradicting: { fact: string; source: string }[];
  missing: string[];
  detail?: string;
}

/**
 * An API refusal, with the server's validation messages kept per field so the
 * form can show "actor: must be one exact identity" next to the actor box
 * rather than a raw status line.
 */
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly fieldErrors: Record<string, string> = {},
  ) {
    super(message);
  }
}

/** FastAPI's 422 body: `detail` is a list of `{loc, msg}`; other errors carry a string. */
export function parseApiError(status: number, body: string): ApiError {
  let detail: unknown;
  try {
    detail = (JSON.parse(body) as { detail?: unknown }).detail;
  } catch {
    return new ApiError(body || `The request failed (HTTP ${status})`, status);
  }
  if (typeof detail === 'string') return new ApiError(detail, status);
  if (Array.isArray(detail)) {
    const fields: Record<string, string> = {};
    const lines: string[] = [];
    for (const item of detail) {
      if (!item || typeof item !== 'object') continue;
      const loc = Array.isArray((item as { loc?: unknown }).loc) ? ((item as { loc: unknown[] }).loc) : [];
      const field = String(loc.filter((p) => p !== 'body' && typeof p === 'string').at(-1) ?? '');
      const msg = String((item as { msg?: unknown }).msg ?? '').replace(/^Value error, /, '');
      if (field && !fields[field]) fields[field] = msg;
      lines.push(field ? `${field}: ${msg}` : msg);
    }
    return new ApiError(lines.join('; ') || `The request failed (HTTP ${status})`, status, fields);
  }
  return new ApiError(`The request failed (HTTP ${status})`, status);
}

function headers(): HeadersInit {
  return { 'Content-Type': 'application/json', 'X-Tenant-Id': getActiveTenantId() };
}

async function call<T>(path: string, init: RequestInit): Promise<T> {
  const resp = await apiFetch(path, { credentials: 'include', headers: headers(), ...init });
  if (!resp.ok) throw parseApiError(resp.status, await resp.text().catch(() => ''));
  return (resp.status === 204 ? undefined : await resp.json()) as T;
}

export const listDuties = () => call<Duty[]>('/api/v1/expected-activity', { method: 'GET' });

export const createDuty = (input: DutyInput) =>
  call<Duty>('/api/v1/expected-activity', { method: 'POST', body: JSON.stringify(input) });

export const updateDuty = (id: string, input: DutyInput) =>
  call<Duty>(`/api/v1/expected-activity/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(input) });

export const deleteDuty = (id: string) =>
  call<void>(`/api/v1/expected-activity/${encodeURIComponent(id)}`, { method: 'DELETE' });

export const previewAlert = (alertId: string) =>
  call<PreviewResult>(`/api/v1/expected-activity/preview?alert_id=${encodeURIComponent(alertId)}`, { method: 'GET' });

/** One entry per line or comma, trimmed, blanks dropped: how the form's list boxes are read. */
export function splitList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((v) => v.trim())
    .filter(Boolean);
}
