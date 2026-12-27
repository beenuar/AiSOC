/**
 * #2558: the expected-activity settings page.
 *
 * The API is mocked at the client module, so what is pinned here is the page:
 * an empty tenant is guided rather than shown a blank list, the API's
 * validation messages land next to the field they are about, the form sends
 * what the API expects, and the preview shows what triage would conclude.
 */
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

const api = vi.hoisted(() => ({
  listDuties: vi.fn(),
  createDuty: vi.fn(),
  updateDuty: vi.fn(),
  deleteDuty: vi.fn(),
  previewAlert: vi.fn(),
}));

vi.mock('./client', async (importOriginal) => {
  const real = await importOriginal<typeof import('./client')>();
  return { ...real, ...api };
});

import { ApiError, parseApiError } from './client';
import { ExpectedActivitySettings, toInput } from './ExpectedActivitySettings';

const DUTY = {
  id: 'd-1',
  actor: 'jordan.lee@example.com',
  actions: ['group.member.add'],
  target_patterns: ['finance-*'],
  target_exclude: [],
  source_networks: ['203.0.113.0/24'],
  reason: 'Finance IT administrator',
  expires_at: null,
  enabled: true,
  version: 3,
  created_by: null,
  created_at: '2026-12-26T00:00:00Z',
  updated_at: '2026-12-26T00:00:00Z',
  expired: false,
};

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
});

describe('ExpectedActivitySettings', () => {
  it('guides an empty tenant instead of showing an empty list, without inventing a duty', async () => {
    api.listDuties.mockResolvedValue([]);
    render(<ExpectedActivitySettings />);
    expect(await screen.findByText('No expected activity recorded yet')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Record your first duty' }));
    // The example is guidance in each field's placeholder, never a value.
    expect(screen.getByPlaceholderText('jordan.lee@example.com')).toHaveValue('');
    expect(screen.getByPlaceholderText('finance-*')).toHaveValue('');
  });

  it('lists recorded duties with their version', async () => {
    api.listDuties.mockResolvedValue([DUTY]);
    render(<ExpectedActivitySettings />);
    expect(await screen.findByText('jordan.lee@example.com')).toBeInTheDocument();
    expect(screen.getByText('version 3')).toBeInTheDocument();
    expect(screen.queryByText('No expected activity recorded yet')).toBeNull();
  });

  it('shows the API refusal next to the field it is about', async () => {
    api.listDuties.mockResolvedValue([]);
    api.createDuty.mockRejectedValue(
      parseApiError(
        422,
        JSON.stringify({
          detail: [{ loc: ['body', 'actor'], msg: 'Value error, actor must be one exact identity; a domain or a wildcard would reward anyone who matches it' }],
        }),
      ),
    );
    render(<ExpectedActivitySettings />);
    await userEvent.click(await screen.findByRole('button', { name: 'Record your first duty' }));
    await userEvent.type(screen.getByPlaceholderText('jordan.lee@example.com'), '@example.com');
    await userEvent.click(screen.getByRole('button', { name: 'Save duty' }));
    expect(await screen.findByText(/actor must be one exact identity/)).toBeInTheDocument();
    expect(api.listDuties).toHaveBeenCalledTimes(1);
  });

  it('saves what the API expects and reloads', async () => {
    api.listDuties.mockResolvedValueOnce([]).mockResolvedValueOnce([DUTY]);
    api.createDuty.mockResolvedValue(DUTY);
    render(<ExpectedActivitySettings />);
    await userEvent.click(await screen.findByRole('button', { name: 'Record your first duty' }));
    await userEvent.type(screen.getByPlaceholderText('jordan.lee@example.com'), 'jordan.lee@example.com');
    await userEvent.type(screen.getByPlaceholderText('finance-*'), 'finance-*');
    await userEvent.type(screen.getByPlaceholderText(/^group\.member\.add/), 'group.member.add');
    await userEvent.type(screen.getByPlaceholderText(/^Finance IT administrator/), 'Finance IT');
    await userEvent.click(screen.getByRole('button', { name: 'Save duty' }));
    await waitFor(() =>
      expect(api.createDuty).toHaveBeenCalledWith({
        actor: 'jordan.lee@example.com',
        actions: ['group.member.add'],
        target_patterns: ['finance-*'],
        target_exclude: [],
        source_networks: [],
        reason: 'Finance IT',
        expires_at: null,
        enabled: true,
      }),
    );
    expect(await screen.findByText('version 3')).toBeInTheDocument();
  });

  it('deletes only after a second, explicit click', async () => {
    api.listDuties.mockResolvedValueOnce([DUTY]).mockResolvedValueOnce([]);
    api.deleteDuty.mockResolvedValue(undefined);
    render(<ExpectedActivitySettings />);
    await userEvent.click(await screen.findByRole('button', { name: 'Delete' }));
    expect(api.deleteDuty).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Confirm delete' }));
    await waitFor(() => expect(api.deleteDuty).toHaveBeenCalledWith('d-1'));
  });

  it('previews what triage would conclude about a real alert', async () => {
    api.listDuties.mockResolvedValue([DUTY]);
    api.previewAlert.mockResolvedValue({
      status: 'match',
      effect: 'lower_review_priority',
      observed: { actor: 'jordan.lee@example.com', action: 'group.member.add', target: 'finance-payroll' },
      duty: { id: 'd-1', version: 3 },
      supporting: [{ fact: 'source_in_expected_network', source: 'duty.source_networks' }],
      contradicting: [],
      missing: [],
    });
    render(<ExpectedActivitySettings />);
    await userEvent.type(await screen.findByLabelText('Alert id'), 'a-42');
    await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
    expect(await screen.findByText('Matches a recorded duty')).toBeInTheDocument();
    expect(screen.getByText('lowered (x0.8)')).toBeInTheDocument();
    expect(api.previewAlert).toHaveBeenCalledWith('a-42');
  });
});

describe('the form reads list boxes and dates the way the API expects', () => {
  it('splits on lines and commas, drops blanks, and ends an expiry date at the end of that day', () => {
    const form = {
      actor: ' Jordan.Lee@example.com ',
      actions: 'a.b, c.d\n\n',
      target_patterns: 'x-*',
      target_exclude: '',
      source_networks: '',
      reason: ' r ',
      expires_at: '2027-06-30',
      enabled: true,
    };
    const input = toInput(form);
    expect(input.actions).toEqual(['a.b', 'c.d']);
    expect(input.target_exclude).toEqual([]);
    expect(input.expires_at).toBe('2027-06-30T23:59:59Z');
    expect(toInput({ ...form, expires_at: '' }).expires_at).toBeNull();
  });
});

describe('parseApiError', () => {
  it('keeps a plain detail string as the message', () => {
    const err = parseApiError(404, JSON.stringify({ detail: 'no such duty' }));
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe('no such duty');
    expect(err.fieldErrors).toEqual({});
  });

  it('falls back to the body when it is not JSON', () => {
    expect(parseApiError(502, 'Bad gateway').message).toBe('Bad gateway');
  });
});
