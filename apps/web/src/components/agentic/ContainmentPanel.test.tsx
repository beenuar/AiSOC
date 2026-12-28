import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { SWRConfig } from 'swr';

const containment = vi.fn();
const setContainment = vi.fn();
const authorisedTests = vi.fn();
const registerTest = vi.fn();
const endTest = vi.fn();
const containmentTempo = vi.fn();
const edgeRules = vi.fn();
const placeEdgeRule = vi.fn();
const removeEdgeRule = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    agenticApi: {
      containment: () => containment(),
      setContainment: (scenario: string, change: unknown) => setContainment(scenario, change),
      authorisedTests: () => authorisedTests(),
      registerTest: (registration: unknown) => registerTest(registration),
      endTest: (id: string) => endTest(id),
      containmentTempo: (days: number) => containmentTempo(days),
      edgeRules: () => edgeRules(),
      placeEdgeRule: (rule: unknown) => placeEdgeRule(rule),
      removeEdgeRule: (id: string) => removeEdgeRule(id),
    },
  };
});

import { ContainmentPanel } from './ContainmentPanel';

// The API labels every action. One label is enough here, and the rest show
// how an action the console has no label for still renders, by its name.
const ACTIONS = { isolate_host: 'Isolate the host from the network' };

function policy(overrides: Record<string, unknown> = {}) {
  return {
    scenario: 'web_shell_chain',
    label: 'Web shell upgrade chain',
    why: 'A web server wrote a script, ran a shell and fetched tooling.',
    allowed_actions: ['isolate_host', 'block_ip'],
    mode: 'off',
    actions: ['isolate_host', 'block_ip'],
    require_approval: true,
    approval_minutes: 15,
    escalate_after_minutes: null,
    block_expires_minutes: null,
    version: 0,
    updated_by: null,
    updated_at: null,
    configured: false,
    ...overrides,
  };
}

const test = {
  id: 't-1',
  name: 'Q1 purple team',
  tester: 'red-team@example.test',
  source_networks: ['192.0.2.0/24'],
  target_patterns: ['web-*'],
  starts_at: '2026-12-28T00:00:00+00:00',
  ends_at: '2026-12-28T06:00:00+00:00',
  created_by: null,
  created_at: '2026-12-27T00:00:00+00:00',
  revoked_at: null,
  revoked_by: null,
  state: 'active',
  signature_verified: true,
};

function renderPanel() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <ContainmentPanel />
    </SWRConfig>,
  );
}

describe('ContainmentPanel', () => {
  beforeEach(() => {
    containment.mockReset();
    setContainment.mockReset();
    authorisedTests.mockReset();
    registerTest.mockReset();
    endTest.mockReset();
    containment.mockResolvedValue({ actions: ACTIONS, scenarios: [policy()] });
    authorisedTests.mockResolvedValue({ tests: [] });
    edgeRules.mockReset();
    edgeRules.mockResolvedValue({ rules: [] });
    placeEdgeRule.mockReset();
    removeEdgeRule.mockReset();
    containmentTempo.mockReset();
    containmentTempo.mockResolvedValue({ window_days: 30, totals: { runs: 0, contained: 0, median_time_to_contain_seconds: null, measured: 0, ahead: 0, ahead_rate: null }, scenarios: {}, runs: [] });
  });

  it('offers a block release time only where the scenario can block', async () => {
    containment.mockResolvedValue({
      actions: ACTIONS,
      scenarios: [policy(), policy({ scenario: 'model_api_from_host', label: 'First model API call', allowed_actions: ['isolate_host'], actions: ['isolate_host'] })],
    });
    renderPanel();
    expect(await screen.findByLabelText('Block release minutes for Web shell upgrade chain')).toBeInTheDocument();
    expect(screen.queryByLabelText('Block release minutes for First model API call')).toBeNull();
  });

  it('shows each scenario off with only the actions it allows', async () => {
    renderPanel();
    const row = await screen.findByRole('listitem', { name: 'Web shell upgrade chain' });
    expect(within(row).getByLabelText('Mode')).toHaveValue('off');
    expect(within(row).getByLabelText('Isolate the host from the network')).toBeChecked();
    expect(within(row).getByLabelText('block_ip')).toBeChecked();
    expect(within(row).queryByLabelText('disable_user')).toBeNull();
    expect(screen.getByText('0 scenarios live · 0 in preview · 1 off')).toBeInTheDocument();
  });

  it('saves the mode, the ticked actions and the approval timing it was given', async () => {
    setContainment.mockResolvedValue(policy({ mode: 'live', actions: ['isolate_host'], version: 1, configured: true }));
    renderPanel();
    const row = await screen.findByRole('listitem', { name: 'Web shell upgrade chain' });
    fireEvent.change(within(row).getByLabelText('Mode'), { target: { value: 'live' } });
    fireEvent.click(within(row).getByLabelText('block_ip'));
    fireEvent.change(within(row).getByLabelText('Approval minutes for Web shell upgrade chain'), { target: { value: '10' } });
    fireEvent.change(within(row).getByLabelText('Escalation minutes for Web shell upgrade chain'), { target: { value: '4' } });
    fireEvent.change(within(row).getByLabelText('Block release minutes for Web shell upgrade chain'), { target: { value: '120' } });
    fireEvent.click(within(row).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(setContainment).toHaveBeenCalledTimes(1));
    expect(setContainment).toHaveBeenCalledWith('web_shell_chain', {
      mode: 'live',
      actions: ['isolate_host'],
      require_approval: true,
      approval_minutes: 10,
      escalate_after_minutes: 4,
      block_expires_minutes: 120,
    });
    await waitFor(() => expect(containment).toHaveBeenCalledTimes(2));
  });

  it('says why a save was refused rather than pretending it worked', async () => {
    setContainment.mockRejectedValue(new Error('web_shell_chain may only take isolate_host, block_ip'));
    renderPanel();
    const row = await screen.findByRole('listitem', { name: 'Web shell upgrade chain' });
    fireEvent.click(within(row).getByRole('button', { name: 'Save' }));
    expect(await within(row).findByRole('alert')).toHaveTextContent('Not saved: web_shell_chain may only take');
    expect(within(row).queryByRole('status')).toBeNull();
  });

  it('lists tests, flags one edited after signing, and ends an active one', async () => {
    authorisedTests.mockResolvedValue({
      tests: [test, { ...test, id: 't-2', name: 'Widened later', state: 'signature_invalid', signature_verified: false }],
    });
    endTest.mockResolvedValue({});
    renderPanel();
    expect(await screen.findByText('Q1 purple team')).toBeInTheDocument();
    expect(screen.getByText('edited after signing; stands nothing down')).toBeInTheDocument();
    const buttons = screen.getAllByRole('button', { name: 'End now' });
    expect(buttons).toHaveLength(1);
    fireEvent.click(buttons[0]);
    await waitFor(() => expect(endTest).toHaveBeenCalledWith('t-1'));
  });

  it('registers a test with the networks and targets split out', async () => {
    registerTest.mockResolvedValue(test);
    renderPanel();
    await screen.findByText('No tests registered.');
    const form = screen.getByRole('form', { name: 'Register an authorised test' });
    fireEvent.change(within(form).getByLabelText('Test name'), { target: { value: 'Q1 purple team' } });
    fireEvent.change(within(form).getByLabelText('Tester'), { target: { value: 'red-team@example.test' } });
    fireEvent.change(within(form).getByLabelText('Source networks'), { target: { value: '192.0.2.0/24, 198.51.100.0/24' } });
    fireEvent.change(within(form).getByLabelText('Target patterns'), { target: { value: 'web-* staging.example.com' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Register test' }));
    await waitFor(() => expect(registerTest).toHaveBeenCalledTimes(1));
    const sent = registerTest.mock.calls[0][0];
    expect(sent.source_networks).toEqual(['192.0.2.0/24', '198.51.100.0/24']);
    expect(sent.target_patterns).toEqual(['web-*', 'staging.example.com']);
    expect(new Date(sent.ends_at).getTime()).toBeGreaterThan(new Date(sent.starts_at).getTime());
  });

  it('says the settings could not be loaded instead of showing every scenario off', async () => {
    containment.mockRejectedValue(new Error('403 Forbidden'));
    renderPanel();
    expect(await screen.findByText(/Containment settings could not be loaded: 403 Forbidden/)).toBeInTheDocument();
    expect(screen.queryByText(/scenarios live/)).toBeNull();
  });

  it('explains the speed comparison before any live run, rather than showing zeros', async () => {
    renderPanel();
    expect(await screen.findByText(/No live containment has run in 30 days/)).toBeInTheDocument();
  });

  it('sets each live run against the attacker and says which were behind', async () => {
    containmentTempo.mockResolvedValue({
      window_days: 30,
      totals: { runs: 2, contained: 2, median_time_to_contain_seconds: 90, measured: 2, ahead: 1, ahead_rate: 0.5 },
      scenarios: {},
      runs: [
        { id: '1', alert_id: 'a1', alert_title: 'Web shell on web-01', scenario: 'web_shell_chain', run_id: 'r1', status: 'completed', actions: [], contained: true, finished_at: '2026-12-28T00:00:00Z', time_to_contain_seconds: 60, attacker_stage_seconds: 150, verdict: 'ahead', block_expiries: [{ vendor_id: 'cloudflare', target: '192.0.2.10', expires_at: '2026-12-28T02:00:00Z', state: 'released', detail: null, settled_at: '2026-12-28T02:00:05Z' }] },
        { id: '2', alert_id: 'a2', alert_title: 'Callbacks from api-02', scenario: 'callback_rotation', run_id: 'r2', status: 'completed', actions: [], contained: true, finished_at: '2026-12-28T00:00:00Z', time_to_contain_seconds: 400, attacker_stage_seconds: 150, verdict: 'behind', block_expiries: [{ vendor_id: 'acme', target: '198.51.100.3', expires_at: '2026-12-28T02:00:00Z', state: 'unsupported', detail: 'no handle', settled_at: null }] },
      ],
    });
    renderPanel();
    expect(await screen.findByText(/1 of 2 ahead of the attacker's pace/)).toBeInTheDocument();
    expect(screen.getByText('Ahead of the attacker')).toBeInTheDocument();
    expect(screen.getByText('Behind the attacker')).toHaveClass('text-red-300');
    expect(screen.getByText('7 min')).toBeInTheDocument();
    expect(screen.getByText('Block on 192.0.2.10 released')).toBeInTheDocument();
    expect(screen.getByText('Block on 198.51.100.3 must be removed by hand')).toBeInTheDocument();
  });

  it('closes a path with its host, methods and end time, through the API', async () => {
    placeEdgeRule.mockResolvedValue({});
    renderPanel();
    await screen.findByText('Nothing placed at the edge.');
    const form = screen.getByRole('form', { name: 'Close a path at the edge' });
    fireEvent.change(within(form).getByLabelText('Host'), { target: { value: 'shop.example.com' } });
    fireEvent.change(within(form).getByLabelText('Path'), { target: { value: '/api/upload' } });
    fireEvent.change(within(form).getByLabelText('Methods'), { target: { value: 'POST, PUT' } });
    fireEvent.change(within(form).getByLabelText('Reason'), { target: { value: 'being exploited' } });
    fireEvent.change(within(form).getByLabelText('Hours'), { target: { value: '2' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Close this path' }));
    await waitFor(() =>
      expect(placeEdgeRule).toHaveBeenCalledWith({
        kind: 'virtual_patch',
        host: 'shop.example.com',
        path: '/api/upload',
        methods: ['POST', 'PUT'],
        reason: 'being exploited',
        expires_minutes: 120,
      }),
    );
    await waitFor(() => expect(edgeRules).toHaveBeenCalledTimes(2));
  });

  it('lists edge rules, offers removal only where there is a rule to remove, and says why one failed', async () => {
    const rule = { params: {}, reason: 'r', vendor_id: 'cloudflare', detail: null, created_by: null, created_at: '2026-12-28T00:00:00Z', removed_at: null, expires_at: null };
    edgeRules.mockResolvedValue({
      rules: [
        { ...rule, id: 'e1', kind: 'fingerprint', target: 't13d1516h2_8daaf6152771_02713d6af862', state: 'active', removable: true, expires_at: '2026-12-29T00:00:00Z' },
        { ...rule, id: 'e2', kind: 'virtual_patch', target: 'shop.example.com/api', state: 'held', removable: false },
        { ...rule, id: 'e3', kind: 'virtual_patch', target: 'shop.example.com/x', state: 'failed', removable: false, detail: 'not a plain path' },
      ],
    });
    removeEdgeRule.mockResolvedValue({ id: 'e1', state: 'removed' });
    renderPanel();
    expect(await screen.findByText('waiting for an analyst')).toBeInTheDocument();
    expect(screen.getByText(/not placed: not a plain path/)).toBeInTheDocument();
    const remove = screen.getAllByRole('button', { name: 'Remove' });
    expect(remove).toHaveLength(1);
    fireEvent.click(remove[0]);
    await waitFor(() => expect(removeEdgeRule).toHaveBeenCalledWith('e1'));
  });
});
