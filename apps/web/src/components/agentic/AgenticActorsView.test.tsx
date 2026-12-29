import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

const actors = vi.fn();
const alerts = vi.fn();
const behaviours = vi.fn();
const coverage = vi.fn();
const promote = vi.fn();
const decoys = vi.fn();
const containment = vi.fn();
const authorisedTests = vi.fn();
const containmentTempo = vi.fn();
const edgeRules = vi.fn();
const placeEdgeRule = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    agenticApi: {
      actors: (hours: number, mode?: string) => actors(hours, mode),
      alerts: (key: string, hours: number) => alerts(key, hours),
      verdict: (key: string) =>
        Promise.resolve({
          question: 'Is this an AI agent?',
          verdict: 'ai_agent',
          confidence: 'medium',
          headline: 'Yes.',
          actor_key: key,
          mode: 'agentic',
          score: 2.4,
          threshold: 2,
          evidence_for: [],
          evidence_against: [],
          would_change: [],
          authorised_test: null,
        }),
      timeline: (key: string) =>
        Promise.resolve({
          actor_key: key,
          mode: 'agentic',
          window_hours: 72,
          summary: {
            first_attacker_action_at: null,
            first_contained_at: null,
            time_to_contain_seconds: null,
            stage_reached_before_containment: null,
            furthest_stage: null,
            acted_after_containment: false,
            machine_speed: false,
            decoys_read: false,
            verdict: 'not_contained',
          },
          entries: [],
        }),
      behaviours: (hours: number) => behaviours(hours),
      coverage: () => coverage(),
      promote: (key: string, hours: number) => promote(key, hours),
      decoys: (days: number) => decoys(days),
      containment: () => containment(),
      authorisedTests: () => authorisedTests(),
      containmentTempo: (days: number) => containmentTempo(days),
      edgeRules: () => edgeRules(),
      placeEdgeRule: (rule: unknown) => placeEdgeRule(rule),
      attackerView: () =>
        Promise.resolve({ settings: { enabled: false, interval_hours: 24, run_sweep: true, last_run_at: null }, snapshot: null }),
      authSweep: () => Promise.resolve({ enabled: false, probed_services: [], findings: [] }),
      shadowApis: () =>
        Promise.resolve({ window_days: 7, inventory_size: 0, agentic_sources: 0, status: 'not_measured', reason: 'No lake.', endpoints: [], totals: null }),
      exposure: () =>
        Promise.resolve({
          assets: [],
          summary: { assets_scored: 0, by_band: { critical: 0, high: 0, medium: 0, low: 0 }, matched_to_inventory: 0, with_vulnerability_data: false },
          next_step: 'Nothing to rank yet.',
          note: '',
        }),
    },
  };
});

import { AgenticActorsView } from './AgenticActorsView';

function renderView() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <AgenticActorsView />
    </SWRConfig>,
  );
}

const agent = {
  actor_key: 'fp:0d4c2b8e91a7f3c5d6e2',
  key_kind: 'fingerprint',
  mode: 'agentic',
  score: 3.6,
  threshold: 2,
  signals: [
    { kind: 'blocked_then_mutated', label: 'A blocked payload came back re-encoded, split or padded', detail: '2 blocked payload(s) retried in a different form', weight: 2.4 },
    { kind: 'rotating_addresses', label: 'One TLS fingerprint behind several source addresses', detail: '3 addresses behind one ja4 fingerprint', weight: 1.2 },
  ],
  addresses: ['192.0.2.44', '198.51.100.7', '203.0.113.1'],
  requests_in_window: 42,
  think_cycles: 0,
  mutations: 2,
  distinct_paths: 9,
  user_agent_family: 'headlesschrome',
  tls_kind: 'ja4',
  tls_fingerprint: 't13d1516h2_8daaf6152771_02713d6af862',
  host: 'shop.example.com',
  mutation_examples: [{ blocked: "/search?q=1' UNION SELECT 1--", retried_as: '/search?q=1%27%20UN/**/ION%20SELECT%201--' }],
  alerts: 2,
  tempo_alerts: 1,
  stories: 1,
  machine_speed_stories: 1,
  parallel_chains: 2,
  highest_severity: 'high',
  first_alert_at: '2026-12-20T10:00:00+00:00',
  last_alert_at: '2026-12-20T10:04:00+00:00',
  recent_alert_ids: ['a2', 'a1'],
  known_infrastructure: [] as Array<Record<string, unknown>>,
};

const overview = {
  window_hours: 24,
  totals: { actors: 1, agentic: 1, automated: 0, unknown: 0, tempo_alerts: 1, machine_speed_stories: 1, rotating_actors: 1, known_infrastructure: 0 },
  actors: [agent],
};

describe('AgenticActorsView', () => {
  beforeEach(() => {
    containment.mockReset();
    containment.mockResolvedValue({ actions: {}, scenarios: [] });
    authorisedTests.mockReset();
    authorisedTests.mockResolvedValue({ tests: [] });
    edgeRules.mockReset();
    edgeRules.mockResolvedValue({ rules: [] });
    placeEdgeRule.mockReset();
    containmentTempo.mockReset();
    containmentTempo.mockResolvedValue({ window_days: 30, totals: { runs: 0, contained: 0, median_time_to_contain_seconds: null, measured: 0, ahead: 0, ahead_rate: null }, scenarios: {}, runs: [] });
    actors.mockReset();
    alerts.mockReset();
    behaviours.mockReset();
    behaviours.mockResolvedValue({ window_hours: 24, behaviours: [] });
    coverage.mockReset();
    coverage.mockResolvedValue({ rulesets: [], fusion_detections: {}, frameworks: [] });
    promote.mockReset();
    decoys.mockReset();
    decoys.mockResolvedValue({ window_days: 30, deployed: true, totals: { important: 0, covered: 0, decoys: 0, touched: 0, fake_wins: 0 }, assets: [], decoys: [] });
  });

  it('lists each actor and explains it on demand', async () => {
    actors.mockResolvedValueOnce(overview);
    alerts.mockResolvedValueOnce({
      actor_key: agent.actor_key,
      window_hours: 24,
      alerts: [
        {
          id: 'a2',
          title: 'SQL injection attempt',
          severity: 'medium',
          status: 'new',
          rule_id: 'web-sqli',
          created_at: '2026-12-20T10:04:00+00:00',
          chain_id: 'chain-agentic-1',
          chain_stage: 'initial-access',
          machine_speed: true,
        },
      ],
    });
    renderView();

    expect(await screen.findByText('3 addresses behind one ja4 fingerprint')).toBeInTheDocument();
    expect(screen.getAllByText('AI agent').length).toBeGreaterThan(0);
    expect(screen.getByText('Machine speed')).toBeInTheDocument();
    expect(actors).toHaveBeenCalledWith(24, undefined);

    fireEvent.click(screen.getByRole('button', { expanded: false }));
    expect(await screen.findByText(/A blocked payload came back re-encoded/)).toBeInTheDocument();
    expect(screen.getByText("/search?q=1' UNION SELECT 1--")).toBeInTheDocument();
    const link = await screen.findByRole('link', { name: 'SQL injection attempt' });
    expect(link).toHaveAttribute('href', '/alerts/a2');
    expect(alerts).toHaveBeenCalledWith(agent.actor_key, 24);
  });

  it('guides the reader when nothing has been seen, rather than showing an empty page', async () => {
    actors.mockResolvedValueOnce({ ...overview, totals: { ...overview.totals, actors: 0, agentic: 0 }, actors: [] });
    renderView();
    expect(await screen.findByText(/No source has shown an AI attack agent's tempo/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Connectors' })).toHaveAttribute('href', '/connectors');
    expect(screen.getByRole('link', { name: 'agentic attacks guide' }).getAttribute('href')).toMatch(/detections\/agentic-attacks$/);
  });

  it('filters by classification and window', async () => {
    actors.mockResolvedValue(overview);
    renderView();
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    fireEvent.change(screen.getByLabelText('Classification'), { target: { value: 'automated' } });
    fireEvent.change(screen.getByLabelText('Window'), { target: { value: '168' } });
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    expect(actors).toHaveBeenCalledWith(24, 'automated');
    expect(actors).toHaveBeenLastCalledWith(168, 'automated');
  });

  it('says so when the list cannot be loaded', async () => {
    actors.mockRejectedValueOnce(new Error('HTTP 503'));
    renderView();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
  });

  it('shows what agents did once in, with an honest none', async () => {
    actors.mockResolvedValueOnce({ ...overview, actors: [] });
    behaviours.mockReset();
    behaviours.mockResolvedValueOnce({
      window_hours: 24,
      behaviours: [
        {
          rule_id: 'agentic-web-shell-chain',
          label: 'Web shell upgrade chain',
          meaning: 'A web server wrote a script, then ran a shell, then fetched tooling.',
          alerts: 1,
          recent: [{ id: 'w1', title: 'Web shell upgrade chain on web-01: 3 stages in order', severity: 'critical', status: 'new', created_at: '2026-12-20T10:05:00+00:00', hosts: ['web-01'], ips: [] }],
        },
        { rule_id: 'agentic-callback-rotation', label: 'Rotating webhook and callback endpoints', meaning: 'x', alerts: 0, recent: [] },
      ],
    });
    renderView();
    expect(await screen.findByText('After the front door')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Web shell upgrade chain on web-01/ })).toHaveAttribute('href', '/alerts/w1');
    expect(screen.getByText('None in this window.')).toBeInTheDocument();
    expect(behaviours).toHaveBeenCalledWith(24);
  });

  it('marks an actor whose address is already known agent infrastructure', async () => {
    const known = {
      ...agent,
      known_infrastructure: [
        { value: '198.51.100.0/24', type: 'cidr', source: 'feed-b', framework: 'ARTEX', threat_actor: null, confidence: 50, agentic_framework: true },
      ],
    };
    actors.mockResolvedValueOnce({ ...overview, totals: { ...overview.totals, known_infrastructure: 1 }, actors: [known] });
    alerts.mockResolvedValue({ actor_key: agent.actor_key, window_hours: 24, alerts: [] });
    renderView();
    expect(await screen.findByText('Known agent infrastructure', { selector: 'span' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { expanded: false }));
    expect(await screen.findByText('Already in your intelligence')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.0/24')).toBeInTheDocument();
    expect(screen.getByText('Agent framework')).toBeInTheDocument();
  });

  it('adds the actor\'s addresses to indicators and reports what changed', async () => {
    actors.mockResolvedValueOnce(overview);
    alerts.mockResolvedValue({ actor_key: agent.actor_key, window_hours: 24, alerts: [] });
    promote.mockResolvedValueOnce({
      actor_key: agent.actor_key,
      mode: 'agentic',
      tags: ['agentic-offensive-framework'],
      confidence: 80,
      indicators: [
        { id: 'i1', value: '192.0.2.44', created: false },
        { id: 'i2', value: '198.51.100.7', created: true },
        { id: 'i3', value: '203.0.113.1', created: true },
      ],
    });
    renderView();
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    fireEvent.click(screen.getByRole('button', { expanded: false }));
    fireEvent.click(await screen.findByRole('button', { name: 'Add addresses to indicators' }));
    expect(await screen.findByRole('status')).toHaveTextContent('2 added, 1 already known and re-tagged, at confidence 80.');
    expect(promote).toHaveBeenCalledWith(agent.actor_key, 24);
    expect(screen.getByRole('button', { name: 'Add addresses to indicators' })).toBeDisabled();
  });

  it('says why indicators were not added', async () => {
    actors.mockResolvedValueOnce(overview);
    alerts.mockResolvedValue({ actor_key: agent.actor_key, window_hours: 24, alerts: [] });
    promote.mockRejectedValueOnce(new Error('HTTP 403'));
    renderView();
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    fireEvent.click(screen.getByRole('button', { expanded: false }));
    fireEvent.click(await screen.findByRole('button', { name: 'Add addresses to indicators' }));
    expect(await screen.findByText('Not added: HTTP 403')).toBeInTheDocument();
  });

  it("blocks the agent's client fingerprint at the edge for a day and says what happened", async () => {
    actors.mockResolvedValueOnce(overview);
    alerts.mockResolvedValue({ actor_key: agent.actor_key, window_hours: 24, alerts: [] });
    placeEdgeRule.mockResolvedValueOnce({ id: 'e1', state: 'held', detail: null });
    renderView();
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    fireEvent.click(screen.getByRole('button', { expanded: false }));
    fireEvent.click(await screen.findByRole('button', { name: "Block this client's JA4 at the edge" }));
    expect(await screen.findByText('Waiting for an analyst to approve the block.')).toBeInTheDocument();
    expect(placeEdgeRule).toHaveBeenCalledWith({
      kind: 'fingerprint',
      fingerprint: 't13d1516h2_8daaf6152771_02713d6af862',
      reason: `AI attack agent ${agent.actor_key}`,
      expires_minutes: 1440,
    });
  });

  it('offers no fingerprint block for an address-keyed or unclassified source', async () => {
    actors.mockResolvedValueOnce({ ...overview, actors: [{ ...agent, key_kind: 'address', tls_fingerprint: '' }] });
    alerts.mockResolvedValue({ actor_key: agent.actor_key, window_hours: 24, alerts: [] });
    renderView();
    await screen.findByText(/Score 3.60|addresses/);
    fireEvent.click(screen.getAllByRole('button', { expanded: false })[0]);
    await screen.findByText(/Score 3.60/);
    expect(screen.queryByRole('button', { name: /at the edge/ })).not.toBeInTheDocument();
  });

  it('offers no indicator action for a source it could not classify', async () => {
    actors.mockResolvedValueOnce({ ...overview, actors: [{ ...agent, mode: 'unknown' }] });
    alerts.mockResolvedValue({ actor_key: agent.actor_key, window_hours: 24, alerts: [] });
    renderView();
    await screen.findByText('3 addresses behind one ja4 fingerprint');
    fireEvent.click(screen.getByRole('button', { expanded: false }));
    await screen.findByText(/Score 3.60/);
    expect(screen.queryByRole('button', { name: 'Add addresses to indicators' })).not.toBeInTheDocument();
  });

  it('shows framework coverage with its gaps first', async () => {
    actors.mockResolvedValueOnce(overview);
    coverage.mockReset();
    coverage.mockResolvedValueOnce({
      rulesets: [],
      fusion_detections: {},
      frameworks: [
        {
          id: 'S9069',
          name: 'ARTEX',
          source: 'https://attack.mitre.org/software/S9069/',
          retrieved: '2026-12-28',
          description: 'A multi-agent offensive framework.',
          totals: { techniques: 3, covered: 1, indirect: 1, gap: 1 },
          techniques: [
            { id: 'T1190', name: 'Exploit Public-Facing Application', status: 'covered', rules: 12, rule_examples: [], fusion_detections: ['agentic-tempo'], related_techniques: [] },
            { id: 'T1543.005', name: 'Container Service', status: 'indirect', rules: 0, rule_examples: [], fusion_detections: [], related_techniques: ['T1543'] },
            { id: 'T1213.006', name: 'Databases', status: 'gap', rules: 0, rule_examples: [], fusion_detections: [], related_techniques: [] },
          ],
        },
      ],
    });
    renderView();
    expect(await screen.findByText('Coverage of agent frameworks')).toBeInTheDocument();
    expect(screen.getByText(/1 of 3 techniques covered · 1 by parent only · 1 gap$/)).toBeInTheDocument();
    expect(screen.getByText('Nothing loaded names it or its parent')).toBeInTheDocument();
    expect(screen.getByText('Rules name T1543')).toBeInTheDocument();
    expect(screen.queryByText('agentic-tempo · 12 rules')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show all 3 techniques' }));
    expect(screen.getByText('agentic-tempo · 12 rules')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'its ATT&CK entry' })).toHaveAttribute('href', 'https://attack.mitre.org/software/S9069/');
  });

  it('says so when coverage cannot be loaded', async () => {
    actors.mockResolvedValueOnce(overview);
    coverage.mockReset();
    coverage.mockRejectedValueOnce(new Error('HTTP 403'));
    renderView();
    expect(await screen.findByText(/Framework coverage could not be loaded: HTTP 403/)).toBeInTheDocument();
  });

  it('shows which important assets have no decoy and how each decoy is doing', async () => {
    actors.mockResolvedValueOnce(overview);
    decoys.mockReset();
    decoys.mockResolvedValueOnce({
      window_days: 30,
      deployed: true,
      totals: { important: 2, covered: 1, decoys: 2, touched: 1, fake_wins: 1 },
      assets: [
        { host: 'shop.example.com', criticality: 'critical', internet_facing: true, sources: ['inventory'], decoys: ['env_file'], covered: true },
        { host: 'payroll.example.com', criticality: 'high', internet_facing: false, sources: ['inventory'], decoys: [], covered: false },
      ],
      decoys: [
        { id: 'd1', kind: 'env_file', host: 'shop.example.com', path: '/.env', status: 'triggered', touches: 3, sources: 2, fake_wins: 1, last_touch: '2026-12-28T09:00:00Z', rotations: 2, rotated_at: '2026-12-20T00:00:00Z', planted_at: '2026-11-01T00:00:00Z', on_important_asset: true },
        { id: 'd2', kind: 'admin_panel', host: 'unlisted.example.com', path: '/x/admin', status: 'active', touches: 0, sources: 0, fake_wins: 0, last_touch: null, rotations: 0, rotated_at: null, planted_at: '2026-12-01T00:00:00Z', on_important_asset: false },
      ],
    });
    renderView();
    expect(await screen.findByText(/1 of 2 important assets have a decoy beside them/)).toBeInTheDocument();
    expect(screen.getByText('payroll.example.com')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Honeytokens' })).toHaveAttribute('href', '/honeytokens');
    expect(screen.getByText('(not in inventory)')).toBeInTheDocument();
    expect(screen.getByText('never')).toBeInTheDocument();
    expect(decoys).toHaveBeenCalledWith(30);
  });

  it('says decoys are not deployed rather than calling every asset uncovered', async () => {
    actors.mockResolvedValueOnce(overview);
    decoys.mockReset();
    decoys.mockResolvedValueOnce({
      window_days: 30,
      deployed: false,
      note: 'The honeytokens service\'s tables are not in this database.',
      totals: { important: 4, covered: null, decoys: null },
      assets: [],
      decoys: [],
    });
    renderView();
    expect(await screen.findByText(/Decoys are not deployed/)).toBeInTheDocument();
    expect(screen.queryByText(/important assets have a decoy beside them/)).not.toBeInTheDocument();
  });
});
