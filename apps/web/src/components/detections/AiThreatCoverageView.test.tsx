import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

const get = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, aiThreatCoverageApi: { get: () => get() } };
});

import { AiThreatCoverageView } from './AiThreatCoverageView';

const data = {
  owasp_llm: {
    name: 'OWASP Top 10 for LLM Applications',
    version: '2025',
    source: 'https://genai.owasp.org/llm-top-10/',
    summary: { total: 2, covered: 1, indirect: 0, gap: 1 },
    risks: [
      { id: 'LLM01', name: 'Prompt Injection', status: 'covered', rules: [{ id: 'det-application-079', name: 'Prompt Injection Detected' }], not_loaded: [] },
      { id: 'LLM07', name: 'System Prompt Leakage', status: 'gap', rules: [], not_loaded: [] },
    ],
  },
  atlas: {
    name: 'MITRE ATLAS',
    version: '5.6.0',
    source: 'https://github.com/mitre-atlas/atlas-data',
    summary: { total: 2, covered: 0, indirect: 1, gap: 1 },
    techniques: [
      { id: 'AML.T0012', name: 'Valid Accounts', status: 'indirect', rules: [], not_loaded: [], via_attack: { attack_id: 'T1078', loaded_rules: 40 } },
      { id: 'AML.T0057', name: 'LLM Data Leakage', status: 'gap', rules: [], not_loaded: [{ id: 'r9', name: 'Quarantined leak rule' }] },
    ],
  },
};

function renderView() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <AiThreatCoverageView />
    </SWRConfig>,
  );
}

describe('AiThreatCoverageView', () => {
  beforeEach(() => get.mockReset());

  it('shows OWASP risks with their rules and gaps', async () => {
    get.mockResolvedValueOnce(data);
    renderView();
    expect(await screen.findByText('Prompt Injection')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Prompt Injection Detected' })).toBeInTheDocument();
    expect(screen.getByText('System Prompt Leakage').closest('li')).toHaveTextContent('Gap');
    expect(screen.getByText(/1 of 2 covered by a loaded rule/)).toBeInTheDocument();
  });

  it('keeps ATT&CK-only coverage apart and names rules that are not loaded', async () => {
    get.mockResolvedValueOnce(data);
    renderView();
    fireEvent.click(await screen.findByRole('radio', { name: 'MITRE ATLAS' }));
    const valid = screen.getByText('Valid Accounts').closest('li') as HTMLElement;
    expect(valid).toHaveTextContent('Through ATT&CK only');
    expect(valid).toHaveTextContent('40 rules for ATT&CK T1078; none written for AI systems.');
    expect(screen.getByText(/Not loaded: Quarantined leak rule/)).toBeInTheDocument();
  });

  it('lists covered items first and counts one rule in the singular', async () => {
    get.mockResolvedValueOnce({
      ...data,
      atlas: {
        ...data.atlas,
        techniques: [
          { id: 'AML.T0001', name: 'Gap first in framework order', status: 'gap', rules: [], not_loaded: [] },
          { id: 'AML.T0006', name: 'Active Scanning', status: 'indirect', rules: [], not_loaded: [], via_attack: { attack_id: 'T1595', loaded_rules: 1 } },
          { id: 'AML.T0051', name: 'LLM Prompt Injection', status: 'covered', rules: [{ id: 'r', name: 'Injection rule' }], not_loaded: [] },
        ],
      },
    });
    renderView();
    fireEvent.click(await screen.findByRole('radio', { name: 'MITRE ATLAS' }));
    const names = screen.getAllByRole('listitem').map((li) => li.querySelector('p')?.textContent);
    expect(names.filter(Boolean).slice(0, 3)).toEqual(['LLM Prompt Injection', 'Active Scanning', 'Gap first in framework order']);
    expect(screen.getByText(/1 rule for ATT&CK/)).toBeInTheDocument();
  });

  it('names a sub-technique with its parent', async () => {
    get.mockResolvedValueOnce({
      ...data,
      atlas: {
        ...data.atlas,
        techniques: [
          { id: 'AML.T0010', name: 'AI Supply Chain Compromise', status: 'gap', rules: [], not_loaded: [] },
          { id: 'AML.T0010.003', name: 'Model', parent: 'AML.T0010', status: 'covered', rules: [{ id: 'r', name: 'Unapproved model' }], not_loaded: [] },
        ],
      },
    });
    renderView();
    fireEvent.click(await screen.findByRole('radio', { name: 'MITRE ATLAS' }));
    expect(screen.getByText('AI Supply Chain Compromise: Model')).toBeInTheDocument();
  });

  it('filters to what is not directly covered', async () => {
    get.mockResolvedValueOnce(data);
    renderView();
    await screen.findByText('Prompt Injection');
    fireEvent.click(screen.getByRole('checkbox'));
    expect(screen.queryByText('Prompt Injection')).not.toBeInTheDocument();
    expect(screen.getByText('System Prompt Leakage')).toBeInTheDocument();
  });

  it('reports a failed load', async () => {
    get.mockRejectedValueOnce(new Error('HTTP 503'));
    renderView();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
  });
});
