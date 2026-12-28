import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const shadowApis = vi.fn();
const declareApi = vi.fn();
const importOpenApi = vi.fn();
const placeEdgeRule = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    agenticApi: {
      shadowApis: (days: number) => shadowApis(days),
      declareApi: (body: unknown) => declareApi(body),
      importOpenApi: (spec: unknown, host: unknown) => importOpenApi(spec, host),
      placeEdgeRule: (rule: unknown) => placeEdgeRule(rule),
    },
  };
});

import { ShadowApisPanel } from './ShadowApisPanel';

const v1 = {
  host: 'shop.example.com',
  path_template: '/api/v1/orders/{id}',
  documented: false,
  sensitive: null,
  edge_prefix: '/api/v1/orders',
  hits: 2,
  sources_at_least: 1,
  refused: 1,
  agent_hits: 2,
  distinct_paths: 2,
  first_seen: '2026-12-28T00:00:00',
  last_seen: '2026-12-28T01:00:00',
};
const v2 = { ...v1, path_template: '/api/v2/orders/{id}', documented: true, agent_hits: 0, edge_prefix: '/api/v2/orders' };

function measured(endpoints = [v1, v2], inventory = 1) {
  return {
    window_days: 7,
    inventory_size: inventory,
    agentic_sources: 1,
    status: 'measured',
    reason: '',
    endpoints,
    totals: { api_endpoints: endpoints.length, shadow: 1, shadow_hit_by_agents: 1, sensitive: 0 },
  };
}

beforeEach(() => {
  for (const m of [shadowApis, declareApi, importOpenApi, placeEdgeRule]) m.mockReset();
});

describe('ShadowApisPanel', () => {
  it('lists undeclared endpoints with their agent traffic, and declares one', async () => {
    shadowApis.mockResolvedValue(measured());
    declareApi.mockResolvedValue({ added: true });
    render(<ShadowApisPanel />);
    const row = (await screen.findByText('shop.example.com/api/v1/orders/{id}')).closest('li') as HTMLElement;
    expect(within(row).getByText('undeclared')).toBeInTheDocument();
    expect(within(row).getByText('2 requests from an AI agent')).toBeInTheDocument();
    const declared = (screen.getByText('shop.example.com/api/v2/orders/{id}').closest('li') as HTMLElement);
    expect(within(declared).queryByRole('button')).toBeNull();

    fireEvent.click(within(row).getByRole('button', { name: 'It is ours: declare it' }));
    await waitFor(() =>
      expect(declareApi).toHaveBeenCalledWith({ host: 'shop.example.com', path_template: '/api/v1/orders/{id}' }),
    );
    await waitFor(() => expect(shadowApis).toHaveBeenCalledTimes(2));
  });

  it('closes an undeclared endpoint at the edge by its literal prefix', async () => {
    shadowApis.mockResolvedValue(measured());
    placeEdgeRule.mockResolvedValue({ state: 'active' });
    render(<ShadowApisPanel />);
    fireEvent.click(await screen.findByRole('button', { name: 'Close /api/v1/orders at the edge for 24 h' }));
    await waitFor(() =>
      expect(placeEdgeRule).toHaveBeenCalledWith({
        kind: 'virtual_patch',
        host: 'shop.example.com',
        path: '/api/v1/orders',
        reason: 'Undeclared endpoint /api/v1/orders/{id}, asked for by an AI agent',
        expires_minutes: 1440,
      }),
    );
    expect(await screen.findByRole('status')).toHaveTextContent('Edge rule active.');
  });

  it('says an empty inventory makes everything undeclared', async () => {
    shadowApis.mockResolvedValue(measured([v1], 0));
    render(<ShadowApisPanel />);
    expect(await screen.findByText(/Your API inventory is empty/)).toBeInTheDocument();
  });

  it('shows not measured with its reason, never an empty list', async () => {
    shadowApis.mockResolvedValue({ ...measured([]), status: 'not_measured', reason: 'No request URLs reached the lake.', totals: null });
    render(<ShadowApisPanel />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Not measured: No request URLs reached the lake.');
    expect(screen.queryByText(/undeclared ·/)).toBeNull();
  });

  it('imports an OpenAPI document and refuses text that is not JSON before sending it', async () => {
    shadowApis.mockResolvedValue(measured());
    importOpenApi.mockResolvedValue({ endpoints: 3, added: 2, already_present: 1, hosts: ['shop.example.com'] });
    render(<ShadowApisPanel />);
    const doc = await screen.findByLabelText('OpenAPI document');
    fireEvent.change(doc, { target: { value: 'openapi: 3.0.0' } });
    fireEvent.click(screen.getByRole('button', { name: 'Import paths' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('That is not JSON');
    expect(importOpenApi).not.toHaveBeenCalled();

    fireEvent.change(doc, { target: { value: '{"paths": {"/a": {}}}' } });
    fireEvent.change(screen.getByLabelText('Host for the document'), { target: { value: 'shop.example.com' } });
    fireEvent.click(screen.getByRole('button', { name: 'Import paths' }));
    await waitFor(() => expect(importOpenApi).toHaveBeenCalledWith({ paths: { '/a': {} } }, 'shop.example.com'));
    expect(await screen.findByRole('status')).toHaveTextContent('2 added, 1 already declared, on shop.example.com.');
  });
});
