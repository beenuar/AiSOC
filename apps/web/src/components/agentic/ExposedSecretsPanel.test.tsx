import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const exposedSecrets = vi.fn();
const containSecret = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    agenticApi: {
      exposedSecrets: (org: string) => exposedSecrets(org),
      containSecret: (body: unknown) => containSecret(body),
    },
  };
});

import { ExposedSecretsPanel } from './ExposedSecretsPanel';

const aws = {
  number: 1,
  secret_type: 'aws_access_key_id',
  secret_type_display_name: 'Amazon AWS Access Key ID',
  repository: 'acme/infra',
  html_url: 'https://github.com/acme/infra/security/secret-scanning/1',
  created_at: null,
  validity: 'active',
  publicly_leaked: true,
  push_protection_bypassed: false,
  agent_reachable: true,
  why: ['leaked in public', 'the provider still accepts it'],
  rotation: {
    vendor_id: 'aws',
    capability: 'deactivate_access_key',
    target: 'the access key id (AKIA...)',
    requires: ['user_name'],
    reversible: true,
    integration: true,
  },
};

function read() {
  render(<ExposedSecretsPanel />);
  fireEvent.change(screen.getByLabelText('GitHub organisation'), { target: { value: 'acme' } });
  fireEvent.click(screen.getByRole('button', { name: 'Read alerts' }));
}

describe('ExposedSecretsPanel', () => {
  beforeEach(() => {
    exposedSecrets.mockReset();
    containSecret.mockReset();
  });

  it('puts what an agent can reach first and takes a key away with what the vendor needs', async () => {
    exposedSecrets.mockResolvedValue({
      org: 'acme',
      read: true,
      status: 'executed',
      reason: '',
      secrets: [aws, { ...aws, number: 3, secret_type: 'mystery', secret_type_display_name: 'Mystery', agent_reachable: false, why: [], rotation: null }],
      totals: { open: 2, agent_reachable: 1, publicly_leaked: 1, active: 1, with_a_verb: 1 },
    });
    containSecret.mockResolvedValue({ status: 'pending_approval', summary: '', detail: '' });
    read();
    expect(await screen.findByText(/1 of 2 open secrets reachable by an agent/)).toBeInTheDocument();
    expect(exposedSecrets).toHaveBeenCalledWith('acme');
    expect(screen.getByText('leaked in public, the provider still accepts it')).toBeInTheDocument();
    expect(screen.getByText(/No verb here takes this kind away/)).toBeInTheDocument();

    const form = screen.getByRole('form', { name: 'Take away Amazon AWS Access Key ID 1' });
    const send = within(form).getByRole('button', { name: 'deactivate access key on aws' });
    fireEvent.change(within(form).getByLabelText('Target for alert 1'), { target: { value: 'AKIAEXAMPLE1234' } });
    expect(send).toBeDisabled();
    fireEvent.change(within(form).getByLabelText('user_name for alert 1'), { target: { value: 'deploy' } });
    fireEvent.click(send);
    await waitFor(() =>
      expect(containSecret).toHaveBeenCalledWith({
        secret_type: 'aws_access_key_id',
        target: 'AKIAEXAMPLE1234',
        params: { user_name: 'deploy' },
        reason: 'Exposed in acme/infra (secret-scanning alert 1)',
      }),
    );
    expect(await within(form).findByRole('status')).toHaveTextContent('Waiting for an analyst to approve it.');
  });

  it('says a read that did not happen is not a clean result', async () => {
    exposedSecrets.mockResolvedValue({ org: 'acme', read: false, status: 'no_integration', reason: 'GitHub credentials not configured', secrets: [], totals: null });
    read();
    expect(await screen.findByRole('alert')).toHaveTextContent('This is not a statement that nothing is exposed.');
  });

  it('warns before a revocation that cannot be undone', async () => {
    exposedSecrets.mockResolvedValue({
      org: 'acme',
      read: true,
      status: 'executed',
      reason: '',
      secrets: [{ ...aws, rotation: { ...aws.rotation, vendor_id: 'github', capability: 'revoke_token', requires: [], reversible: false } }],
      totals: { open: 1, agent_reachable: 1, publicly_leaked: 1, active: 1, with_a_verb: 1 },
    });
    read();
    expect(await screen.findByText('Cannot be undone.')).toBeInTheDocument();
  });
});
