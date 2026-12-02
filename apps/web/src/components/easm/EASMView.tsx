'use client';

import { useState } from 'react';
import { clsx } from 'clsx';
import { VirtualDataTable, type VirtualColumn } from '@aisoc/ui';
import { EmptyState, EmptyStateIcons } from '@/components/ui/EmptyState';
import { canUseDemoData } from '@/lib/demoFallback';

type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';
type AssetType = 'domain' | 'ip' | 'cert' | 'subdomain' | 'service';

interface Asset {
  id: string;
  asset: string;
  type: AssetType;
  status: 'healthy' | 'warning' | 'critical';
  risk: RiskLevel;
  lastSeen: string;
}

interface Certificate {
  id: string;
  domain: string;
  issuer: string;
  expiryDate: string;
  daysRemaining: number;
  status: 'valid' | 'expiring' | 'expired';
}

const RISK_CONFIG: Record<RiskLevel, { label: string; className: string }> = {
  critical: { label: 'Critical', className: 'text-red-400 bg-red-500/10 border-red-500/20' },
  high: { label: 'High', className: 'text-orange-400 bg-orange-500/10 border-orange-500/20' },
  medium: { label: 'Medium', className: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
  low: { label: 'Low', className: 'text-blue-400 bg-blue-500/10 border-blue-500/20' },
  info: { label: 'Info', className: 'text-gray-400 bg-gray-500/10 border-gray-500/20' },
};

const STATUS_COLOR: Record<Asset['status'], string> = {
  healthy: 'text-green-400 bg-green-500/10 border-green-500/20',
  warning: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
  critical: 'text-red-400 bg-red-500/10 border-red-500/20',
};

const CERT_STATUS_COLOR: Record<Certificate['status'], string> = {
  valid: 'text-green-400 bg-green-500/10 border-green-500/20',
  expiring: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
  expired: 'text-red-400 bg-red-500/10 border-red-500/20',
};

const TYPE_LABELS: Record<AssetType, string> = {
  domain: 'Domain',
  ip: 'IP Address',
  cert: 'Certificate',
  subdomain: 'Subdomain',
  service: 'Service',
};

const MOCK_ASSETS: Asset[] = [
  { id: 'a1', asset: 'corp.example.com', type: 'domain', status: 'healthy', risk: 'low', lastSeen: '2 min ago' },
  { id: 'a2', asset: 'api.corp.example.com', type: 'subdomain', status: 'warning', risk: 'medium', lastSeen: '5 min ago' },
  { id: 'a3', asset: '203.0.113.42', type: 'ip', status: 'critical', risk: 'critical', lastSeen: '1 min ago' },
  { id: 'a4', asset: 'staging.example.com', type: 'subdomain', status: 'warning', risk: 'high', lastSeen: '12 min ago' },
  { id: 'a5', asset: 'mail.corp.example.com', type: 'service', status: 'healthy', risk: 'low', lastSeen: '3 min ago' },
  { id: 'a6', asset: '198.51.100.17', type: 'ip', status: 'healthy', risk: 'info', lastSeen: '8 min ago' },
  { id: 'a7', asset: 'dev.internal.example.com', type: 'subdomain', status: 'critical', risk: 'high', lastSeen: '1 min ago' },
  { id: 'a8', asset: 'vpn.corp.example.com', type: 'service', status: 'healthy', risk: 'medium', lastSeen: '4 min ago' },
  { id: 'a9', asset: 'cdn.example.com', type: 'domain', status: 'healthy', risk: 'low', lastSeen: '6 min ago' },
  { id: 'a10', asset: '192.0.2.88', type: 'ip', status: 'warning', risk: 'medium', lastSeen: '15 min ago' },
];

const MOCK_CERTIFICATES: Certificate[] = [
  { id: 'c1', domain: 'corp.example.com', issuer: "Let's Encrypt", expiryDate: '2026-08-14', daysRemaining: 99, status: 'valid' },
  { id: 'c2', domain: 'api.corp.example.com', issuer: 'DigiCert', expiryDate: '2026-05-21', daysRemaining: 14, status: 'expiring' },
  { id: 'c3', domain: 'staging.example.com', issuer: "Let's Encrypt", expiryDate: '2026-05-03', daysRemaining: -4, status: 'expired' },
  { id: 'c4', domain: 'mail.corp.example.com', issuer: 'Sectigo', expiryDate: '2027-01-10', daysRemaining: 248, status: 'valid' },
  { id: 'c5', domain: 'vpn.corp.example.com', issuer: 'DigiCert', expiryDate: '2026-06-01', daysRemaining: 25, status: 'expiring' },
  { id: 'c6', domain: 'dev.internal.example.com', issuer: 'Self-Signed', expiryDate: '2026-05-09', daysRemaining: 2, status: 'expiring' },
];

const SUMMARY = {
  totalAssets: MOCK_ASSETS.length,
  exposedServices: MOCK_ASSETS.filter((a) => a.status === 'critical' || a.status === 'warning').length,
  certIssues: MOCK_CERTIFICATES.filter((c) => c.status !== 'valid').length,
  riskScore: 72,
};

// Column contracts for the shared virtualized grid (UI program Phase 2).
const RISK_ORDER: Record<RiskLevel, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

const ASSET_COLUMNS: VirtualColumn<Asset>[] = [
  {
    key: 'asset',
    header: 'Asset',
    sortValue: (a) => a.asset,
    accessor: (a) => <span className="font-mono text-xs text-gray-200">{a.asset}</span>,
  },
  {
    key: 'type',
    header: 'Type',
    width: '130px',
    sortValue: (a) => a.type,
    accessor: (a) => <span className="text-xs text-gray-400">{TYPE_LABELS[a.type]}</span>,
  },
  {
    key: 'status',
    header: 'Status',
    width: '120px',
    sortValue: (a) => a.status,
    accessor: (a) => (
      <span className={clsx('rounded border px-2 py-0.5 text-xs font-medium', STATUS_COLOR[a.status])}>
        {a.status.charAt(0).toUpperCase() + a.status.slice(1)}
      </span>
    ),
  },
  {
    key: 'risk',
    header: 'Risk',
    width: '110px',
    sortValue: (a) => RISK_ORDER[a.risk],
    accessor: (a) => (
      <span className={clsx('rounded border px-2 py-0.5 text-xs font-medium', RISK_CONFIG[a.risk].className)}>
        {RISK_CONFIG[a.risk].label}
      </span>
    ),
  },
  {
    key: 'lastSeen',
    header: 'Last Seen',
    width: '120px',
    accessor: (a) => <span className="text-xs text-gray-500">{a.lastSeen}</span>,
  },
];

const CERT_COLUMNS: VirtualColumn<Certificate>[] = [
  {
    key: 'domain',
    header: 'Domain',
    sortValue: (c) => c.domain,
    accessor: (c) => <span className="font-mono text-xs text-gray-200">{c.domain}</span>,
  },
  {
    key: 'issuer',
    header: 'Issuer',
    width: '150px',
    sortValue: (c) => c.issuer,
    accessor: (c) => <span className="text-xs text-gray-400">{c.issuer}</span>,
  },
  {
    key: 'expiry',
    header: 'Expiry Date',
    width: '130px',
    sortValue: (c) => c.expiryDate,
    accessor: (c) => <span className="text-xs text-gray-400">{c.expiryDate}</span>,
  },
  {
    key: 'remaining',
    header: 'Days Remaining',
    width: '150px',
    sortValue: (c) => c.daysRemaining,
    accessor: (c) => (
      <span
        className={clsx(
          'text-xs font-medium',
          c.daysRemaining <= 0 ? 'text-red-400' : c.daysRemaining <= 30 ? 'text-amber-400' : 'text-green-400',
        )}
      >
        {c.daysRemaining <= 0 ? `${Math.abs(c.daysRemaining)}d overdue` : `${c.daysRemaining}d`}
      </span>
    ),
  },
  {
    key: 'status',
    header: 'Status',
    width: '110px',
    sortValue: (c) => c.status,
    accessor: (c) => (
      <span className={clsx('rounded border px-2 py-0.5 text-xs font-medium', CERT_STATUS_COLOR[c.status])}>
        {c.status.charAt(0).toUpperCase() + c.status.slice(1)}
      </span>
    ),
  },
];


/**
 * Honest state for a surface that has no backend yet.
 *
 * This view rendered fabricated domain data unconditionally and made no API
 * call, so there was no request to fail — the fiction was the only thing it
 * ever showed. Presenting it as tenant state is worse than showing nothing,
 * because an operator cannot tell it apart from a real inventory.
 */
function NotYetWired({ title, description }: { title: string; description: string }) {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-gray-100">{title}</h1>
      </div>
      <div className="rounded-lg border border-gray-800 bg-gray-950/40 p-8 text-center">
        <p className="text-sm font-medium text-gray-300">Not available yet</p>
        <p className="mx-auto mt-2 max-w-lg text-sm text-gray-500">{description}</p>
      </div>
    </div>
  );
}

export function EASMView() {
  const [assetFilter, setAssetFilter] = useState<Asset['status'] | 'all'>('all');

  // No discovery backend exists for this surface yet, so everything below is
  // seeded sample data. It stays in the hosted demo and is withheld elsewhere
  // rather than being presented as a real external attack surface — an
  // operator reading "riskScore 72" over invented assets would draw
  // conclusions about exposure they do not have.
  if (!canUseDemoData()) {
    return (
      <NotYetWired
        title="External Attack Surface Management"
        description="External asset discovery is not wired to a live scanner in this build, so there is nothing to show for your tenant."
      />
    );
  }

  const filteredAssets = assetFilter === 'all'
    ? MOCK_ASSETS
    : MOCK_ASSETS.filter((a) => a.status === assetFilter);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-xl font-semibold text-gray-100">External Attack Surface Management</h1>
        <p className="text-sm text-gray-500 mt-0.5">Monitor external assets, exposed services, and certificate health</p>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-4 gap-3">
        {[
          { label: 'Total Assets', value: SUMMARY.totalAssets, color: 'text-blue-400' },
          { label: 'Exposed Services', value: SUMMARY.exposedServices, color: 'text-amber-400' },
          { label: 'Certificate Issues', value: SUMMARY.certIssues, color: 'text-red-400' },
          { label: 'Risk Score', value: `${SUMMARY.riskScore}/100`, color: SUMMARY.riskScore >= 70 ? 'text-amber-400' : 'text-green-400' },
        ].map((card) => (
          <div key={card.label} className="bg-gray-900/60 border border-gray-800/60 rounded-xl p-4">
            <p className={clsx('text-2xl font-bold', card.color)}>{card.value}</p>
            <p className="text-xs text-gray-500 mt-0.5">{card.label}</p>
          </div>
        ))}
      </div>

      {/* Asset Discovery Table */}
      <div className="bg-gray-900/60 border border-gray-800/60 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-gray-800/60 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-gray-200">Asset Discovery</h2>
            <p className="text-xs text-gray-500 mt-0.5">{filteredAssets.length} assets found</p>
          </div>
          <div className="flex gap-2">
            {(['all', 'healthy', 'warning', 'critical'] as const).map((f) => (
              <button
                key={f}
                onClick={() => setAssetFilter(f)}
                className={clsx(
                  'text-xs px-3 py-1 rounded-lg border transition-colors',
                  assetFilter === f
                    ? 'bg-blue-600/15 text-blue-300 border-blue-600/30'
                    : 'text-gray-400 border-gray-800 hover:border-gray-700'
                )}
              >
                {f === 'all' ? 'All' : f.charAt(0).toUpperCase() + f.slice(1)}
              </button>
            ))}
          </div>
        </div>
        {/* UI program Phase 2: the shared virtualized grid replaces the
            hand-rolled table — sortable where a value is comparable,
            keyboard-walkable, density-tokened. */}
        {filteredAssets.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={EmptyStateIcons.shield}
              title="No assets match this filter"
              description="Try selecting a different status filter or view all assets."
              action={
                <button
                  type="button"
                  onClick={() => setAssetFilter('all')}
                  className="rounded-lg bg-gray-800 px-4 py-2 text-sm text-gray-200 hover:bg-gray-700 transition-colors"
                >
                  Show all assets
                </button>
              }
            />
          </div>
        ) : (
          <VirtualDataTable<Asset>
            ariaLabel="External assets"
            columns={ASSET_COLUMNS}
            data={filteredAssets}
            rowKey={(asset) => asset.id}
            height={Math.min(480, Math.max(filteredAssets.length, 3) * 44 + 8)}
            className="[&>div]:rounded-none [&>div]:border-0"
          />
        )}
      </div>

      {/* Certificate Monitor */}
      <div className="bg-gray-900/60 border border-gray-800/60 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-gray-800/60">
          <h2 className="text-sm font-semibold text-gray-200">Certificate Monitor</h2>
          <p className="text-xs text-gray-500 mt-0.5">Track TLS certificate health and expiry dates</p>
        </div>
        <VirtualDataTable<Certificate>
          ariaLabel="TLS certificates"
          columns={CERT_COLUMNS}
          data={MOCK_CERTIFICATES}
          rowKey={(cert) => cert.id}
          height={Math.min(360, Math.max(MOCK_CERTIFICATES.length, 3) * 44 + 8)}
          className="[&>div]:rounded-none [&>div]:border-0"
        />
      </div>
    </div>
  );
}
