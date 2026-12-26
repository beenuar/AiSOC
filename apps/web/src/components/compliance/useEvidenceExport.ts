import { useState } from 'react';
import toast from 'react-hot-toast';
import { apiFetch } from '@/lib/api';

// The export has one row per evidence item. Dashboard controls and readiness
// are a separate snapshot and cannot be reconstructed from these rows.
interface EvidenceExport {
  framework: string;
  exported_at: string;
  evidence: Array<{
    control_id: string;
    control_title: string | null;
    evidence_kind: string;
    status: string;
    collected_at: string | null;
    summary: string;
  }>;
}

function writeReport(doc: Document, data: EvidenceExport) {
  const framework = data.framework === 'SOC2' ? 'SOC 2' : data.framework;
  doc.title = `${framework} Evidence Report`;
  const style = doc.createElement('style');
  style.textContent = `
    body { font: 12px Arial, sans-serif; padding: 24px; color: #111; }
    h1 { font-size: 20px; margin-bottom: 4px; }
    p { color: #555; margin: 4px 0 24px; }
    table { width: 100%; border-collapse: collapse; }
    th { background: #f0f0f0; text-align: left; white-space: nowrap; }
    td, th { padding: 6px; border: 1px solid #ddd; vertical-align: top; }
    td { overflow-wrap: anywhere; }
    td:first-child { min-width: 10ch; font-family: monospace; font-weight: bold; }
    td:nth-child(5) { min-width: 16ch; }
    td:nth-child(3), td:nth-child(4) { white-space: nowrap; }
    tr { break-inside: avoid; }
    @page { margin: 1.5cm; }
    @media print { body { font-size: 11px; padding: 0; } }
  `;
  doc.head.append(style);
  const title = doc.createElement('h1');
  title.textContent = doc.title;
  const meta = doc.createElement('p');
  meta.textContent = `Exported ${data.exported_at} · Evidence items: ${data.evidence.length}`;
  doc.body.replaceChildren(title, meta);
  if (!data.evidence.length) {
    doc.body.append('No evidence was exported for this framework.');
    return;
  }

  const table = doc.createElement('table');
  const header = table.createTHead().insertRow();
  for (const label of ['Control', 'Title', 'Type', 'Status', 'Collected', 'Evidence']) {
    const th = doc.createElement('th');
    th.textContent = label;
    header.append(th);
  }
  const body = table.createTBody();
  for (const item of data.evidence) {
    const row = body.insertRow();
    const values = [
      item.control_id,
      item.control_title,
      item.evidence_kind,
      item.status,
      item.collected_at?.replace('T', ' ').replace(/([+-]\d\d:\d\d)$/, ' $1'),
      item.summary,
    ];
    for (const value of values) {
      row.insertCell().textContent = value ?? '—';
    }
  }
  doc.body.append(table);
}

export function useEvidenceExport(framework: string, options?: RequestInit) {
  const [exporting, setExporting] = useState(false);

  async function handleExport() {
    // Open during the click so a slow response does not lose the user gesture.
    const popup = window.open('', '_blank');
    if (!popup) {
      toast.error('Allow pop-ups to print the evidence report.');
      return;
    }
    setExporting(true);
    try {
      const response = await apiFetch(`/api/v1/compliance/${framework}/export?fmt=json`, options);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data: EvidenceExport = await response.json();
      if (!data.framework || !data.exported_at || !Array.isArray(data.evidence)) {
        throw new Error('Invalid evidence export');
      }
      if (popup.closed) return;
      writeReport(popup.document, data);
      popup.focus();
      popup.print();
    } catch {
      popup.close();
      toast.error('Could not export the evidence report. Please try again.');
    } finally {
      setExporting(false);
    }
  }

  return { exporting, handleExport };
}
