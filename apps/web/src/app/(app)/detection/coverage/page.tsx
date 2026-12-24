import { CoverageView } from '@/components/detections/CoverageView';
import { ExecutableGapPanel } from '@/components/detections/ExecutableGapPanel';

export const metadata = {
  title: 'MITRE ATT&CK Coverage',
  description:
    "MITRE ATT&CK coverage matrix derived from AiSOC's shipped detections, broken down by tier (native, imported, community).",
};

export default function CoveragePage() {
  return (
    <div className="space-y-6">
      <CoverageView />
      <ExecutableGapPanel />
    </div>
  );
}
