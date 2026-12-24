import { IntelActionsPanel } from '@/components/threat-intel/IntelActionsPanel';
import { ThreatIntelView } from '@/components/threat-intel/ThreatIntelView';

export const metadata = {
  title: 'Threat Intelligence',
};

export default function ThreatIntelPage() {
  return (
    <div className="space-y-5">
      <ThreatIntelView />
      {/* What the intelligence led to: proposed resets and takedown cases. */}
      <IntelActionsPanel />
    </div>
  );
}
