import { ThreatInformedView } from '@/components/detections/ThreatInformedView';

export const metadata = {
  title: 'Threat-informed coverage gaps',
  description: 'ATT&CK techniques with no executable rule, ranked by the threat groups that target your sectors and countries.',
};

export default function ThreatInformedPage() {
  return <ThreatInformedView />;
}
