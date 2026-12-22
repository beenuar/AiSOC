import { AiThreatCoverageView } from '@/components/detections/AiThreatCoverageView';

export const metadata = {
  title: 'AI Threat Coverage',
  description: 'MITRE ATLAS and OWASP Top 10 for LLM Applications coverage by the rules AiSOC loads.',
};

export default function AiThreatCoveragePage() {
  return <AiThreatCoverageView />;
}
