import { CommunityPrecisionPanel } from '@/components/detections/CommunityPrecisionPanel';
import RuleNoisePanel from '@/components/detections/RuleNoisePanel';
import RuleTuningView from '@/components/detections/RuleTuningView';

export const metadata = {
  title: 'Detection Tuning',
};

export default function DetectionTuningPage() {
  return (
    <div className="space-y-6">
      <RuleTuningView />
      <RuleNoisePanel />
      <CommunityPrecisionPanel />
    </div>
  );
}
