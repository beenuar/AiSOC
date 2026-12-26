/**
 * /settings/expected-activity (#2558).
 *
 * Who is expected to do what, to which targets, from where. Triage reads
 * these duties before the model runs; a corroborated match ranks an alert
 * lower in the review queue and never closes it.
 */
import type { Metadata } from 'next';

import { ExpectedActivitySettings } from './ExpectedActivitySettings';

export const metadata: Metadata = {
  title: 'Expected Activity | Settings | AiSOC',
};

export default function ExpectedActivitySettingsPage() {
  return <ExpectedActivitySettings />;
}
