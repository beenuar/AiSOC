import { CloudContainmentView } from '@/components/response/CloudContainmentView';

export const metadata = {
  title: 'Cloud Containment',
  description: 'The same response verbs on AWS, Azure and GCP.',
};

export default function CloudContainmentPage() {
  return <CloudContainmentView />;
}
