import type { Metadata } from 'next';
import { AuthorizedAppsPage } from './AuthorizedAppsPage';

export default function () {
  return <AuthorizedAppsPage />;
}

export const metadata: Metadata = {
  title: 'Authorized apps',
};
