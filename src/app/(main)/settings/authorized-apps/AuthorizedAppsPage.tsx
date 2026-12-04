'use client';
import { Column } from '@umami/react-zen';
import { PageBody } from '@/components/common/PageBody';
import { PageHeader } from '@/components/common/PageHeader';
import { Panel } from '@/components/common/Panel';
import { useConfig, useMessages } from '@/components/hooks';
import { AuthorizedAppsTable } from './AuthorizedAppsTable';

export function AuthorizedAppsPage() {
  const { t, labels } = useMessages();
  const { mcpOAuthEnabled } = useConfig();

  if (!mcpOAuthEnabled) {
    return null;
  }

  return (
    <PageBody>
      <Column gap="6">
        <PageHeader title={t(labels.authorizedApps)} />
        <Panel>
          <AuthorizedAppsTable />
        </Panel>
      </Column>
    </PageBody>
  );
}
