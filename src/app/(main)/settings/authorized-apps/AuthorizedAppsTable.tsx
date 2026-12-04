import { useQuery } from '@tanstack/react-query';
import { DataColumn, DataTable, Text } from '@umami/react-zen';
import { oauthRequest } from '@/app/oauth/oauth-client';
import { DateDistance } from '@/components/common/DateDistance';
import { EmptyPlaceholder } from '@/components/common/EmptyPlaceholder';
import { LoadingPanel } from '@/components/common/LoadingPanel';
import { useMessages, useModified } from '@/components/hooks';
import { KeyRound } from '@/components/icons';
import { AuthorizedAppRevokeButton } from './AuthorizedAppRevokeButton';

export interface AuthorizedApp {
  id: string;
  clientName: string;
  clientUri: string | null;
  scope: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export function AuthorizedAppsTable() {
  const { t, labels, messages } = useMessages();
  const { modified } = useModified('authorized-apps');
  const { data, isLoading, error } = useQuery<AuthorizedApp[]>({
    queryKey: ['authorized-apps', { modified }],
    queryFn: async () => {
      const { ok, data } = await oauthRequest('/oauth/grants');

      if (!ok) {
        throw new Error(data?.error_description ?? 'Request failed');
      }

      return data;
    },
  });

  return (
    <LoadingPanel
      data={data}
      isLoading={isLoading}
      error={error}
      isEmpty={!data?.length}
      renderEmpty={() => (
        <EmptyPlaceholder icon={<KeyRound />} description={t(messages.noAuthorizedApps)} />
      )}
    >
      <DataTable data={data ?? []}>
        <DataColumn id="clientName" label={t(labels.name)} />
        <DataColumn id="createdAt" label={t(labels.created)}>
          {(row: AuthorizedApp) => <DateDistance date={new Date(row.createdAt)} />}
        </DataColumn>
        <DataColumn id="lastUsedAt" label={t(labels.lastUsed)}>
          {(row: AuthorizedApp) =>
            row.lastUsedAt ? (
              <DateDistance date={new Date(row.lastUsedAt)} />
            ) : (
              <Text color="muted">{t(labels.never)}</Text>
            )
          }
        </DataColumn>
        <DataColumn id="action" label=" " align="end" width="48px">
          {(row: AuthorizedApp) => (
            <AuthorizedAppRevokeButton grantId={row.id} name={row.clientName} />
          )}
        </DataColumn>
      </DataTable>
    </LoadingPanel>
  );
}
