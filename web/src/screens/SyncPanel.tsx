import { Badge, Group, Paper, Stack, Text, Title } from '@mantine/core';
import { useCallback } from 'react';
import { ApiClient } from '../api';
import { t } from '../i18n';
import type { Session } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';
import { SyncNetplane } from './SyncNetplane';
import { SyncSetup } from './SyncSetup';
import { SyncStatusView } from './SyncStatusView';

interface SyncPanelProps {
  api: ApiClient;
  session: Session;
  // onRestored follows a restore from the repository: the settings, secrets and users changed.
  onRestored(): void;
  onSessionLost(): void;
}

// SyncPanel is settings sync: what it did last, and its setup.
export function SyncPanel({ api, session, onRestored, onSessionLost }: SyncPanelProps) {
  const load = useCallback(() => api.syncStatus(), [api]);
  const resource = useResource(load, onSessionLost);
  // A pending probe, fetch or pull is followed closely until its answer comes, however late; Probe again stays usable meanwhile.
  const { refresh, reload } = resource;
  useVisiblePoll(refresh, 2_000, Boolean(resource.data?.probe?.pending || resource.data?.fetch?.pending || resource.data?.pull?.pending));
  // Enabled, the last commit and push change on their own.
  useVisiblePoll(refresh, 15_000, Boolean(resource.data?.enabled));
  return (
    <Paper withBorder p="lg">
      <Loaded resource={resource} what={t('backups.sync.what')}>
        {(status) => (
          <Stack gap="sm">
            <Group gap="xs">
              <Title order={3} size="h4">{t('backups.sync.title')}</Title>
              <Badge variant="light" color={status.enabled ? 'green' : 'gray'}>{status.enabled ? t('common.enabled') : t('common.disabled')}</Badge>
            </Group>
            <Text size="sm" c="dimmed">{t('backups.sync.intro')}</Text>
            <SyncStatusView api={api} session={session} status={status} reload={reload} onRestored={onRestored} onSessionLost={onSessionLost} />
            {/* A confirmation is for the repository it was opened on. */}
            {status.enabled && <SyncNetplane key={status.repositoryUrl} api={api} session={session} status={status} reload={reload} onSessionLost={onSessionLost} />}
            <SyncSetup api={api} session={session} status={status} reload={reload} onRestored={onRestored} onSessionLost={onSessionLost} />
          </Stack>
        )}
      </Loaded>
    </Paper>
  );
}
