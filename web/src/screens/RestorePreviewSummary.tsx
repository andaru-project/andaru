import { Alert, List, Stack, Table, Text } from '@mantine/core';
import { backupStores, restoreBlockers } from '../backup';
import { t } from '../i18n';
import type { BackupStore, RestorePreviewResponse } from '../types';

// RestorePreviewSummary is what a restore would change in each store, and what it finds or what blocks it: an
// archive's restore and a restore from the settings repository show it alike.
export function RestorePreviewSummary({ preview, stores }: { preview: RestorePreviewResponse; stores: BackupStore[] }) {
  const blockers = restoreBlockers(preview);
  return (
    <Stack gap="sm">
      <Table withTableBorder verticalSpacing="xs" className="data-table" aria-label={t('backups.preview.label')}>
        <Table.Thead>
          <Table.Tr>
            <Table.Th scope="col">{t('backups.preview.store')}</Table.Th>
            <Table.Th scope="col">{t('backups.preview.created')}</Table.Th>
            <Table.Th scope="col">{t('backups.preview.updated')}</Table.Th>
            <Table.Th scope="col">{t('backups.preview.deleted')}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {stores.map((store) => {
            const counts = preview[backupStores[store].changes];
            if (!counts) return null; // the restore leaves it alone
            return (
              <Table.Tr key={store}>
                <Table.Td data-label={t('backups.preview.store')}>{backupStores[store].label}</Table.Td>
                <Table.Td data-label={t('backups.preview.created')} className="tabular">{counts.created}</Table.Td>
                <Table.Td data-label={t('backups.preview.updated')} className="tabular">{counts.updated}</Table.Td>
                <Table.Td data-label={t('backups.preview.deleted')} className="tabular">{counts.deleted}</Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>

      {preview.hardwareFindings.length > 0 && (
        <Alert color="yellow" role="status" title={t('backups.preview.hardware.title')}>
          <Stack gap={4}>
            <Text size="sm">{t('backups.preview.hardware.text')}</Text>
            <List size="sm">
              {preview.hardwareFindings.map((finding, idx) => (
                <List.Item key={`${finding.code}-${finding.path}-${idx}`}>
                  <Text span ff="monospace" inherit>{finding.path || finding.code}</Text>: {finding.message}
                </List.Item>
              ))}
            </List>
          </Stack>
        </Alert>
      )}

      {preview.unresolvedSecrets.length > 0 && (
        <Alert color="yellow" role="status" title={t('backups.preview.unresolved.title')}>
          {t('backups.preview.unresolved.text')}{' '}
          <Text span ff="monospace" inherit>{preview.unresolvedSecrets.join(', ')}</Text>.
        </Alert>
      )}

      {blockers.length > 0 && (
        <Alert color="red" role="alert" title={t('backups.preview.blocked')}>
          <List size="sm">
            {blockers.map((blocker) => <List.Item key={blocker}>{blocker}</List.Item>)}
          </List>
        </Alert>
      )}
    </Stack>
  );
}
