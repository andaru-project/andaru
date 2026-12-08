import { Alert, Table, Text } from '@mantine/core';
import { engineText, t } from '../i18n';
import { short } from '../sync';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { SyncStatus } from '../types';

// SyncStatusView is what settings sync did last: the last commit and push, and why they failed.
export function SyncStatusView({ status }: { status: SyncStatus }) {
  const timeZone = useTimeZone();
  // Commits and pushes exist once sync was enabled.
  const history = status.enabled || Boolean(status.head) || Boolean(status.lastPush);
  return (
    <>
      {history && (
        <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0} aria-label={t('backups.sync.status.label')}>
          <Table.Tbody>
            <Table.Tr>
              <Table.Th scope="row">{t('backups.sync.status.commit')}</Table.Th>
              <Table.Td>
                {status.head
                  ? <><Text span ff="monospace" size="sm">{short(status.head)}</Text>{status.savedVersion && ` · ${t('backups.sync.status.version', { version: status.savedVersion })}`}</>
                  : t('common.none')}
              </Table.Td>
            </Table.Tr>
            <Table.Tr>
              <Table.Th scope="row">{t('backups.sync.status.push')}</Table.Th>
              <Table.Td>
                {status.lastPush
                  ? <>{t(`backups.sync.push.${status.lastPush.state}`)} · <Text span ff="monospace" size="sm">{short(status.lastPush.commit)}</Text> · {formatTimestamp(status.lastPush.at, timeZone)}</>
                  : t('common.none')}
              </Table.Td>
            </Table.Tr>
          </Table.Tbody>
        </Table>
      )}
      {status.commitError && <Alert color="red" role="alert" title={t('backups.sync.status.commitFailed')}>{engineText(status.commitError)}</Alert>}
      {status.lastPush?.error && <Alert color="red" role="alert" title={t('backups.sync.status.pushFailed')}>{engineText(status.lastPush.error)}</Alert>}
    </>
  );
}
