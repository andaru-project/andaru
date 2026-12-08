import { Alert, Button, Group, Stack, Table, Text } from '@mantine/core';
import { useState } from 'react';
import { ApiClient, reportError } from '../api';
import { engineText, t } from '../i18n';
import { short } from '../sync';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session, SyncStatus } from '../types';
import { SyncImport } from './SyncImport';
import { ActionError, EngineMessages, PasswordConfirm } from './SyncSetup';

interface SyncStatusViewProps {
  api: ApiClient;
  session: Session;
  status: SyncStatus;
  reload(): Promise<void>;
  // onRestored follows an accepted import: the settings, secrets and users changed.
  onRestored(): void;
  onSessionLost(): void;
}

// SyncStatusView is what settings sync did last: the last commit and push, the head this node took, the last pull
// and why any of them failed; Sync now; and what waits for a choice: a pending import or conflict, or a refused
// history.
export function SyncStatusView({ api, session, status, reload, onRestored, onSessionLost }: SyncStatusViewProps) {
  const timeZone = useTimeZone();
  const canConfirm = session.capabilities.includes('backups.create') && session.capabilities.includes('backups.exportSecrets');
  const [busy, setBusy] = useState<'pull' | 'history' | null>(null);
  const [error, setError] = useState<{ kind: 'pull' | 'history'; message: string; n: number } | null>(null);
  // The refused head the confirmation was opened for: a poll that brings another closes it.
  const [confirm, setConfirm] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  // The choice last made on a pending import, said once it is gone.
  const [done, setDone] = useState<{ choice: 'accepted' | 'kept'; head: string } | null>(null);
  if (done && status.held && status.held.head !== done.head) setDone(null); // another import replaces what was said of the last
  // Commits and pushes exist once sync was enabled.
  const history = status.enabled || Boolean(status.head) || Boolean(status.lastPush);
  const refused = status.refused;
  // Only a running sync confirms a history.
  const diverged = status.enabled && refused?.reason?.key === 'gitsync.diverged';
  if (confirm !== null && (!diverged || refused?.head !== confirm)) {
    setConfirm(null);
    setPassword('');
  }

  async function run(kind: 'pull' | 'history', action: () => Promise<unknown>) {
    if (busy) return;
    setBusy(kind);
    setError(null);
    try {
      await action();
    } catch (err) {
      reportError(err, onSessionLost, (message) => setError((prev) => ({ kind, message, n: (prev?.n ?? 0) + 1 })));
    } finally {
      setBusy(null);
      void reload();
    }
  }

  function acceptHistory(head: string) {
    if (!password) return setPasswordError(t('backups.sync.passwordRequired'));
    void run('history', async () => {
      await api.confirmSyncHistory(head, password).finally(() => setPassword(''));
      setConfirm(null);
    });
  }

  const errorAt = (kind: 'pull' | 'history') => (error?.kind === kind ? <ActionError key={error.n} message={error.message} /> : null);
  const pull = status.pull;
  return (
    <>
      {history && (
        <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0} aria-label={t('backups.sync.status.label')}>
          <Table.Tbody>
            <Table.Tr>
              <Table.Th scope="row">{t('backups.sync.status.commit')}</Table.Th>
              <Table.Td>
                {status.head
                  ? <><Text span ff="monospace" size="sm">{short(status.head)}</Text>{status.savedVersion && ` · ${t('backups.sync.status.version', { version: status.savedVersion })}`}{status.unpushed > 0 && ` · ${t('backups.sync.status.unpushed', { count: status.unpushed })}`}</>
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
            <Table.Tr>
              <Table.Th scope="row">{t('backups.sync.status.accepted')}</Table.Th>
              <Table.Td>
                {status.accepted
                  ? <><Text span ff="monospace" size="sm">{short(status.accepted)}</Text>{status.acceptedBy && ` · ${t('backups.sync.status.signedBy', { principal: status.acceptedBy })}`}</>
                  : t('common.none')}
              </Table.Td>
            </Table.Tr>
            <Table.Tr>
              <Table.Th scope="row">{t('backups.sync.status.pull')}</Table.Th>
              <Table.Td>
                {!pull ? t('common.none')
                  : pull.pending ? t('backups.sync.status.pulling')
                  : <>
                      {t(pull.error ? 'backups.sync.pull.failed' : pull.head ? 'backups.sync.pull.done' : 'backups.sync.pull.empty')}
                      {pull.head && <>{' · '}<Text span ff="monospace" size="sm">{short(pull.head)}</Text></>}
                      {` · ${formatTimestamp(pull.at, timeZone)}`}
                    </>}
              </Table.Td>
            </Table.Tr>
          </Table.Tbody>
        </Table>
      )}
      {status.commitError && <Alert color="red" role="alert" title={t('backups.sync.status.commitFailed')}>{engineText(status.commitError)}</Alert>}
      {status.lastPush?.error && <Alert color="red" role="alert" title={t('backups.sync.status.pushFailed')}>{engineText(status.lastPush.error)}</Alert>}
      {pull?.error && !pull.pending && <Alert color="red" role="alert" title={t('backups.sync.status.pullFailed')}>{engineText(pull.error)}</Alert>}
      {status.enabled && (
        <>
          <Group>
            <Button variant="default" loading={busy === 'pull' || Boolean(pull?.pending)} disabled={busy !== null} onClick={() => void run('pull', () => api.pullSync())}>
              {t('backups.sync.pull')}
            </Button>
          </Group>
          {errorAt('pull')}
        </>
      )}

      {refused && (
        <Alert color="red" role="status" title={t('backups.sync.refused.title', { commit: short(refused.head) })}>
          <Stack gap={4}>
            {refused.reason && <Text size="sm">{engineText(refused.reason)}</Text>}
            {refused.principal && refused.date && (
              <Text size="sm">{t('backups.sync.refused.signed', { principal: refused.principal, date: formatTimestamp(refused.date, timeZone) })}</Text>
            )}
            {refused.history && refused.history.length > 0 && (
              <EngineMessages messages={refused.history} />
            )}
            {diverged && canConfirm && (
              <Group>
                <Button size="xs" color="red" variant="light" disabled={busy !== null} onClick={() => { setError(null); setPasswordError(''); setConfirm(refused.head); }}>
                  {t('backups.sync.refused.accept')}
                </Button>
              </Group>
            )}
          </Stack>
        </Alert>
      )}
      {refused && (
        <PasswordConfirm
          opened={confirm === refused.head}
          title={t('backups.sync.refused.confirmTitle')}
          text={t('backups.sync.refused.confirmText', { commit: short(refused.head) })}
          submit={t('backups.sync.refused.accept')}
          locked={busy !== null}
          loading={busy === 'history'}
          password={password}
          onPassword={(value) => { setPassword(value); setPasswordError(''); }}
          error={passwordError || undefined}
          actionError={errorAt('history')}
          onSubmit={() => acceptHistory(refused.head)}
          onClose={() => { setConfirm(null); setPassword(''); }}
        />
      )}

      {done && !status.held && <Alert color="green" role="status">{t(done.choice === 'accepted' ? 'backups.sync.import.accepted' : 'backups.sync.import.kept')}</Alert>}
      {status.held && status.enabled && (
        <SyncImport
          api={api}
          session={session}
          held={status.held}
          reload={reload}
          onDone={(choice) => { setDone({ choice, head: status.held!.head }); if (choice === 'accepted') onRestored(); }}
          onSessionLost={onSessionLost}
        />
      )}
    </>
  );
}
