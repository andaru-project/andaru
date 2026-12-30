import { Alert, Button, Group, List, PasswordInput, Stack, Table, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useState } from 'react';
import { ApiClient, reportError } from '../api';
import { backupStoreOrder, restoreBlockers } from '../backup';
import { engineText, t } from '../i18n';
import { useProviderAccount } from '../providerAccount';
import { short } from '../sync';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session, SyncImportPreview, SyncStatus } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { LocalAccountNeeded } from './LocalAccountNeeded';
import { RestorePreviewSummary } from './RestorePreviewSummary';
import { ActionError, EngineMessages } from './SyncSetup';

type Held = NonNullable<SyncStatus['held']>;

interface SyncImportProps {
  api: ApiClient;
  session: Session;
  held: Held;
  reload(): Promise<void>;
  // onDone follows an accept, whose settings, secrets and users were saved, or a keep.
  onDone(choice: 'accepted' | 'kept'): void;
  onSessionLost(): void;
}

// SyncImport is a pending import or conflict: the head the repository holds, what accepting it changes, and the
// choice between accepting it and keeping this node's settings over it.
export function SyncImport({ api, session, held, reload, onDone, onSessionLost }: SyncImportProps) {
  const timeZone = useTimeZone();
  const canRestore = session.capabilities.includes('backups.exportSecrets') && session.capabilities.includes('backups.restore');
  const conflict = held.kind === 'conflict';
  return (
    <Stack gap="xs">
      <Title order={4} size="h5">{t(conflict ? 'backups.sync.import.conflictTitle' : 'backups.sync.import.title')}</Title>
      <Text size="sm">{t(conflict ? 'backups.sync.import.conflictText' : 'backups.sync.import.text')}</Text>
      {held.principal && held.date && (
        <Text size="sm">{t('backups.sync.import.head', { commit: short(held.head), principal: held.principal, date: formatTimestamp(held.date, timeZone) })}</Text>
      )}
      {held.history && held.history.length > 0 && (
        <Alert color="yellow" role="status" title={t('backups.sync.restore.history', { count: held.history.length })}>
          <EngineMessages messages={held.history} />
        </Alert>
      )}
      {canRestore
        // A review is for one head and kind: the engine computes it on each request.
        ? <ImportReview key={`${held.head}/${held.kind ?? ''}`} api={api} held={held} reload={reload} onDone={onDone} onSessionLost={onSessionLost} />
        : <Text size="sm" c="dimmed">{t('backups.sync.import.needsPermission')}</Text>}
    </Stack>
  );
}

const accountFields: Record<string, 'backups.sync.import.account.external' | 'backups.sync.import.account.password' | 'backups.sync.import.account.roles'> = {
  external: 'backups.sync.import.account.external',
  password: 'backups.sync.import.account.password',
  roleIds: 'backups.sync.import.account.roles',
};

// reviews says preview is of the head and kind shown: a save in between can turn an import into a conflict.
function reviews(preview: SyncImportPreview, held: Held) {
  return preview.head === held.head && (held.kind === undefined || preview.kind === held.kind);
}

function ImportReview({ api, held, reload, onDone, onSessionLost }: Omit<SyncImportProps, 'session'>) {
  const providerAccount = useProviderAccount();
  const load = useCallback(() => api.syncImportPreview(), [api]);
  const resource = useResource(load, onSessionLost);
  const [password, setPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [busy, setBusy] = useState<'accept' | 'keep' | null>(null);
  const [error, setError] = useState<{ message: string; n: number } | null>(null);
  // An accept being saved, maybe by this page before a reload: Accept resumes it with its operation ID.
  const reservation = held.reservation;

  async function run(kind: 'accept' | 'keep', action: () => Promise<unknown>) {
    if (busy) return;
    if (!password) return setPasswordError(t('backups.sync.passwordRequired'));
    setBusy(kind);
    setError(null);
    try {
      await action();
      onDone(kind === 'accept' ? 'accepted' : 'kept');
    } catch (err) {
      reportError(err, onSessionLost, (message) => setError((prev) => ({ message, n: (prev?.n ?? 0) + 1 })));
      void resource.reload();
    } finally {
      setPassword('');
      setBusy(null);
      void reload();
    }
  }

  function accept(preview: SyncImportPreview | undefined) {
    const expected = reservation
      ? { operationId: reservation.operationId, expectedSavedVersion: reservation.expectedSavedVersion, expectedIdentityRevision: reservation.expectedIdentityRevision }
      : preview && { operationId: crypto.randomUUID(), expectedSavedVersion: preview.expectedSavedVersion, expectedIdentityRevision: preview.expectedIdentityRevision };
    if (!expected) return;
    void run('accept', () => api.acceptSyncImport({ ...expected, password, expectedHead: held.head }));
  }

  // A preview of another head than the one shown, as a pull moved it in between, is not this review's: the status
  // is read again, and the review starts over for the new head.
  const stale = resource.data !== undefined && !reviews(resource.data, held);
  useEffect(() => {
    if (stale) void reload();
  }, [stale, reload]);
  const preview = stale ? undefined : resource.data;
  const acceptable = Boolean(reservation) || Boolean(preview && preview.errors.length === 0 && restoreBlockers(preview).length === 0);
  const locked = busy !== null;
  return (
    <Stack gap="xs">
      <Loaded resource={resource} what={t('backups.sync.import.what')}>
        {(p) => (reviews(p, held) ? <ImportPreview preview={p} /> : null)}
      </Loaded>
      {resource.error && (
        <Group>
          <Button size="xs" variant="default" disabled={resource.loading} onClick={() => void resource.reload()}>{t('backups.sync.import.reviewAgain')}</Button>
        </Group>
      )}
      {reservation && <Alert color="blue" role="status">{t('backups.sync.import.reserved')}</Alert>}
      {/* Keep needs no review: a conflict whose preview fails must still be resolvable. */}
      {providerAccount ? <LocalAccountNeeded /> : (
        <form onSubmit={(event) => { event.preventDefault(); accept(preview); }} noValidate>
          <Stack gap="xs">
            <PasswordInput
              label={t('backups.sync.password.label')}
              description={t('backups.sync.import.passwordDescription')}
              autoComplete="current-password"
              disabled={locked}
              error={passwordError || undefined}
              value={password}
              onChange={(event) => { setPassword(event.currentTarget.value); setPasswordError(''); }}
            />
            <Group>
              <Button type="submit" loading={busy === 'accept'} disabled={locked || !acceptable}>
                {t(reservation ? 'backups.sync.import.resume' : 'backups.sync.import.accept')}
              </Button>
              <Button variant="default" loading={busy === 'keep'} disabled={locked || Boolean(reservation)} onClick={() => void run('keep', () => api.keepSyncSettings(password, held.head))}>
                {t('backups.sync.import.keep')}
              </Button>
            </Group>
            <Text size="xs" c="dimmed">{t('backups.sync.import.keepText')}</Text>
            {error && <ActionError key={error.n} message={error.message} />}
          </Stack>
        </form>
      )}
    </Stack>
  );
}

// ImportPreview is what accepting the import changes: why it cannot be accepted, the counts, each object with its
// changed fields, the accounts whose password, roles or way to sign in change, and this node's own parts the join drops or keeps.
function ImportPreview({ preview }: { preview: SyncImportPreview }) {
  const accounts = preview.accounts
    .map((a) => ({ ...a, labels: a.fields.filter((f) => f in accountFields).map((f) => t(accountFields[f])) }))
    .filter((a) => a.labels.length > 0);
  const join = preview.join;
  const joined = join.dropped.length > 0 || join.moved.length > 0 || join.kept.length > 0 || join.upgraded;
  return (
    <Stack gap="xs">
      {preview.errors.length > 0 && (
        <Alert color="red" role="alert" title={t('backups.sync.import.errorsTitle')}>
          <Stack gap={4}>
            <List size="sm">{preview.errors.map((e, i) => <List.Item key={i}>{engineText(e)}</List.Item>)}</List>
            <Text size="sm">{t('backups.sync.import.errorsText')}</Text>
          </Stack>
        </Alert>
      )}
      {preview.errors.length === 0 && <RestorePreviewSummary preview={preview} stores={backupStoreOrder} />}
      {preview.changes.length > 0 && (
        <>
          <Table withTableBorder verticalSpacing="xs" className="data-table" aria-label={t('backups.sync.import.changes.label')}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th scope="col">{t('backups.sync.import.changes.object')}</Table.Th>
                <Table.Th scope="col">{t('backups.sync.import.changes.change')}</Table.Th>
                <Table.Th scope="col">{t('backups.sync.import.changes.fields')}</Table.Th>
                <Table.Th scope="col">{t('backups.sync.import.changes.when')}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {preview.changes.map((c) => (
                <Table.Tr key={`${c.collection}/${c.id}`}>
                  <Table.Td data-label={t('backups.sync.import.changes.object')}><Text span ff="monospace" size="sm">{`${c.collection}/${c.name || c.id}`}</Text></Table.Td>
                  <Table.Td data-label={t('backups.sync.import.changes.change')}>{t(`backups.sync.import.change.${c.change}`)}</Table.Td>
                  <Table.Td data-label={t('backups.sync.import.changes.fields')}>
                    <Text span ff="monospace" size="sm">{[...c.fields, ...c.secrets.map((name) => t('backups.sync.import.changes.secret', { name })), ...(c.endpoint ? [t('backups.sync.import.changes.endpoint', { address: c.endpoint })] : [])].join(', ')}</Text>
                  </Table.Td>
                  <Table.Td data-label={t('backups.sync.import.changes.when')}>{t(c.onSave ? 'backups.sync.import.changes.onSave' : 'backups.sync.import.changes.onApply')}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
          {preview.changeCount > preview.changes.length && (
            <Text size="sm" c="dimmed">{t('backups.sync.import.changes.capped', { count: preview.changeCount, shown: preview.changes.length })}</Text>
          )}
        </>
      )}
      {accounts.length > 0 && (
        <Alert color="yellow" role="status" title={t('backups.sync.import.accountsTitle')}>
          <List size="sm">
            {accounts.map((a) => (
              <List.Item key={a.id}>
                <Text span ff="monospace" inherit>{a.login}</Text>
                {`: ${a.labels.join(', ')}`}
              </List.Item>
            ))}
          </List>
        </Alert>
      )}
      {preview.signsOut && <Alert color="yellow" role="status" title={t('backups.sync.import.signsOutTitle')}>{t('backups.sync.import.signsOut')}</Alert>}
      {joined && (
        <Alert color="blue" role="status" title={t('backups.sync.import.joinTitle')}>
          <Stack gap={4}>
            {([['dropped', join.dropped], ['moved', join.moved], ['kept', join.kept]] as const).map(([part, items]) => items.length > 0 && (
              <Text size="sm" key={part}>
                {t(`backups.sync.import.join.${part}`)}{' '}<Text span ff="monospace" inherit>{items.join(', ')}</Text>
              </Text>
            ))}
            {join.upgraded && <Text size="sm">{t('backups.sync.import.join.upgraded')}</Text>}
            <Text size="sm">{t('backups.sync.import.join.pushed')}</Text>
          </Stack>
        </Alert>
      )}
    </Stack>
  );
}
