import { Button, Group, PasswordInput, Stack, Table, Text, Textarea, Title } from '@mantine/core';
import { useRef, useState } from 'react';
import { ApiClient, reportError } from '../api';
import { t } from '../i18n';
import { useProviderAccount } from '../providerAccount';
import type { SyncStatus } from '../types';
import { LocalAccountNeeded } from './LocalAccountNeeded';
import { SaveAlert } from './SaveAlert';

interface SyncSignersProps {
  api: ApiClient;
  signers: SyncStatus['allowedSigners'];
  // canEdit: replacing the list takes backups.exportSecrets, as a signer can change secrets.
  canEdit: boolean;
  onSaved(): void;
  onSessionLost(): void;
}

// SyncSigners lists the allowed signers every verification of the repository takes, and replaces them.
export function SyncSigners({ api, signers, canEdit, onSaved, onSessionLost }: SyncSignersProps) {
  const providerAccount = useProviderAccount();
  // The draft is null until Edit, and holds one line per signer.
  const [draft, setDraft] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<{ field: 'signers' | 'password'; message: string } | null>(null);
  const signersRef = useRef<HTMLTextAreaElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);

  function refuse(field: 'signers' | 'password', message: string) {
    setError(null);
    setFieldError({ field, message });
    (field === 'signers' ? signersRef : passwordRef).current?.focus();
  }

  function close() {
    setDraft(null);
    setPassword('');
    setError(null);
    setFieldError(null);
  }

  async function save() {
    const lines = (draft ?? '').split('\n').map((line) => line.trim()).filter(Boolean);
    if (lines.length === 0) return refuse('signers', t('backups.sync.restore.signersRequired'));
    if (!password) return refuse('password', t('backups.sync.passwordRequired'));
    setBusy(true);
    setError(null);
    setFieldError(null);
    try {
      await api.saveSyncSigners(lines, password);
      close();
      onSaved();
    } catch (err) {
      setPassword('');
      reportError(err, onSessionLost, setError);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Stack gap="xs">
      <Title order={4} size="h5">{t('backups.sync.signers.title')}</Title>
      <Text size="sm" c="dimmed">{t('backups.sync.signers.text')}</Text>
      {signers.length > 0 ? (
        <Table withRowBorders={false} verticalSpacing={2} horizontalSpacing="xs" aria-label={t('backups.sync.signers.title')}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t('backups.sync.signers.principal')}</Table.Th>
              <Table.Th>{t('backups.sync.signers.fingerprint')}</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {signers.map((s) => (
              <Table.Tr key={`${s.principal} ${s.key}`}>
                <Table.Td><Text size="sm" ff="monospace">{s.principal}</Text></Table.Td>
                <Table.Td><Text size="sm" ff="monospace" style={{ overflowWrap: 'anywhere' }}>{s.fingerprint}</Text></Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      ) : (
        <Text size="sm">{t('backups.sync.signers.none')}</Text>
      )}
      {canEdit && providerAccount && <LocalAccountNeeded />}
      {canEdit && !providerAccount && draft === null && (
        <Group>
          <Button variant="default" onClick={() => setDraft(signers.map((s) => `${s.principal} ${s.key}`).join('\n'))}>
            {t('backups.sync.signers.edit')}
          </Button>
        </Group>
      )}
      {canEdit && draft !== null && (
        <form onSubmit={(event) => { event.preventDefault(); void save(); }} noValidate>
          <Stack gap="xs">
            <Textarea
              classNames={{ input: 'mono-input' }}
              label={t('backups.sync.restore.signers.label')}
              description={t('backups.sync.signers.description')}
              autosize
              minRows={2}
              disabled={busy}
              ref={signersRef}
              error={fieldError?.field === 'signers' ? fieldError.message : undefined}
              value={draft}
              onChange={(event) => { setDraft(event.currentTarget.value); setFieldError(null); }}
            />
            <PasswordInput
              label={t('backups.sync.password.label')}
              description={t('backups.sync.signers.passwordDescription')}
              autoComplete="current-password"
              disabled={busy}
              ref={passwordRef}
              error={fieldError?.field === 'password' ? fieldError.message : undefined}
              value={password}
              onChange={(event) => { setPassword(event.currentTarget.value); setFieldError(null); }}
            />
            <Group>
              <Button type="submit" loading={busy}>{t('backups.sync.signers.save')}</Button>
              <Button variant="default" disabled={busy} onClick={close}>
                {t('common.cancel')}
              </Button>
            </Group>
            {error && <SaveAlert title={t('backups.sync.failed')}>{error}</SaveAlert>}
          </Stack>
        </form>
      )}
    </Stack>
  );
}
