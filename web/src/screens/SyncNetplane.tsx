import { Switch } from '@mantine/core';
import { useState } from 'react';
import { ApiClient, reportError } from '../api';
import { t } from '../i18n';
import type { Session, SyncStatus } from '../types';
import { ActionError, PasswordConfirm } from './SyncSetup';

interface SyncNetplaneProps {
  api: ApiClient;
  session: Session;
  status: SyncStatus;
  reload(): Promise<void>;
  onSessionLost(): void;
}

// SyncNetplane chooses whether the repository includes Netplane's devices. It takes the password and
// backups.exportSecrets, as a backup with them does.
export function SyncNetplane({ api, session, status, reload, onSessionLost }: SyncNetplaneProps) {
  const canChange = session.capabilities.includes('backups.create') && session.capabilities.includes('backups.exportSecrets');
  // What the confirmation was opened to choose, null while it is closed.
  const [choice, setChoice] = useState<boolean | null>(null);
  const [password, setPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; n: number } | null>(null);

  function open(include: boolean | null) {
    setChoice(include);
    setPassword('');
    setPasswordError('');
    setError(null);
  }

  async function save(include: boolean) {
    if (busy) return;
    if (!password) return setPasswordError(t('backups.sync.passwordRequired'));
    setBusy(true);
    setError(null);
    try {
      await api.includeSyncNetplane(include, password);
      open(null);
    } catch (err) {
      setPassword('');
      reportError(err, onSessionLost, (message) => setError((prev) => ({ message, n: (prev?.n ?? 0) + 1 })));
    } finally {
      setBusy(false);
      void reload();
    }
  }

  const include = choice ?? !status.netplane; // while the dialog closes, what it would choose next
  return (
    <>
      <Switch
        label={t('backups.sync.netplane.label')}
        description={t('backups.sync.netplane.description')}
        checked={status.netplane}
        disabled={!canChange || busy}
        onChange={(event) => open(event.currentTarget.checked)}
      />
      <PasswordConfirm
        opened={choice !== null}
        title={t(include ? 'backups.sync.netplane.includeTitle' : 'backups.sync.netplane.removeTitle')}
        text={t(include ? 'backups.sync.netplane.includeText' : 'backups.sync.netplane.removeText')}
        submit={t(include ? 'backups.sync.netplane.include' : 'backups.sync.netplane.remove')}
        locked={busy}
        loading={busy}
        password={password}
        onPassword={(value) => { setPassword(value); setPasswordError(''); }}
        error={passwordError || undefined}
        actionError={error && <ActionError key={error.n} message={error.message} />}
        onSubmit={() => void save(include)}
        onClose={() => open(null)}
      />
    </>
  );
}
