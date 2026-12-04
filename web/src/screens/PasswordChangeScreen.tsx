import { Button, PasswordInput, Text } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { ApiClient, ApiError, apiErrorMessage } from '../api';
import { t } from '../i18n';
import type { Session } from '../types';
import { SignInCard } from './SignInCard';

interface PasswordChangeScreenProps {
  api: ApiClient;
  session: Session;
  onChanged(): void;
  onLogout(): void;
  onSessionLost(): void;
}

// The default password must be changed before anything else; the change ends the session, so the new password signs in.
export function PasswordChangeScreen({ api, session, onChanged, onLogout, onSessionLost }: PasswordChangeScreenProps) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const length = Array.from(newPassword).length;
    if (length < 8 || length > 128 || new TextEncoder().encode(newPassword).length > 512 || newPassword.includes('\0')) {
      setError(t('users.password.invalid'));
      return;
    }
    if (newPassword !== confirmation) {
      setError(t('users.password.mismatch'));
      return;
    }
    setBusy(true);
    setError('');
    try {
      const user = await api.getUser(session.account.id);
      await api.changePassword(user.id, { currentPassword, newPassword, expectedRevision: user.revision });
      onChanged();
    } catch (requestError) {
      // A refused current password answers 401 too, which ends the client's session, as in the password dialog.
      if (requestError instanceof ApiError && requestError.status === 401) onSessionLost();
      else setError(apiErrorMessage(requestError));
    } finally {
      setCurrentPassword('');
      setNewPassword('');
      setConfirmation('');
      setBusy(false);
    }
  }

  return (
    <SignInCard title={t('passwordChange.title')} description={t('passwordChange.description', { login: session.account.login })}
      error={error} busy={busy} submitLabel={t('passwordChange.submit')} onSubmit={submit}
      corner={<Button variant="subtle" size="compact-sm" disabled={busy} onClick={onLogout}>{t('frame.signOut')}</Button>}>
      <Text size="sm">{t('users.password.rules')}</Text>
      <PasswordInput autoComplete="current-password" autoFocus label={t('users.password.current')} maxLength={512} required value={currentPassword} onChange={(event) => setCurrentPassword(event.currentTarget.value)} />
      <PasswordInput autoComplete="new-password" label={t('users.password.new')} maxLength={512} required value={newPassword} onChange={(event) => setNewPassword(event.currentTarget.value)} />
      <PasswordInput autoComplete="new-password" label={t('users.password.confirm')} maxLength={512} required value={confirmation} onChange={(event) => setConfirmation(event.currentTarget.value)} />
    </SignInCard>
  );
}
