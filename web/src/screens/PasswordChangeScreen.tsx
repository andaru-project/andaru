import { Button, PasswordInput, Text } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { ApiError, type ApiClient } from '../api';
import { t } from '../i18n';
import { newPasswordError, passwordChangeFailed } from '../password';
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
  // error is the engine's refusal; fieldError the form's own, on the field it is about.
  const [error, setError] = useState('');
  const [fieldError, setFieldError] = useState<{ field: 'new' | 'confirm'; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const currentRef = useRef<HTMLInputElement>(null);
  const newRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLInputElement>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    const refused = newPasswordError(newPassword, confirmation);
    if (refused) {
      // A new password fit to use is refused for its confirmation.
      const field = newPasswordError(newPassword, newPassword) ? 'new' : 'confirm';
      setFieldError({ field, message: refused });
      (field === 'confirm' ? confirmRef : newRef).current?.focus();
      return;
    }
    setFieldError(null);
    setBusy(true);
    try {
      const user = await api.getUser(session.account.id);
      await api.changePassword(user.id, { currentPassword, newPassword, expectedRevision: user.revision });
      onChanged();
    } catch (requestError) {
      await passwordChangeFailed(api, requestError, setError, onSessionLost);
      // The new password stays: a wrong current password (401) is typed again, and only it.
      if (requestError instanceof ApiError && requestError.status === 401) {
        setCurrentPassword('');
        requestAnimationFrame(() => currentRef.current?.focus());
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <SignInCard title={t('passwordChange.title')} description={t('passwordChange.description', { login: session.account.login })}
      error={error} errorTitle={t('passwordChange.failed')} busy={busy} submitLabel={t('passwordChange.submit')} onSubmit={submit}
      corner={<Button variant="subtle" size="compact-sm" disabled={busy} onClick={onLogout}>{t('frame.signOut')}</Button>}>
      <Text size="sm">{t('users.password.rules')}</Text>
      <PasswordInput ref={currentRef} autoComplete="current-password" autoFocus label={t('users.password.current')} maxLength={512} required value={currentPassword} onChange={(event) => setCurrentPassword(event.currentTarget.value)} />
      <PasswordInput ref={newRef} autoComplete="new-password" label={t('users.password.new')} maxLength={512} required error={fieldError?.field === 'new' ? fieldError.message : undefined}
        value={newPassword} onChange={(event) => { setNewPassword(event.currentTarget.value); setFieldError(null); }} />
      <PasswordInput ref={confirmRef} autoComplete="new-password" label={t('users.password.confirm')} maxLength={512} required error={fieldError?.field === 'confirm' ? fieldError.message : undefined}
        value={confirmation} onChange={(event) => { setConfirmation(event.currentTarget.value); setFieldError(null); }} />
    </SignInCard>
  );
}
