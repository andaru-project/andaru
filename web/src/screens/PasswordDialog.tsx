import { Alert, Button, Group, Modal, PasswordInput, Stack, Text } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { ApiError, changeLost, type ApiClient } from '../api';
import { t } from '../i18n';
import { newPasswordRefusal, passwordChangeFailed } from '../password';
import { useProviderAccount } from '../providerAccount';
import type { User } from '../types';
import { LocalAccountNeeded } from './LocalAccountNeeded';

interface PasswordDialogProps {
  api: ApiClient;
  user: User;
  selfAccountId: string;
  onClose(): void;
  onSessionLost(): void;
  onSave(currentPassword: string, newPassword: string): Promise<void>;
}

export function PasswordDialog({ api, user, selfAccountId, onClose, onSessionLost, onSave }: PasswordDialogProps) {
  const own = user.id === selfAccountId;
  const consoleOnly = user.roleIds.includes('administrator') && !own;
  // Nobody but the root console changes a consoleOnly password, whichever account is signed in.
  const localNeeded = useProviderAccount() && !consoleOnly;
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  // error is the engine's refusal; fieldError the form's own, on the field it is about.
  const [error, setError] = useState('');
  // lost says that the answer was lost: the password may have been changed.
  const [lost, setLost] = useState(false);
  const [fieldError, setFieldError] = useState<{ field: 'new' | 'confirm'; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const currentRef = useRef<HTMLInputElement>(null);
  const newRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLInputElement>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    const refused = newPasswordRefusal(newPassword, confirmation);
    setFieldError(refused);
    if (refused) {
      (refused.field === 'confirm' ? confirmRef : newRef).current?.focus();
      return;
    }
    setBusy(true);
    try {
      await onSave(currentPassword, newPassword);
      onClose();
    } catch (requestError) {
      setLost(changeLost(requestError));
      if (changeLost(requestError)) setError(t(own ? 'users.password.lost.own.text' : 'users.password.lost.text'));
      else await passwordChangeFailed(api, requestError, setError, onSessionLost);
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
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={t('users.password.title', { login: user.login })}
      centered
      closeOnEscape={!busy}
      closeOnClickOutside={!busy}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form onSubmit={submit}>
        <Stack>
          {localNeeded ? <LocalAccountNeeded /> : (
            <>
              <Text size="sm">{t('users.password.rules')}</Text>
              {consoleOnly && <Alert color="yellow" role="status">{t('users.password.consoleOnly')}</Alert>}
              {error && <Alert color={lost ? 'yellow' : 'red'} role="alert" title={lost && t(own ? 'users.password.lost.own' : 'users.password.lost')}>{error}</Alert>}
              <PasswordInput ref={currentRef} autoComplete="current-password" disabled={consoleOnly} label={t('users.password.current')} maxLength={512} required={!consoleOnly} value={currentPassword} onChange={(event) => setCurrentPassword(event.currentTarget.value)} />
              <PasswordInput ref={newRef} autoComplete="new-password" disabled={consoleOnly} label={t('users.password.new')} maxLength={512} required={!consoleOnly} error={fieldError?.field === 'new' ? fieldError.message : undefined}
                value={newPassword} onChange={(event) => { setNewPassword(event.currentTarget.value); setFieldError(null); }} />
              <PasswordInput ref={confirmRef} autoComplete="new-password" disabled={consoleOnly} label={t('users.password.confirm')} maxLength={512} required={!consoleOnly} error={fieldError?.field === 'confirm' ? fieldError.message : undefined}
                value={confirmation} onChange={(event) => { setConfirmation(event.currentTarget.value); setFieldError(null); }} />
            </>
          )}
          <Group justify="flex-end">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button disabled={consoleOnly || localNeeded} loading={busy} type="submit">{t('users.password.submit')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
