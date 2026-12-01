import { Alert, Button, Group, Modal, PasswordInput, Stack, Text } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { apiErrorMessage } from '../api';
import { t } from '../i18n';
import type { User } from '../types';

interface PasswordDialogProps {
  user: User;
  selfAccountId: string;
  onClose(): void;
  onSessionLost(): void;
  onSave(currentPassword: string, newPassword: string): Promise<void>;
}

export function PasswordDialog({ user, selfAccountId, onClose, onSessionLost, onSave }: PasswordDialogProps) {
  const consoleOnly = user.roleIds.includes('administrator') && user.id !== selfAccountId;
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
      await onSave(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmation('');
      onClose();
    } catch (requestError) {
      if (requestError instanceof Error && 'status' in requestError && requestError.status === 401) onSessionLost();
      else setError(apiErrorMessage(requestError));
    } finally {
      setCurrentPassword('');
      setNewPassword('');
      setConfirmation('');
      setBusy(false);
    }
  }

  return (
    <Modal opened onClose={onClose} title={t('users.password.title', { login: user.login })} centered>
      <form onSubmit={submit}>
        <Stack>
          <Text size="sm">{t('users.password.rules')}</Text>
          {consoleOnly && <Alert color="yellow" role="status">{t('users.password.consoleOnly')}</Alert>}
          {error && <Alert color="red" role="alert">{error}</Alert>}
          <PasswordInput autoComplete="current-password" disabled={consoleOnly} label={t('users.password.current')} maxLength={512} required={!consoleOnly} value={currentPassword} onChange={(event) => setCurrentPassword(event.currentTarget.value)} />
          <PasswordInput autoComplete="new-password" disabled={consoleOnly} label={t('users.password.new')} maxLength={512} required={!consoleOnly} value={newPassword} onChange={(event) => setNewPassword(event.currentTarget.value)} />
          <PasswordInput autoComplete="new-password" disabled={consoleOnly} error={error || undefined} label={t('users.password.confirm')} maxLength={512} required={!consoleOnly} value={confirmation} onChange={(event) => setConfirmation(event.currentTarget.value)} />
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button disabled={consoleOnly} loading={busy} type="submit">{t('users.password.submit')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
