import { Alert, Button, Group, Modal, Paper, PasswordInput, Stack, Text, Title } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { ApiError, reportError, type ApiClient } from '../api';
import { t } from '../i18n';
import { newPasswordRefusal } from '../password';

interface FactoryResetPanelProps {
  api: ApiClient;
  // onStarted runs once the box is resetting: the session ends with it.
  onStarted(): void;
  onSessionLost(): void;
}

// FactoryResetPanel erases the box from the web UI. The new password for admin is asked here, twice, as the console
// asks it: the box comes back with that account only.
export function FactoryResetPanel({ api, onStarted, onSessionLost }: FactoryResetPanelProps) {
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  // error is the engine's refusal; fieldError the form's own, on the field it is about.
  const [error, setError] = useState('');
  const [fieldError, setFieldError] = useState<{ field: 'current' | 'new' | 'confirm'; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const currentRef = useRef<HTMLInputElement>(null);
  const newRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLInputElement>(null);

  function close() {
    if (busy) return;
    setOpen(false);
    setPassword('');
    setNewPassword('');
    setConfirmation('');
    setError('');
    setFieldError(null);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    const refused = password ? newPasswordRefusal(newPassword, confirmation) : { field: 'current' as const, message: t('backups.sync.passwordRequired') };
    setFieldError(refused);
    if (refused) {
      ({ current: currentRef, new: newRef, confirm: confirmRef })[refused.field].current?.focus();
      return;
    }
    setBusy(true);
    try {
      await api.factoryReset(password, newPassword);
      onStarted();
    } catch (requestError) {
      // The reset stops the web service; when that cuts the answer short, the reset most likely started.
      if (requestError instanceof ApiError && requestError.status === 0) {
        onStarted();
        return;
      }
      // A wrong password is asked again; a refused new password is changed; anything else leaves the form as it is.
      const code = requestError instanceof ApiError ? requestError.code : '';
      if (code === 'PASSWORD_INCORRECT') setPassword('');
      reportError(requestError, onSessionLost, setError);
      setBusy(false);
      const focus = code === 'PASSWORD_INCORRECT' ? currentRef : code === 'PASSWORD_POLICY' ? newRef : null;
      requestAnimationFrame(() => focus?.current?.focus());
    }
  }

  return (
    <Paper withBorder p="lg">
      <Stack gap="xs">
        <Title order={3} size="h4">{t('backups.factoryReset.title')}</Title>
        <Text size="sm" c="dimmed">{t('backups.factoryReset.intro')}</Text>
        <Group>
          <Button color="red" variant="light" onClick={() => setOpen(true)}>{t('backups.factoryReset.open')}</Button>
        </Group>
      </Stack>
      <Modal
        opened={open}
        onClose={close}
        title={t('backups.factoryReset.title')}
        centered
        closeOnEscape={!busy}
        closeOnClickOutside={!busy}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
      >
        <form onSubmit={(event) => void submit(event)} noValidate>
          <Stack>
            <Alert color="red" role="note" title={t('backups.factoryReset.lost.title')}>{t('backups.factoryReset.lost.text')}</Alert>
            <Text size="sm">{t('backups.factoryReset.after')}</Text>
            {error && <Alert color="red" role="alert">{error}</Alert>}
            <PasswordInput ref={currentRef} autoComplete="current-password" label={t('users.password.current')} maxLength={512} required disabled={busy}
              error={fieldError?.field === 'current' ? fieldError.message : undefined}
              value={password} onChange={(event) => { setPassword(event.currentTarget.value); setFieldError(null); }} />
            <PasswordInput ref={newRef} autoComplete="new-password" label={t('backups.factoryReset.newPassword')} description={t('users.password.rules')} maxLength={512} required disabled={busy}
              error={fieldError?.field === 'new' ? fieldError.message : undefined}
              value={newPassword} onChange={(event) => { setNewPassword(event.currentTarget.value); setFieldError(null); }} />
            <PasswordInput ref={confirmRef} autoComplete="new-password" label={t('backups.factoryReset.confirmPassword')} maxLength={512} required disabled={busy}
              error={fieldError?.field === 'confirm' ? fieldError.message : undefined}
              value={confirmation} onChange={(event) => { setConfirmation(event.currentTarget.value); setFieldError(null); }} />
            <Group justify="flex-end">
              <Button variant="default" disabled={busy} onClick={close} data-autofocus>{t('common.cancel')}</Button>
              <Button color="red" loading={busy} type="submit">{t('backups.factoryReset.submit')}</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Paper>
  );
}
