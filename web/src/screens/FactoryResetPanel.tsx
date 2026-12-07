import { Alert, Button, Group, Modal, Paper, PasswordInput, Stack, Switch, Text, TextInput, Title } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { ApiError, apiErrorMessage, reportError, type ApiClient, type ManagementDhcp } from '../api';
import { t } from '../i18n';
import { newPasswordRefusal } from '../password';

interface FactoryResetPanelProps {
  api: ApiClient;
  // onStarted runs once the box is resetting: the session ends with it.
  onStarted(): void;
  onSessionLost(): void;
}

// FactoryResetPanel erases the box from the web UI. The new password for admin is asked here, twice, as the console
// asks it: the box comes back with that account only. The management LAN comes back with the DHCP server chosen here,
// the one the engine offers unless changed: the LAN's current range, or one derived from its address (#541).
export function FactoryResetPanel({ api, onStarted, onSessionLost }: FactoryResetPanelProps) {
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  // error is the engine's refusal; fieldError the form's own, on the field it is about.
  const [error, setError] = useState('');
  const [fieldError, setFieldError] = useState<{ field: 'current' | 'new' | 'confirm' | 'dhcp'; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  // undefined until the engine's offer arrives; null when the reset brings no LAN back, so there is nothing to choose.
  const [dhcp, setDhcp] = useState<ManagementDhcp | null | undefined>(undefined);
  const currentRef = useRef<HTMLInputElement>(null);
  const dhcpRef = useRef<HTMLInputElement>(null);
  const newRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLInputElement>(null);

  // Only the newest dialog's offer is taken: one asked for before a close may answer after the next open.
  const offerRequest = useRef(0);
  async function openDialog() {
    const request = ++offerRequest.current;
    setOpen(true);
    setDhcp(undefined);
    try {
      const offer = await api.factoryResetOffer();
      if (request === offerRequest.current) setDhcp(offer.dhcp);
    } catch (requestError) {
      if (request === offerRequest.current) reportError(requestError, onSessionLost, setError);
    }
  }

  function changeDhcp(change: Partial<ManagementDhcp>) {
    setDhcp((current) => current && { ...current, ...change });
    if (fieldError?.field === 'dhcp') setFieldError(null);
  }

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
      await api.factoryReset(password, newPassword, dhcp?.enabled ? dhcp : { enabled: false });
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
      // A range the kept LAN does not take is said beside it.
      const range = requestError instanceof ApiError && requestError.details.some((detail) => detail.path?.startsWith('/dhcp/'));
      if (range) setFieldError({ field: 'dhcp', message: apiErrorMessage(requestError) });
      else reportError(requestError, onSessionLost, setError);
      setBusy(false);
      const focus = code === 'PASSWORD_INCORRECT' ? currentRef : code === 'PASSWORD_POLICY' ? newRef : range ? dhcpRef : null;
      requestAnimationFrame(() => focus?.current?.focus());
    }
  }

  return (
    <Paper withBorder p="lg">
      <Stack gap="xs">
        <Title order={3} size="h4">{t('backups.factoryReset.title')}</Title>
        <Text size="sm" c="dimmed">{t('backups.factoryReset.intro')}</Text>
        <Group>
          <Button color="red" variant="light" onClick={() => void openDialog()}>{t('backups.factoryReset.open')}</Button>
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
            {dhcp && (
              <Stack gap="xs">
                <Switch label={t('backups.factoryReset.dhcp.label')} description={t('backups.factoryReset.dhcp.description')} disabled={busy}
                  checked={dhcp.enabled} onChange={(event) => changeDhcp({ enabled: event.currentTarget.checked })} />
                {dhcp.enabled && (
                  <Group grow align="flex-start">
                    <TextInput ref={dhcpRef} label={t('backups.factoryReset.dhcp.first')} required disabled={busy} maxLength={15}
                      error={fieldError?.field === 'dhcp' ? fieldError.message : undefined}
                      value={dhcp.first ?? ''} onChange={(event) => changeDhcp({ first: event.currentTarget.value.trim() })} />
                    <TextInput label={t('backups.factoryReset.dhcp.last')} required disabled={busy} maxLength={15}
                      error={fieldError?.field === 'dhcp'}
                      value={dhcp.last ?? ''} onChange={(event) => changeDhcp({ last: event.currentTarget.value.trim() })} />
                  </Group>
                )}
              </Stack>
            )}
            <Group justify="flex-end">
              <Button variant="default" disabled={busy} onClick={close} data-autofocus>{t('common.cancel')}</Button>
              <Button color="red" loading={busy} disabled={dhcp === undefined} type="submit">{t('backups.factoryReset.submit')}</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Paper>
  );
}
