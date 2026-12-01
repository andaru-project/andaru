import { Alert, Button, Checkbox, Group, Modal, MultiSelect, Select, Stack, TextInput } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { apiErrorMessage } from '../api';
import { t } from '../i18n';
import type { Role, User } from '../types';

interface UserDialogProps {
  user?: User;
  revision: number;
  roles: Role[];
  onClose(): void;
  onSessionLost(): void;
  onSave(input: { login: string; displayName: string; kind: User['kind']; enabled: boolean; roleIds: string[]; expectedRevision: number }): Promise<void>;
}

export function UserDialog({ user, revision, roles, onClose, onSessionLost, onSave }: UserDialogProps) {
  const [login, setLogin] = useState(user?.login ?? '');
  const [displayName, setDisplayName] = useState(user?.displayName ?? '');
  const [kind, setKind] = useState<User['kind']>(user?.kind ?? 'human');
  const [enabled, setEnabled] = useState(user?.enabled ?? true);
  const [roleIds, setRoleIds] = useState(user?.roleIds ?? []);
  const [loginError, setLoginError] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(login)) {
      setLoginError(t('users.dialog.loginInvalid'));
      setError('');
      return;
    }
    setBusy(true);
    setLoginError('');
    setError('');
    try {
      await onSave({ login, displayName, kind, enabled, roleIds, expectedRevision: revision });
      onClose();
    } catch (requestError) {
      if (requestError instanceof Error && 'status' in requestError && requestError.status === 401) onSessionLost();
      else setError(apiErrorMessage(requestError));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal opened onClose={onClose} title={user ? t('users.editLabel', { login: user.login }) : t('users.create')} centered closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form onSubmit={submit}>
        <Stack>
          {error && <Alert color="red" role="alert" title={t('users.dialog.failed')}>{error}</Alert>}
          <TextInput data-autofocus error={loginError || undefined} label={t('users.dialog.login')} maxLength={64} required value={login} onChange={(event) => { setLogin(event.currentTarget.value.toLowerCase()); setLoginError(''); }} />
          <TextInput label={t('users.dialog.displayName')} maxLength={128} value={displayName} onChange={(event) => setDisplayName(event.currentTarget.value)} />
          <Select allowDeselect={false} data={[{ value: 'human', label: t('users.kind.human') }, { value: 'service', label: t('users.kind.serviceAccount') }]} label={t('users.dialog.kind')} value={kind} onChange={(value) => setKind(value as User['kind'])} />
          <MultiSelect data={roles.map((role) => ({ value: role.id, label: role.name }))} label={t('users.column.roles')} searchable value={roleIds} onChange={setRoleIds} />
          <Checkbox checked={enabled} label={t('users.dialog.enabled')} onChange={(event) => setEnabled(event.currentTarget.checked)} />
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{user ? t('users.dialog.save') : t('users.create')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
