import { Alert, Button, Checkbox, Group, Modal, MultiSelect, Select, Stack, Text, Textarea, TextInput } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { apiErrorMessage } from '../api';
import { t } from '../i18n';
import type { Role, User } from '../types';

// An account's fields; SSH access is set on an existing account only.
export type UserInput = { login: string; displayName: string; kind: User['kind']; enabled: boolean; roleIds: string[]; expectedRevision: number; sshAllowed?: boolean; sshKeys?: string[] };

interface UserDialogProps {
  user?: User;
  revision: number;
  roles: Role[];
  onClose(): void;
  onSessionLost(): void;
  onSave(input: UserInput): Promise<void>;
}

export function UserDialog({ user, revision, roles, onClose, onSessionLost, onSave }: UserDialogProps) {
  const [login, setLogin] = useState(user?.login ?? '');
  const [displayName, setDisplayName] = useState(user?.displayName ?? '');
  const [kind, setKind] = useState<User['kind']>(user?.kind ?? 'human');
  const [enabled, setEnabled] = useState(user?.enabled ?? true);
  const [roleIds, setRoleIds] = useState(user?.roleIds ?? []);
  const [sshAllowed, setSshAllowed] = useState(user?.sshAllowed ?? false);
  const [sshKeys, setSshKeys] = useState((user?.sshKeys ?? []).join('\n'));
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
      const ssh = user ? { sshAllowed, sshKeys: sshKeys.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#')) } : {};
      await onSave({ login, displayName, kind, enabled, roleIds, expectedRevision: revision, ...ssh });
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
          {user && (
            <>
              <Checkbox checked={sshAllowed} label={t('users.dialog.sshAllowed')} description={t('users.dialog.sshAllowedHelp')} onChange={(event) => setSshAllowed(event.currentTarget.checked)} />
              {sshAllowed && !roleIds.includes('administrator') && <Text size="xs" c="orange">{t('users.dialog.sshAdministratorsOnly')}</Text>}
              <Textarea label={t('users.dialog.sshKeys')} description={t('users.dialog.sshKeysHelp')} placeholder={t('users.dialog.sshKeysPlaceholder')} autosize minRows={2} maxRows={8}
                ff="monospace" value={sshKeys} onChange={(event) => setSshKeys(event.currentTarget.value)} />
            </>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{user ? t('users.dialog.save') : t('users.create')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
