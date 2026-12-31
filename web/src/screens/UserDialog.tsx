import { Button, Checkbox, Group, Modal, MultiSelect, Select, Stack, Table, Text, TextInput } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import type { Role, User } from '../types';
import { roleNames } from '../users';
import { SaveAlert } from './SaveAlert';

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
    // A provider account's login cannot be edited here.
    if (!user?.external && !/^[a-z0-9][a-z0-9._-]{2,63}$/.test(login)) {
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
      else setError(requestError instanceof ApiError && requestError.status === 412 ? t('users.dialog.changed') : saveFailure(requestError, new Map(), t('users.what.user')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy} title={user ? t('users.editLabel', { login: user.login }) : t('users.create')} centered closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form onSubmit={submit}>
        <Stack>
          {error && <SaveAlert title={t('users.dialog.failed')}>{error}</SaveAlert>}
          {user?.external ? <ProviderAccount user={user} roles={roles} /> : (
            <>
              <TextInput data-autofocus error={loginError || undefined} label={t('users.dialog.login')} maxLength={64} required value={login} onChange={(event) => { setLogin(event.currentTarget.value.toLowerCase()); setLoginError(''); }} />
              <TextInput label={t('users.dialog.displayName')} maxLength={128} value={displayName} onChange={(event) => setDisplayName(event.currentTarget.value)} />
              <Select allowDeselect={false} data={[{ value: 'human', label: t('users.kind.human') }, { value: 'service', label: t('users.kind.serviceAccount') }]} label={t('users.dialog.kind')} value={kind} onChange={(value) => setKind(value as User['kind'])} />
              <MultiSelect data={roles.map((role) => ({ value: role.id, label: role.name }))} label={t('users.column.roles')} searchable value={roleIds} onChange={setRoleIds} />
            </>
          )}
          <Checkbox checked={enabled} label={t('users.dialog.enabled')} onChange={(event) => setEnabled(event.currentTarget.checked)} />
          <Group justify="flex-end">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{user ? t('users.dialog.save') : t('users.create')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// ProviderAccount shows what a provider account's sign-ins decide: nothing here can change it.
function ProviderAccount({ user, roles }: { user: User; roles: Role[] }) {
  const facts = [
    [t('users.dialog.displayName'), user.displayName],
    [t('users.external.issuer'), user.external?.issuer],
    [t('users.external.subject'), user.external?.subject],
    [t('users.column.roles'), roleNames(user, roles)],
  ];
  return (
    <>
      <Text size="sm">{t('users.external.description')}</Text>
      <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0} aria-label={t('users.external.label')}>
        <Table.Tbody>
          {facts.map(([name, value]) => <Table.Tr key={name}><Table.Th scope="row">{name}</Table.Th><Table.Td className="metrics-url">{value || t('common.none')}</Table.Td></Table.Tr>)}
        </Table.Tbody>
      </Table>
    </>
  );
}
