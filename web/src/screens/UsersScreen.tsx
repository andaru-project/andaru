import { Alert, Badge, Button, Group, Loader, Modal, ScrollArea, Stack, Table, Tabs, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useState } from 'react';
import { ApiClient, ApiError, reportError } from '../api';
import { t } from '../i18n';
import type { Role, Session, User } from '../types';
import { roleNames } from '../users';
import { PasswordDialog } from './PasswordDialog';
import { SaveAlert } from './SaveAlert';
import { SingleSignOnPanel } from './SingleSignOnPanel';
import { UserDialog } from './UserDialog';

interface UsersScreenProps {
  api: ApiClient;
  session: Session;
  // onSaved follows a change of the single sign-on settings.
  onSaved?(): void;
  onSessionLost(): void;
}

export function UsersScreen({ api, session, onSaved, onSessionLost }: UsersScreenProps) {
  const canManage = session.capabilities.includes('users.manage');
  const canReadSettings = session.capabilities.includes('configuration.read');
  const [tab, setTab] = useState<'users' | 'singleSignOn'>('users');
  const [singleSignOnOpened, setSingleSignOnOpened] = useState(false);
  const [users, setUsers] = useState<User[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [nextCursor, setNextCursor] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [editing, setEditing] = useState<User | 'new' | null>(null);
  const [passwordUser, setPasswordUser] = useState<User | null>(null);
  const [deleting, setDeleting] = useState<User | null>(null);

  const handleError = useCallback((requestError: unknown) => {
    reportError(requestError, onSessionLost, setError);
  }, [onSessionLost]);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [userPage, liveRoles] = await Promise.all([api.listUsers(), api.allLiveRoles()]);
      setUsers(userPage.items);
      setNextCursor(userPage.nextCursor ?? '');
      setRoles(liveRoles);
    } catch (requestError) {
      handleError(requestError);
    } finally {
      setLoading(false);
    }
  }, [api, handleError]);

  // eslint-disable-next-line react/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void load(); }, [load]);

  async function loadMore() {
    try {
      const page = await api.listUsers(nextCursor);
      setUsers((current) => [...current, ...page.items]);
      setNextCursor(page.nextCursor ?? '');
    } catch (requestError) {
      handleError(requestError);
    }
  }

  async function saveUser(input: { login: string; displayName: string; kind: User['kind']; enabled: boolean; roleIds: string[]; expectedRevision: number }) {
    try {
      if (editing === 'new') await api.createUser(input);
      // Only whether a provider account is enabled is decided here: its sign-ins decide the rest.
      else if (editing) await api.updateUser(editing.id, editing.external ? { enabled: input.enabled, expectedRevision: input.expectedRevision } : input);
    } catch (error) {
      // The dialog says to close it to see what is saved.
      if (error instanceof ApiError && error.status === 412) void load();
      throw error;
    }
    await load();
  }

  async function deleteUser() {
    if (!deleting) return;
    setError('');
    try {
      await api.deleteUser(deleting.id, deleting.revision);
      setDeleting(null);
      await load();
    } catch (requestError) {
      // Its notice is on the page, behind the question.
      setDeleting(null);
      handleError(requestError);
    }
  }

  const revision = users[0]?.revision ?? 0;
  const hasPassword = (user: User) => user.kind === 'human' && !user.external;
  const hasActions = (user: User) => canManage || (user.id === session.account.id && hasPassword(user));
  const accounts = (
    <Stack>
      {error && <SaveAlert title={t('users.failed')}>{error}</SaveAlert>}
      {loading ? <Loader aria-label={t('users.loading')} /> : users.length === 0 ? <Alert role="status">{t('users.empty')}</Alert> : (
        <ScrollArea>
          <Table className="data-table" striped highlightOnHover>
            <Table.Thead><Table.Tr><Table.Th>{t('users.column.account')}</Table.Th><Table.Th>{t('users.column.kind')}</Table.Th><Table.Th>{t('users.column.status')}</Table.Th><Table.Th>{t('users.column.roles')}</Table.Th>{users.some(hasActions) && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
            <Table.Tbody>{users.map((user) => (
              <Table.Tr key={user.id}>
                <Table.Td data-label={t('users.column.account')}><Text fw={600}>{user.displayName || user.login}</Text><Text c="dimmed" size="sm">{user.login}</Text>{user.external && <Badge mt="xs" variant="light">{t('users.singleSignOn')}</Badge>}</Table.Td>
                <Table.Td data-label={t('users.column.kind')}>{user.kind === 'service' ? t('users.kind.service') : t('users.kind.human')}</Table.Td>
                <Table.Td data-label={t('users.column.status')}><Badge color={user.enabled ? 'green' : 'gray'}>{user.enabled ? t('common.enabled') : t('common.disabled')}</Badge></Table.Td>
                <Table.Td data-label={t('users.column.roles')}>{roleNames(user, roles)}</Table.Td>
                {hasActions(user) && <Table.Td data-label={t('common.actions')}><Group gap="xs" wrap="nowrap">{canManage && <Button aria-label={t('users.editLabel', { login: user.login })} size="xs" variant="default" onClick={() => setEditing(user)}>{t('common.edit')}</Button>}{hasPassword(user) && <Button aria-label={t('users.password.title', { login: user.login })} size="xs" variant="default" onClick={() => setPasswordUser(user)}>{t('users.password.button')}</Button>}{canManage && <Button aria-label={t('users.deleteLabel', { login: user.login })} color="red" size="xs" variant="subtle" onClick={() => setDeleting(user)}>{t('common.delete')}</Button>}</Group></Table.Td>}
              </Table.Tr>
            ))}</Table.Tbody>
          </Table>
        </ScrollArea>
      )}
      {nextCursor && <Button variant="default" onClick={() => void loadMore()}>{t('users.loadMore')}</Button>}
    </Stack>
  );
  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div><Title order={2}>{t('users.title')}</Title><Text c="dimmed">{t(tab === 'users' ? 'users.description' : 'oidc.description')}</Text></div>
        {canManage && tab === 'users' && <Button onClick={() => setEditing('new')}>{t('users.create')}</Button>}
      </Group>
      {canReadSettings ? (
        <Tabs keepMountedMode="display-none" value={tab} onChange={(value) => { setTab(value === 'singleSignOn' ? 'singleSignOn' : 'users'); if (value === 'singleSignOn') setSingleSignOnOpened(true); }}>
          <Tabs.List mb="md">
            <Tabs.Tab value="users">{t('users.tab.users')}</Tabs.Tab>
            <Tabs.Tab value="singleSignOn">{t('users.tab.singleSignOn')}</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="users">{accounts}</Tabs.Panel>
          <Tabs.Panel value="singleSignOn">
            {/* Read once opened, then kept, so that a draft survives a look at the users. A save may take roles from accounts. */}
            {singleSignOnOpened && <SingleSignOnPanel api={api} session={session} onSaved={() => { onSaved?.(); void load(); }} onSessionLost={onSessionLost} />}
          </Tabs.Panel>
        </Tabs>
      ) : accounts}
      {editing && <UserDialog key={editing === 'new' ? 'new' : editing.id} user={editing === 'new' ? undefined : editing} revision={editing === 'new' ? revision : editing.revision} roles={roles} onClose={() => setEditing(null)} onSessionLost={onSessionLost} onSave={saveUser} />}
      {passwordUser && <PasswordDialog api={api} user={passwordUser} selfAccountId={session.account.id} onClose={() => setPasswordUser(null)} onSessionLost={onSessionLost} onSave={async (currentPassword, newPassword) => { await api.changePassword(passwordUser.id, { currentPassword, newPassword, expectedRevision: passwordUser.revision }); await load(); }} />}
      <Modal opened={Boolean(deleting)} onClose={() => setDeleting(null)} title={t('users.delete.title')} centered>
        <Stack><Text>{t('users.delete.before')}<strong>{deleting?.login}</strong>{t('users.delete.after')}</Text>{deleting?.external && <Alert color="yellow" role="note">{t('users.delete.external')}</Alert>}<Group justify="flex-end"><Button variant="default" onClick={() => setDeleting(null)}>{t('common.cancel')}</Button><Button color="red" onClick={() => void deleteUser()}>{t('users.delete.title')}</Button></Group></Stack>
      </Modal>
    </Stack>
  );
}
