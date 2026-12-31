import { Alert, Badge, Button, Group, Loader, Modal, ScrollArea, Stack, Table, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useState } from 'react';
import { ApiClient, ApiError, reportError } from '../api';
import { t } from '../i18n';
import type { Role, SavedObject, Session } from '../types';
import { RoleDialog } from './RoleDialog';
import { SaveAlert } from './SaveAlert';

interface RolesScreenProps { api: ApiClient; session: Session; onSaved?(): void; onSessionLost(): void }

function equivalent(saved: SavedObject<Role>[], live: Role[]) {
  const canonical = (roles: Role[]) => JSON.stringify(roles.map(({ id, name, description = '', capabilities }) => ({ id, name, description, capabilities: [...capabilities].sort() })).sort((a, b) => a.id.localeCompare(b.id)));
  return canonical(saved.map((item) => item.value)) === canonical(live);
}


// Backup and restore belong to the built-in Administrator role alone; the engine refuses them in a custom role (#538).
const administratorOnly = ['backups.create', 'backups.exportSecrets', 'backups.restore'];
export function RolesScreen({ api, session, onSaved, onSessionLost }: RolesScreenProps) {
  const canReadSaved = session.capabilities.includes('configuration.read');
  const canReadLive = session.capabilities.includes('users.read');
  const savesConfiguration = session.capabilities.includes('configuration.write');
  const canWrite = savesConfiguration && session.capabilities.includes('users.manage');
  const [saved, setSaved] = useState<SavedObject<Role>[]>([]);
  const [savedVersion, setSavedVersion] = useState('');
  const [live, setLive] = useState<Role[]>([]);
  const [capabilities, setCapabilities] = useState<string[]>([]);
  const [editing, setEditing] = useState<SavedObject<Role> | 'new' | null>(null);
  const [deleting, setDeleting] = useState<SavedObject<Role> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const handleError = useCallback((requestError: unknown) => {
    reportError(requestError, onSessionLost, setError);
  }, [onSessionLost]);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [savedPage, livePage, capabilityPage] = await Promise.all([
        canReadSaved ? api.savedRoles() : Promise.resolve(null),
        canReadLive ? api.allLiveRoles() : Promise.resolve([] as Role[]),
        canReadLive ? api.capabilities() : Promise.resolve({ items: session.capabilities }),
      ]);
      setSaved(savedPage?.items ?? []);
      setSavedVersion(savedPage?.savedVersion ?? '');
      setLive(livePage);
      setCapabilities(capabilityPage.items.filter((capability) => !administratorOnly.includes(capability)));
    } catch (requestError) {
      handleError(requestError);
    } finally {
      setLoading(false);
    }
  }, [api, canReadLive, canReadSaved, handleError, session.capabilities]);

  // eslint-disable-next-line react/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void load(); }, [load]);

  async function saveRole(input: Omit<Role, 'id' | 'builtIn'>) {
    try {
      if (editing === 'new') await api.createRole(input);
      else if (editing) await api.updateRole({ ...input, id: editing.value.id }, editing.version);
    } catch (error) {
      // The dialog says to close it to see what is saved.
      if (error instanceof ApiError && error.status === 412) void load();
      throw error;
    }
    onSaved?.();
    await load();
  }

  async function deleteRole() {
    if (!deleting) return;
    setError('');
    try {
      await api.deleteRole(deleting.value.id, deleting.version);
      setDeleting(null);
      onSaved?.();
      await load();
    } catch (requestError) {
      // Its notice is on the page, behind the question.
      setDeleting(null);
      handleError(requestError);
    }
  }

  const active = equivalent(saved, live);
  return (
    <Stack>
      <Group justify="space-between" align="flex-end"><div><Title order={2}>{t('roles.title')}</Title><Text c="dimmed">{t('roles.description')}</Text></div>{canWrite && <Button onClick={() => setEditing('new')}>{t('roles.create')}</Button>}</Group>
      <Alert color="blue" title={t('roles.notice.title')}>
        {t('roles.notice.text')}
      </Alert>
      {savesConfiguration && !canWrite && <Text c="dimmed" size="sm">{t('roles.needsUsersManage')}</Text>}
      {error && <SaveAlert title={t('roles.failed')}>{error}</SaveAlert>}
      {canReadSaved && canReadLive && <Group><Badge color={active ? 'green' : 'yellow'}>{active ? t('roles.match') : t('roles.mismatch')}</Badge><Text size="sm">{t('roles.savedVersion', { version: savedVersion || t('roles.unavailable') })}</Text></Group>}
      {loading ? <Loader aria-label={t('roles.loading')} /> : (
        <ScrollArea><Table className="data-table" striped><Table.Thead><Table.Tr><Table.Th>{t('roles.column.role')}</Table.Th><Table.Th>{t('roles.column.saved')}</Table.Th><Table.Th>{t('roles.column.live')}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead><Table.Tbody>{(canReadSaved ? saved : live.map((role) => ({ value: role, version: '' }))).map((item) => {
          const liveRole = live.find((role) => role.id === item.value.id);
          return <Table.Tr key={item.value.id}><Table.Td data-label={t('roles.column.role')}><Text fw={600}>{item.value.name}</Text>{item.value.description && <Text c="dimmed" size="sm">{item.value.description}</Text>}{item.value.builtIn && <Badge mt="xs" variant="light">{t('roles.builtIn')}</Badge>}</Table.Td><Table.Td data-label={t('roles.column.saved')}><Text size="sm">{item.value.capabilities.join(', ') || t('roles.noCapabilities')}</Text></Table.Td><Table.Td data-label={t('roles.column.live')}><Text size="sm">{liveRole ? liveRole.capabilities.join(', ') || t('roles.noCapabilities') : t('roles.notActive')}</Text></Table.Td>{canWrite && <Table.Td data-label={item.value.builtIn ? undefined : t('common.actions')}>{!item.value.builtIn && <Group gap="xs"><Button aria-label={t('roles.editLabel', { name: item.value.name })} size="xs" variant="default" onClick={() => setEditing(item)}>{t('common.edit')}</Button><Button aria-label={t('roles.deleteLabel', { name: item.value.name })} color="red" size="xs" variant="subtle" onClick={() => setDeleting(item)}>{t('common.delete')}</Button></Group>}</Table.Td>}</Table.Tr>;
        })}</Table.Tbody></Table></ScrollArea>
      )}
      {editing && <RoleDialog key={editing === 'new' ? 'new' : editing.value.id} role={editing === 'new' ? undefined : editing.value} capabilities={capabilities} onClose={() => setEditing(null)} onSessionLost={onSessionLost} onSave={saveRole} />}
      <Modal opened={Boolean(deleting)} onClose={() => setDeleting(null)} title={t('roles.delete.title')} centered><Stack><Text>{t('roles.delete.before')}<strong>{deleting?.value.name}</strong>{t('roles.delete.after')}</Text><Group justify="flex-end"><Button variant="default" onClick={() => setDeleting(null)}>{t('common.cancel')}</Button><Button color="red" onClick={() => void deleteRole()}>{t('roles.delete.title')}</Button></Group></Stack></Modal>
    </Stack>
  );
}
