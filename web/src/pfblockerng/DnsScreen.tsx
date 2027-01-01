import { DndContext } from '@dnd-kit/core';
import { SortableContext, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { ActionIcon, Alert, Button, Group, ScrollArea, Stack, Switch, Table, Tabs, Text, Title } from '@mantine/core';
import { useCallback, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import type { ApiClient } from '../api';
import { t } from '../i18n';
import { type PfbCredentials, type PfbFeed, type PfbPolicy, type PfbScript, type PfbStatus } from '../pfblockerng';
import { Loaded } from '../screens/Loaded';
import { EditMark, ErrorDot, Grip } from '../screens/Marks';
import { DeleteModal } from '../screens/PfbScriptsCredentials';
import { Linked } from '../screens/PfbSettingsForm';
import type { LoadedSettings } from '../pfbSettingsForm';
import { useTimeZone } from '../timezone';
import type { OrderedList, SavedObject, Session } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { names } from './catalogText';
import { deleteDnsList, orderDnsLists, readDnsFeeds, readDnsLists, readDnsSettings, saveDnsList, type PfbDNSList, type PfbDNSSettings } from './dnsApi';
import { DnsGroupEditor } from './DnsGroupEditor';
import { DnsSettingsForm } from './DnsSettingsForm';
import { GroupState } from './GroupState';
import { useGroupOrder } from './useGroupOrder';

// contents says what a group is made of: feeds and categories, those that are off left out.
function contents(list: PfbDNSList): string {
  const count = (kind: string) => (list.entries ?? []).filter((e) => e.kind === kind && e.enabled).length;
  const [feeds, categories] = [count('feed'), count('category')];
  return [feeds > 0 || categories === 0 ? t('pfb.lists.feeds', { count: feeds }) : '', categories > 0 ? t('pfb.dns.groups.categories', { count: categories }) : ''].filter(Boolean).join(' · ');
}

// forWhom says for whom a group blocks: for everyone, or for the policies that are on and name it.
function forWhom({ id, policyOnly }: PfbDNSList, policies: PfbPolicy[]): string {
  if (!policyOnly) return t('pfb.policies.everyone');
  const on = policies.filter((p) => p.enabled && p.dnsLists?.includes(id)).map((p) => p.name);
  return on.length > 0 ? t('pfb.dns.groups.for.policies', { count: on.length, names: names(on) }) : t('pfb.dns.groups.for.nobody');
}

function Row({ item, policies, position, status, statusRead, canWrite, unlocked, busy, timeZone, onToggle, onEdit, onDelete }: {
  item: SavedObject<PfbDNSList>; policies: PfbPolicy[]; position: number; status?: PfbStatus; statusRead: boolean; canWrite: boolean; unlocked: boolean; busy: boolean; timeZone: string;
  onToggle(): void; onEdit(): void; onDelete(): void;
}) {
  const list = item.value;
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: list.id, disabled: !unlocked || busy });
  const title = t('pfb.lists.row.title', { position, name: list.name });
  return (
    <Table.Tr ref={setNodeRef} className="rule" data-disabled={!list.enabled || undefined} data-dragging={isDragging || undefined} style={{ transform: CSS.Translate.toString(transform), transition }}>
      <Table.Td data-label={t('pfb.lists.column.position')} data-column="position">
        <Group gap="xs" wrap="nowrap">
          {unlocked && <ActionIcon className="widget-grip" size="lg" variant="subtle" color="gray" id={`grip-${list.id}`} data-disabled={busy || undefined} ref={setActivatorNodeRef} {...attributes} {...listeners} aria-label={t('pfb.lists.row.move', { title })}><Grip /></ActionIcon>}
          <Text size="sm" className="tabular">{position}</Text>
        </Group>
      </Table.Td>
      <Table.Td data-label={t('pfb.lists.column.on')} data-column="enabled">
        {canWrite && !unlocked ? <Switch checked={list.enabled} disabled={busy} onChange={onToggle} aria-label={t('pfb.lists.row.enable', { title })} /> : <Text size="sm">{t(list.enabled ? 'common.on' : 'common.off')}</Text>}
      </Table.Td>
      <Table.Td data-label={t('common.name')} data-column="name">
        <Group gap="xs">
          <Text size="sm" fw={600} ff="monospace">{list.name}</Text>
        </Group>
        {list.description && <Text size="xs" c="dimmed">{list.description}</Text>}
      </Table.Td>
      <Table.Td data-label={t('pfb.list.entries')} data-column="does"><Text size="sm">{contents(list)}</Text></Table.Td>
      <Table.Td className="labelled" data-label={t('pfb.dns.groups.for')} data-column="does"><Text size="sm">{forWhom(list, policies)}</Text></Table.Td>
      <Table.Td data-label={t('pfb.lists.column.state')}><GroupState list={list} status={status} statusRead={statusRead} timeZone={timeZone} /></Table.Td>
      <Table.Td className="rule-actions row-actions">
        {canWrite ? (
          <Group gap="xs" wrap="nowrap">
            <Button size="compact-xs" variant="default" disabled={busy || unlocked} aria-label={t('pfb.lists.row.edit', { title })} onClick={onEdit}>{t('common.edit')}</Button>
            <Button size="compact-xs" variant="subtle" color="red" disabled={busy || unlocked} aria-label={t('pfb.lists.row.delete', { title })} onClick={onDelete}>{t('common.delete')}</Button>
          </Group>
        ) : <Button size="compact-xs" variant="default" aria-label={t('pfb.lists.row.view', { title })} onClick={onEdit}>{t('common.view')}</Button>}
      </Table.Td>
    </Table.Tr>
  );
}

interface GroupsData { lists: OrderedList<PfbDNSList>; feeds: Array<SavedObject<PfbFeed>>; scripts: Array<SavedObject<PfbScript>>; credentials: Array<SavedObject<PfbCredentials>>; settings: LoadedSettings<PfbDNSSettings>; policies: PfbPolicy[] }

function Groups({ api, data, status, statusRead, statusPending, canWrite, open, onCloseLinked, onSaved, onReload, onSessionLost }: {
  api: ApiClient; data: GroupsData; status?: PfbStatus; statusRead: boolean; statusPending: boolean; canWrite: boolean; open?: string; onCloseLinked(): void; onSaved(): Promise<void>; onReload(): Promise<void>; onSessionLost(): void;
}) {
  const timeZone = useTimeZone();
  const [unlocked, setUnlocked] = useState(false);
  const [editing, setEditing] = useState<SavedObject<PfbDNSList> | 'new' | undefined>(() => data.lists.items.find(({ value }) => value.id === open));
  const [deleting, setDeleting] = useState<SavedObject<PfbDNSList>>();
  const { items, order, busy, error, setError, change, dnd } = useGroupOrder({ lists: data.lists, family: 'dns', save: (ids, version) => orderDnsLists(api, ids, version), onSaved, onReload, onSessionLost });
  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <Text size="sm" c="dimmed" maw={640}>{t('pfb.dns.groups.order')}</Text>
        {canWrite && (
          <Group gap="xs">
            <Button size="xs" variant="default" disabled={!unlocked && items.length < 2} leftSection={<EditMark editing={unlocked} />} onClick={() => setUnlocked(!unlocked)}>{t(unlocked ? 'common.done' : 'pfb.lists.editOrder')}</Button>
            <Button size="xs" disabled={unlocked} onClick={() => setEditing('new')}>{t('pfb.dns.group.add')}</Button>
          </Group>
        )}
      </Group>
      {error && <Alert color="red" role="alert" title={t('pfb.lists.notChanged')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
      {items.length === 0 ? (
        <Alert role="status" title={t('pfb.dns.groups.empty.title')}>{t(canWrite ? 'pfb.dns.groups.empty.add' : 'pfb.lists.empty.none')}</Alert>
      ) : (
        <>
          {unlocked && <Text c="dimmed" size="sm">{t('pfb.lists.dragHint')}</Text>}
          <DndContext {...dnd}>
            <SortableContext items={order} strategy={verticalListSortingStrategy}>
              <ScrollArea>
                <Table className="data-table rules compact" verticalSpacing="xs" aria-label={t('pfb.dns.groups.table')}>
                  <Table.Thead><Table.Tr><Table.Th>#</Table.Th><Table.Th>{t('pfb.lists.column.on')}</Table.Th><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.list.entries')}</Table.Th><Table.Th>{t('pfb.dns.groups.for')}</Table.Th><Table.Th>{t('pfb.lists.column.state')}</Table.Th><Table.Th>{t('common.actions')}</Table.Th></Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {items.map((item, index) => (
                      <Row key={item.value.id} item={item} policies={data.policies} position={index + 1} status={status} statusRead={statusRead && !statusPending} canWrite={canWrite} unlocked={unlocked} busy={busy} timeZone={timeZone}
                        onToggle={() => void change(() => saveDnsList(api, { ...item.value, enabled: !item.value.enabled }, item))} onEdit={() => setEditing(item)} onDelete={() => setDeleting(item)} />
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            </SortableContext>
          </DndContext>
        </>
      )}
      <Text size="sm" c="dimmed">{statusRead ? <Linked text={(place) => t('pfb.lists.failuresHint', { place })} to="/pfblockerng/update" place={t('page.pfblockerng.update')} /> : t('pfb.update.noStatus')}</Text>
      {editing && (
        <DnsGroupEditor key={editing === 'new' ? 'new' : editing.value.id} api={api} saved={editing === 'new' ? undefined : editing} lists={data.lists.items} feeds={data.feeds} scripts={data.scripts} credentials={data.credentials} top1m={Boolean(data.settings.saved?.value.top1m)} readOnly={!canWrite}
          onClose={() => { setEditing(undefined); onCloseLinked(); }} onConflict={() => void onReload()} onSessionLost={onSessionLost} onAdded={() => void onSaved()}
          onSaved={() => { const saved = editing; setEditing((current) => (current === saved ? undefined : current)); onCloseLinked(); void onSaved(); }} />
      )}
      <DeleteModal name={deleting?.value.name} busy={busy} title={t('pfb.list.delete')} onCancel={() => setDeleting(undefined)}
        onConfirm={() => { const { value, version } = deleting!; void change(() => deleteDnsList(api, value.id, version)).then(() => setDeleting(undefined)); }} />
    </Stack>
  );
}

export function DnsScreen({ api, session, onSaved, onSessionLost }: { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }) {
  const statusRead = session.capabilities.includes('status.read');
  const canWrite = session.capabilities.includes('configuration.write');
  const [search] = useSearchParams();
  const [linked, setLinked] = useState(() => search.get('list') ?? undefined);
  const [tab, setTab] = useState(search.get('tab') === 'settings' ? 'settings' : 'groups');
  // The form stays once its tab was opened: its edits, and a refused save, are there when the tab is shown again.
  const [opened, setOpened] = useState(tab === 'settings');
  const [refused, setRefused] = useState(false);
  const readSeq = useRef(0);
  const resource = useResource(useCallback(async () => {
    const seq = ++readSeq.current;
    const [lists, feeds, scripts, credentials, snapshot, settings] = await Promise.all([readDnsLists(api), readDnsFeeds(api), api.pfbScripts(), api.pfbCredentials(), api.config(), readDnsSettings(api)]);
    return { lists, feeds, scripts: scripts.items, credentials: credentials.items, service: Boolean(snapshot.value.dns), policies: snapshot.value.pfblockerng?.policies ?? [], settings: { saved: settings, seq } satisfies LoadedSettings<PfbDNSSettings> };
  }, [api]), onSessionLost);
  const status = useResource(useCallback(() => (statusRead ? api.pfbStatus() : Promise.resolve(undefined)), [api, statusRead]), onSessionLost);
  useVisiblePoll(status.refresh, status.data?.updating ? 3_000 : 15_000, statusRead);
  const saved = async () => { onSaved(); await Promise.all([resource.reload(), status.reload()]); };
  const count = resource.data?.lists.items.length;
  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('pfb.dns.title')}</Title>
          <Text c="dimmed">{t('pfb.dns.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void status.reload(); }}>{t('common.refresh')}</Button>
      </Group>
      {resource.data && !resource.data.service && <Alert color="yellow" role="status" title={t('pfb.dns.serviceOff.title')}><Linked text={(place) => t('pfb.dns.serviceOff.text', { place })} to="/network/dns" place={t('page.network.dns')} /></Alert>}
      {/* display-none: as on the IP page, so that a hidden form takes the answer of its save. */}
      <Tabs value={tab} onChange={(value) => { setTab(value ?? 'groups'); if (value === 'settings') setOpened(true); }} keepMounted={false} keepMountedMode="display-none">
        <Tabs.List>
          <Tabs.Tab value="groups">{count === undefined ? t('pfb.dns.tab.groups') : t('pfb.dns.tab.groupsCount', { count })}</Tabs.Tab>
          <Tabs.Tab value="settings" rightSection={refused && <ErrorDot />}>{t('pfb.dns.tab.settings')}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="groups" pt="md">
          {statusRead && status.error && <Alert color="orange" role="alert" title={t('pfb.lists.statusUnavailable')} mb="sm">{status.error}</Alert>}
          <Loaded resource={resource} what={t('pfb.dns.what')}>
            {(data) => <Groups api={api} data={data} status={status.data} statusRead={statusRead} statusPending={status.loading && !status.data} canWrite={canWrite} open={linked} onCloseLinked={() => setLinked(undefined)} onSaved={saved} onReload={resource.reload} onSessionLost={onSessionLost} />}
          </Loaded>
        </Tabs.Panel>
        <Tabs.Panel value="settings" pt="md" keepMounted={opened}>
          <Loaded resource={resource} what={t('pfb.dns.settings.what')}>
            {(data) => <DnsSettingsForm shown={tab === 'settings'} onRefused={setRefused} api={api} loaded={data.settings} readSeq={readSeq} canWrite={canWrite} onSaved={() => void saved()} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />}
          </Loaded>
        </Tabs.Panel>
      </Tabs>
    </Stack>
  );
}
