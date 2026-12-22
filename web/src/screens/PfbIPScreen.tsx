import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import {
  ActionIcon, Alert, Anchor, Badge, Button, Checkbox, Fieldset, Group, Modal, Paper, PasswordInput, Radio, ScrollArea, Stack, Switch, Table, Tabs, Text, TextInput, Title,
} from '@mantine/core';
import { useCallback, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, reportError, saveFailure } from '../api';
import { engineText, t } from '../i18n';
import {
  familyName, latestCheck, pfbClasses, pfbDefaultSettings, pfbPlaces, secretPayload, settingsErrors, settingsPayload,
  type PfbClass, type PfbCredentials, type PfbFamily, type PfbIPList, type PfbIPSettings, type PfbPlace, type PfbScript, type PfbStatus,
} from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { OrderedList, SavedObject, Session, Snapshot } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';
import { EditMark, Grip } from './Marks';
import { PfbListEditor } from './PfbListEditor';
import { CredentialsSection, ScriptsSection } from './PfbScriptsCredentials';

interface PfbIPScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = 'general' | PfbFamily;
const tabs: Tab[] = ['general', 'ipv4', 'ipv6'];
// Example values, typed as is in any language.
const examples = { proxy: 'http://proxy.example.com:3128' };

const actionColor: Record<string, string> = { deny: 'red', permit: 'green', match: 'blue', alias: 'gray' };

// What the page knows of one list's content: whether it is in force, filled, failed, and since when.
function ListState({ list, status, statusRead, timeZone }: { list: PfbIPList; status?: PfbStatus; statusRead: boolean; timeZone: string }) {
  if (!list.enabled) return <Text size="sm" c="dimmed">{t('pfb.lists.state.off')}</Text>;
  if (!statusRead) return null;
  if (!status) return <Text size="sm" c="dimmed">{t('pfb.lists.state.unknown')}</Text>;
  const failures = (status.failures ?? []).filter((f) => f?.id === list.id);
  const live = (status.lists ?? []).some((l) => l?.id === list.id);
  const checked = latestCheck(status, list.id);
  return (
    <Stack gap={2}>
      {!live ? (
        <Text size="sm">{status.applyPending ? t('pfb.lists.state.confirm') : t('pfb.lists.state.notApplied')}</Text>
      ) : checked ? (
        <Text size="sm" className="tabular">{t('pfb.lists.state.checked', { time: formatTimestamp(checked, timeZone) })}</Text>
      ) : (
        // Core keeps no check time for a download it was asked for: an Update that ended since the settings are in effect made it.
        <Text size="sm" className="tabular">{status.waiting ? t('pfb.lists.state.first') : status.update?.finishedAt ? t('pfb.lists.state.updated', { time: formatTimestamp(status.update.finishedAt, timeZone) }) : t('pfb.lists.state.never')}</Text>
      )}
      {failures.map((f, i) => (
        <Stack key={`${f.feed}/${i}`} gap={0}>
          <Group gap={4} wrap="wrap">
            <Badge size="xs" variant="light" color="red">{t('pfb.lists.state.failed')}</Badge>
            <Text size="xs" c="dimmed">{f.feed ? t('pfb.lists.state.feed', { feed: f.feed }) : t('pfb.failures.wholeList')}</Text>
            {f.since && <Text size="xs" c="dimmed" className="tabular">{t('pfb.lists.state.since', { time: formatTimestamp(f.since, timeZone) })}</Text>}
          </Group>
          <Text size="xs">{f.reason ? engineText(f.reason) : t('pfb.failures.noReason')}</Text>
          {f.oldSource && <Text size="xs" c="dimmed">{t('pfb.failures.oldSource')}</Text>}
        </Stack>
      ))}
    </Stack>
  );
}

function directions(list: PfbIPList): string {
  if (list.action === 'alias') return t('pfb.lists.noRule');
  const narrowed = (r?: { zones?: string[]; addresses?: string[]; ports?: string[] }) => Boolean(r && ((r.zones?.length ?? 0) + (r.addresses?.length ?? 0) + (r.ports?.length ?? 0) > 0));
  const both = Boolean(list.inbound && list.outbound);
  const base = both ? t('pfb.lists.dir.both') : list.inbound ? t('pfb.lists.dir.inbound') : list.outbound ? t('pfb.lists.dir.outbound') : t('pfb.lists.dir.none');
  return narrowed(list.inbound) || narrowed(list.outbound) ? t('pfb.lists.dir.narrowed', { directions: base }) : base;
}

function Row({ item, position, status, statusRead, canWrite, unlocked, busy, timeZone, onToggle, onEdit, onDelete }: {
  item: SavedObject<PfbIPList>; position: number; status?: PfbStatus; statusRead: boolean; canWrite: boolean; unlocked: boolean; busy: boolean; timeZone: string;
  onToggle(): void; onEdit(): void; onDelete(): void;
}) {
  const list = item.value;
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: list.id, disabled: !unlocked || busy });
  const title = t('pfb.lists.row.title', { position, name: list.name });
  const action = ['deny', 'permit', 'match', 'alias'].includes(list.action) ? list.action : 'alias';
  const every = list.update?.every;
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
        <Text size="sm" fw={600} ff="monospace">{list.name}</Text>
        {list.description && <Text size="xs" c="dimmed">{list.description}</Text>}
      </Table.Td>
      <Table.Td data-label={t('pfb.list.action')}>
        <Badge variant="light" color={actionColor[action]}>{t(`pfb.action.${action as 'deny'}`)}</Badge>
        <Text size="xs" c="dimmed">{directions(list)}</Text>
      </Table.Td>
      <Table.Td data-label={t('pfb.lists.column.updates')}>
        <Text size="sm">{every && ['never', '1h', '2h', '3h', '4h', '6h', '8h', '12h', 'daily', 'weekly'].includes(every) ? t(`pfb.every.${every}`) : '—'}</Text>
        <Text size="xs" c="dimmed">{t('pfb.lists.feeds', { count: (list.feeds ?? []).length })}{list.entries?.trim() ? ` · ${t('pfb.lists.ownEntries')}` : ''}</Text>
      </Table.Td>
      <Table.Td data-label={t('pfb.lists.column.state')}><ListState list={list} status={status} statusRead={statusRead} timeZone={timeZone} /></Table.Td>
      {canWrite && (
        <Table.Td className="rule-actions">
          <Group gap="xs" wrap="nowrap">
            <Button size="compact-xs" variant="default" disabled={busy || unlocked} aria-label={t('pfb.lists.row.edit', { title })} onClick={onEdit}>{t('common.edit')}</Button>
            <Button size="compact-xs" variant="subtle" color="red" disabled={busy || unlocked} aria-label={t('pfb.lists.row.delete', { title })} onClick={onDelete}>{t('common.delete')}</Button>
          </Group>
        </Table.Td>
      )}
    </Table.Tr>
  );
}

export function PfbIPScreen({ api, session, onSaved, onSessionLost }: PfbIPScreenProps) {
  const timeZone = useTimeZone();
  const canWrite = session.capabilities.includes('configuration.write');
  const statusRead = session.capabilities.includes('status.read');
  const [tab, setTab] = useState<Tab>('ipv4');
  const resource = useResource(useCallback(async () => {
    const [lists, scripts, credentials, settings, snapshot] = await Promise.all([api.pfbLists(), api.pfbScripts(), api.pfbCredentials(), api.pfbSettings(), api.config()]);
    return { lists, scripts: scripts.items, credentials: credentials.items, settings, snapshot };
  }, [api]), onSessionLost);
  const status = useResource(useCallback(() => (statusRead ? api.pfbStatus() : Promise.resolve(undefined)), [api, statusRead]), onSessionLost);
  useVisiblePoll(status.refresh, status.data?.updating ? 3_000 : 15_000, statusRead);
  const saved = () => { onSaved(); void resource.reload(); void status.reload(); };

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('pfb.ip.title')}</Title>
          <Text c="dimmed">{t('pfb.ip.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void status.reload(); }}>{t('common.refresh')}</Button>
      </Group>
      <Tabs value={tab} onChange={(value) => setTab(tabs.includes(value as Tab) ? value as Tab : 'ipv4')} keepMounted={false}>
        <Tabs.List>
          <Tabs.Tab value="general">{t('pfb.ip.tab.general')}</Tabs.Tab>
          <Tabs.Tab value="ipv4">{familyName.ipv4}</Tabs.Tab>
          <Tabs.Tab value="ipv6">{familyName.ipv6}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="general" pt="md">
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => (
              <Stack gap="lg">
                <IPSettingsForm key={data.settings?.version ?? '0'} api={api} saved={data.settings} canWrite={canWrite} onSaved={saved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />
                <Paper withBorder p="md"><ScriptsSection api={api} items={data.scripts} lists={data.lists.items.map((i) => i.value)} canWrite={canWrite} onChanged={saved} onSessionLost={onSessionLost} /></Paper>
                <Paper withBorder p="md"><CredentialsSection api={api} items={data.credentials} lists={data.lists.items.map((i) => i.value)} canWrite={canWrite} onChanged={saved} onSessionLost={onSessionLost} /></Paper>
              </Stack>
            )}
          </Loaded>
        </Tabs.Panel>
        {(['ipv4', 'ipv6'] as const).map((family) => (
          <Tabs.Panel key={family} value={family} pt="md">
            {statusRead && status.error && <Alert color="orange" role="alert" title={t('pfb.lists.statusUnavailable')} mb="sm">{status.error}</Alert>}
            <Loaded resource={resource} what={t('pfb.ip.what')}>
              {(data) => (
                <Lists api={api} family={family} data={data} status={status.data} statusRead={statusRead} canWrite={canWrite} timeZone={timeZone}
                  onSaved={saved} onReload={() => void resource.reload()} onSessionLost={onSessionLost} />
              )}
            </Loaded>
          </Tabs.Panel>
        ))}
      </Tabs>
    </Stack>
  );
}

interface ListsData {
  lists: OrderedList<PfbIPList>;
  scripts: Array<SavedObject<PfbScript>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  settings: SavedObject<PfbIPSettings> | null;
  snapshot: Snapshot;
}

function Lists({ api, family, data, status, statusRead, canWrite, timeZone, onSaved, onReload, onSessionLost }: {
  api: ApiClient; family: PfbFamily; data: ListsData; status?: PfbStatus; statusRead: boolean; canWrite: boolean; timeZone: string;
  onSaved(): void; onReload(): void; onSessionLost(): void;
}) {
  const [unlocked, setUnlocked] = useState(false);
  const [editing, setEditing] = useState<SavedObject<PfbIPList> | 'new'>();
  const [deleting, setDeleting] = useState<{ item: SavedObject<PfbIPList>; position: number }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [moved, setMoved] = useState<string[]>();
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 4 } }), useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }));
  const all = data.lists.items;
  const place = data.settings?.value.place ?? pfbDefaultSettings.place;

  async function change(send: () => Promise<unknown>) {
    setBusy(true);
    setError('');
    try {
      await send();
      onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 412) setError(t('pfb.lists.conflict'));
      else reportError(requestError, onSessionLost, setError);
      if (requestError instanceof ApiError && requestError.status === 401) return;
      onReload();
    } finally {
      setMoved(undefined);
      setBusy(false);
    }
  }

  // The family's lists in Core's order. A move saves the whole order, the other family's lists where they were.
  const saved = all.filter((i) => i.value.family === family).map((i) => i.value.id);
  const order = moved ? [...moved, ...saved.filter((id) => !moved.includes(id))] : saved;
  const byID = new Map(all.map((i) => [i.value.id, i]));
  const items = order.flatMap((id) => byID.get(id) ?? []);
  const title = (id: UniqueIdentifier) => byID.get(String(id))?.value.name ?? t('pfb.lists.drag.theList');
  const where = (id: UniqueIdentifier) => t('common.drag.place', { position: order.indexOf(String(id)) + 1, total: order.length });
  const announcements: Announcements = {
    onDragStart: ({ active }) => t('common.drag.start', { item: title(active.id), place: where(active.id) }),
    onDragOver: ({ active, over }) => (over ? t('common.drag.over', { item: title(active.id), place: where(over.id) }) : undefined),
    onDragEnd: ({ active, over }) => (over ? t('common.drag.end', { item: title(active.id), place: where(over.id) }) : t('common.drag.putBack', { item: title(active.id) })),
    onDragCancel: ({ active }) => t('common.drag.cancel', { item: title(active.id), place: where(active.id) }),
  };
  function dropped({ active, over }: DragEndEvent) {
    if (busy || !over || active.id === over.id) return;
    const next = arrayMove(order, order.indexOf(String(active.id)), order.indexOf(String(over.id)));
    setMoved(next);
    let k = 0;
    const whole = all.map((i) => (i.value.family === family ? next[k++] : i.value.id));
    void change(() => api.orderPfbLists(whole, data.lists.version)).then(() => { if (document.activeElement === document.body) document.getElementById(`grip-${active.id}`)?.focus(); });
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <Text size="sm" c="dimmed" maw={640}>{t('pfb.lists.order')}</Text>
        {canWrite && (
          <Group gap="xs">
            <Button size="xs" variant="default" disabled={!unlocked && items.length < 2} leftSection={<EditMark editing={unlocked} />} onClick={() => setUnlocked(!unlocked)}>{t(unlocked ? 'common.done' : 'pfb.lists.editOrder')}</Button>
            <Button size="xs" disabled={unlocked} onClick={() => setEditing('new')}>{t('pfb.list.add', { family: familyName[family] })}</Button>
          </Group>
        )}
      </Group>
      {error && <Alert color="red" role="alert" title={t('pfb.lists.notChanged')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
      {items.length === 0 ? (
        <Alert role="status" title={t('pfb.lists.empty.title', { family: familyName[family] })}>{t(canWrite ? 'pfb.lists.empty.add' : 'pfb.lists.empty.none')}</Alert>
      ) : (
        <>
          {unlocked && <Text c="dimmed" size="sm">{t('pfb.lists.dragHint')}</Text>}
          <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={dropped} accessibility={{ announcements, screenReaderInstructions: { draggable: t('pfb.lists.drag.instructions') } }}>
            <SortableContext items={order} strategy={verticalListSortingStrategy}>
              <ScrollArea>
                <Table className="data-table rules" verticalSpacing="xs" aria-label={t('pfb.lists.table', { family: familyName[family] })}>
                  <Table.Thead><Table.Tr><Table.Th>#</Table.Th><Table.Th>{t('pfb.lists.column.on')}</Table.Th><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.list.action')}</Table.Th><Table.Th>{t('pfb.lists.column.updates')}</Table.Th><Table.Th>{t('pfb.lists.column.state')}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {items.map((item, index) => (
                      <Row key={item.value.id} item={item} position={index + 1} status={status} statusRead={statusRead} canWrite={canWrite} unlocked={unlocked} busy={busy} timeZone={timeZone}
                        onToggle={() => void change(() => api.savePfbList({ ...withoutID(item.value), enabled: !item.value.enabled }, item))}
                        onEdit={() => setEditing(item)} onDelete={() => setDeleting({ item, position: index + 1 })} />
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            </SortableContext>
          </DndContext>
        </>
      )}
      {statusRead && <Text size="sm" c="dimmed">{t('pfb.lists.failuresHint')} <Anchor component={Link} to="/pfblockerng/update">{t('pfb.lists.updateLink')}</Anchor></Text>}
      {editing && (
        <PfbListEditor key={editing === 'new' ? 'new' : editing.value.id} api={api} saved={editing === 'new' ? undefined : editing} family={family}
          index={editing === 'new' ? all.length : all.findIndex((i) => i.value.id === editing.value.id)} snapshot={data.snapshot}
          scripts={data.scripts} credentials={data.credentials} place={place} onClose={() => setEditing(undefined)} onSessionLost={onSessionLost} onAdded={onSaved}
          onSaved={() => { const open = editing; setEditing((current) => (current === open ? undefined : current)); onSaved(); }} />
      )}
      <Modal opened={Boolean(deleting)} onClose={() => { if (!busy) setDeleting(undefined); }} title={t('pfb.list.delete')} centered lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
        <Stack>
          <Text>{t('pfb.delete.confirm', { name: deleting?.item.value.name ?? '' })}</Text>
          <Group justify="flex-end">
            <Button variant="default" disabled={busy} onClick={() => setDeleting(undefined)}>{t('common.cancel')}</Button>
            <Button color="red" loading={busy} onClick={() => { const { item } = deleting!; void change(() => api.deletePfbList(item.value.id, item.version)).then(() => setDeleting(undefined)); }}>{t('pfb.list.delete')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}

function withoutID(list: PfbIPList): Omit<PfbIPList, 'id'> {
  const copy: Partial<PfbIPList> = { ...list };
  delete copy.id;
  return copy as Omit<PfbIPList, 'id'>;
}

// --- The settings of all IP lists

function IPSettingsForm({ api, saved, canWrite, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; saved: SavedObject<PfbIPSettings> | null; canWrite: boolean; onSaved(): void; onConflict(): void; onSessionLost(): void;
}) {
  const s = saved?.value ?? pfbDefaultSettings;
  const [place, setPlace] = useState<PfbPlace>(s.place ?? 'listsFirst');
  const [combined, setCombined] = useState<PfbClass[]>(s.combined ?? []);
  const [checkText, setCheckText] = useState(Boolean(s.checkText));
  const [proxyOn, setProxyOn] = useState(Boolean(s.proxy));
  const [proxyUrl, setProxyUrl] = useState(s.proxy?.url ?? '');
  const [proxyUser, setProxyUser] = useState(s.proxy?.username ?? '');
  const [proxyPassword, setProxyPassword] = useState('');
  const [dropPassword, setDropPassword] = useState(false);
  const [token, setToken] = useState('');
  const [dropToken, setDropToken] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const storedPassword = s.proxy?.password;
  const storedToken = s.ipinfoToken;
  const touched = () => setDone(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    if (proxyOn && !proxyUrl.trim()) { setErrors(new Map([['proxy/url', t('pfb.ipSettings.proxy.check')]])); return; }
    const password = dropPassword ? undefined : secretPayload(proxyPassword, storedPassword, 'pfb_proxy');
    const ipinfo = dropToken ? undefined : secretPayload(token, storedToken, 'pfb_ipinfo');
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      await api.savePfbSettings(settingsPayload(saved?.value ?? null, {
        place, combined: combined.length > 0 ? pfbClasses.filter((c) => combined.includes(c)) : undefined, checkText,
        proxy: proxyOn ? { url: proxyUrl.trim(), ...(proxyUser.trim() ? { username: proxyUser.trim() } : {}), ...(password ? { password } : {}) } : undefined,
        ipinfoToken: ipinfo,
      }), saved?.version ?? '0');
      setDone(true);
      onSaved();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      const fields = settingsErrors(error);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('pfb.settings.what')));
      if (error instanceof ApiError && error.status === 412) onConflict();
    } finally {
      setBusy(false);
    }
  }

  const err = (k: string) => errors.get(k);
  return (
    <form onSubmit={(e) => void submit(e)} noValidate>
      <Stack>
        {failure && <Alert color="red" role="alert" title={t('pfb.settings.notSaved')}>{failure}</Alert>}
        {done && <Alert color="green" role="status" title={t('pfb.settings.saved')} withCloseButton closeButtonLabel={t('common.dismissNotice')} onClose={() => setDone(false)}>{t('pfb.settings.savedText')}</Alert>}
        <Fieldset variant="unstyled" disabled={busy || !canWrite}>
          <Stack>
            <Paper withBorder p="md" component="section" aria-labelledby="pfb-place">
              <Stack gap="sm">
                <Title order={3} size="h5" id="pfb-place">{t('pfb.ipSettings.place.title')}</Title>
                <Text size="sm" c="dimmed">{t('pfb.ipSettings.place.intro')}</Text>
                <Radio.Group value={place} onChange={(v) => { setPlace(pfbPlaces.includes(v as PfbPlace) ? v as PfbPlace : 'listsFirst'); touched(); }} error={err('place')} aria-label={t('pfb.ipSettings.place.title')}>
                  <Stack gap="xs">
                    {pfbPlaces.map((p) => <Radio key={p} value={p} label={t(`pfb.place.${p}`)} description={t(`pfb.place.${p}.help`)} />)}
                  </Stack>
                </Radio.Group>
                {place !== 'listsFirst' && <Alert color="yellow" role="status" title={t('pfb.list.place.title')}>{t('pfb.ipSettings.place.warning')}</Alert>}
                <Text size="sm" c="dimmed">{t('pfb.ipSettings.place.permit')}</Text>
              </Stack>
            </Paper>
            <Paper withBorder p="md" component="section" aria-labelledby="pfb-combined">
              <Stack gap="sm">
                <Title order={3} size="h5" id="pfb-combined">{t('pfb.ipSettings.combined.title')}</Title>
                <Text size="sm" c="dimmed">{t('pfb.ipSettings.combined.intro')}</Text>
                <Checkbox.Group value={combined} onChange={(v) => { setCombined(v as PfbClass[]); touched(); }} error={err('combined')} aria-label={t('pfb.ipSettings.combined.title')}>
                  <Group gap="md">{pfbClasses.map((c) => <Checkbox key={c} value={c} label={t(`pfb.class.${c}`)} />)}</Group>
                </Checkbox.Group>
              </Stack>
            </Paper>
            <Paper withBorder p="md" component="section" aria-labelledby="pfb-ip-downloads">
              <Stack gap="sm">
                <Title order={3} size="h5" id="pfb-ip-downloads">{t('pfb.ipSettings.downloads')}</Title>
                <Switch label={t('pfb.ipSettings.checkText.label')} description={t('pfb.ipSettings.checkText.help')} checked={checkText} error={err('checkText')} onChange={(e) => { setCheckText(e.currentTarget.checked); touched(); }} />
                <Switch label={t('pfb.ipSettings.proxy.label')} description={t('pfb.ipSettings.proxy.help')} checked={proxyOn} onChange={(e) => { setProxyOn(e.currentTarget.checked); touched(); }} />
                {proxyOn && (
                  <Stack gap="xs" pl="xl">
                    <TextInput label={t('pfb.ipSettings.proxy.url')} description={t('pfb.ipSettings.proxy.urlHelp')} required classNames={{ input: 'mono-input' }} maxLength={512} placeholder={examples.proxy}
                      value={proxyUrl} error={err('proxy/url') ?? err('proxy')} onChange={(e) => { setProxyUrl(e.currentTarget.value); touched(); }} />
                    <TextInput label={t('pfb.ipSettings.proxy.username')} maxLength={256} value={proxyUser} error={err('proxy/username')} onChange={(e) => { setProxyUser(e.currentTarget.value); touched(); }} />
                    <SecretField label={t('common.password')} stored={Boolean(storedPassword?.isSet)} unresolved={Boolean(storedPassword?.unresolved)} value={proxyPassword} dropped={dropPassword} error={err('proxy/password')}
                      onChange={(v) => { setProxyPassword(v); setDropPassword(false); touched(); }} onDrop={() => { setDropPassword(!dropPassword); setProxyPassword(''); touched(); }} />
                  </Stack>
                )}
              </Stack>
            </Paper>
            <Paper withBorder p="md" component="section" aria-labelledby="pfb-asn">
              <Stack gap="sm">
                <Title order={3} size="h5" id="pfb-asn">{t('pfb.ipSettings.asn.title')}</Title>
                <Text size="sm" c="dimmed">{t('pfb.ipSettings.asn.intro')}</Text>
                <SecretField label={t('pfb.ipSettings.asn.token')} stored={Boolean(storedToken?.isSet)} unresolved={Boolean(storedToken?.unresolved)} value={token} dropped={dropToken} error={err('ipinfoToken')}
                  onChange={(v) => { setToken(v); setDropToken(false); touched(); }} onDrop={() => { setDropToken(!dropToken); setToken(''); touched(); }} />
              </Stack>
            </Paper>
          </Stack>
        </Fieldset>
        {canWrite ? <Group justify="flex-end"><Button type="submit" loading={busy}>{t('common.save')}</Button></Group> : <Text size="sm" c="dimmed">{t('pfb.settings.readOnly')}</Text>}
      </Stack>
    </form>
  );
}

// A secret that is written only: blank keeps the stored value, and a stored one can be removed.
function SecretField({ label, stored, unresolved, value, dropped, error, onChange, onDrop }: {
  label: string; stored: boolean; unresolved: boolean; value: string; dropped: boolean; error?: string; onChange(value: string): void; onDrop(): void;
}) {
  return (
    <Stack gap={4}>
      {unresolved && <Text size="xs" c="orange">{t('pfb.secret.unresolved')}</Text>}
      <Group gap="xs" align="flex-end" wrap="wrap">
        <PasswordInput className="grow" label={label} autoComplete="new-password" disabled={dropped} placeholder={stored ? t('pfb.secret.keep') : undefined} value={value} error={error}
          onChange={(e) => onChange(e.currentTarget.value)} />
        {stored && <Button size="xs" variant="subtle" color={dropped ? 'gray' : 'red'} onClick={onDrop}>{t(dropped ? 'pfb.secret.keepIt' : 'pfb.secret.remove')}</Button>}
      </Group>
      {dropped && <Text size="xs" c="dimmed">{t('pfb.secret.removed')}</Text>}
    </Stack>
  );
}
