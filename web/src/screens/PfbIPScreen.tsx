import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import {
  ActionIcon, Alert, Anchor, Badge, Button, Checkbox, Group, Modal, Paper, Radio, ScrollArea, Stack, Switch, Table, Tabs, Text, Title,
} from '@mantine/core';
import { useCallback, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, reportError } from '../api';
import { engineText, t } from '../i18n';
import {
  familyName, latestCheck, pfbClasses, pfbDefaultSettings, pfbPlaces, secretPayload,
  type PfbClass, type PfbCredentials, type PfbFamily, type PfbIPList, type PfbIPSettings, type PfbPlace, type PfbScript, type PfbStatus,
} from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { OrderedList, SavedObject, Session, Snapshot } from '../types';
import { usePfbSettingsForm, type LoadedSettings } from '../pfbSettingsForm';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';
import { EditMark, Grip } from './Marks';
import { PfbListEditor } from './PfbListEditor';
import { CredentialsSection, ScriptsSection } from './PfbScriptsCredentials';
import { SecretField, SettingsFrame } from './PfbSettingsForm';

interface PfbIPScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = 'general' | PfbFamily;
const tabs: Tab[] = ['general', 'ipv4', 'ipv6'];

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
  const readSeq = useRef(0);
  const resource = useResource(useCallback(async () => {
    const seq = ++readSeq.current;
    const [lists, scripts, credentials, saved, snapshot] = await Promise.all([api.pfbLists(), api.pfbScripts(), api.pfbCredentials(), api.pfbSettings(), api.config()]);
    return { lists, scripts: scripts.items, credentials: credentials.items, settings: { saved, seq } satisfies LoadedSettings, snapshot };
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
                <IPSettingsForm api={api} loaded={data.settings} readSeq={readSeq} canWrite={canWrite} onSaved={saved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />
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
  settings: LoadedSettings;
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
  const place = data.settings.saved?.value.place ?? pfbDefaultSettings.place;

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

interface IPDraft { place: PfbPlace; combined: PfbClass[]; token: string; dropToken: boolean }

function ipDraftOf(s: PfbIPSettings | null): IPDraft {
  return { place: s?.place ?? 'listsFirst', combined: s?.combined ?? [], token: '', dropToken: false };
}

function IPSettingsForm({ api, loaded, readSeq, canWrite, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; onSaved(): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: ipDraftOf, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  const storedToken = saved?.ipinfoToken;
  const change = () => ({
    place: draft.place,
    combined: draft.combined.length > 0 ? pfbClasses.filter((c) => draft.combined.includes(c)) : undefined,
    ipinfoToken: draft.dropToken ? undefined : secretPayload(draft.token, storedToken, 'pfb_ipinfo'),
  });
  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.ipSettings.save')} onSubmit={(e) => void form.submit(e, () => new Map(), change)}>
      <Stack>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-place">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-place">{t('pfb.ipSettings.place.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.place.intro')}</Text>
            <Radio.Group value={draft.place} onChange={(v) => patch({ place: pfbPlaces.includes(v as PfbPlace) ? v as PfbPlace : 'listsFirst' })} error={err('place')} aria-label={t('pfb.ipSettings.place.title')}>
              <Stack gap="xs">
                {pfbPlaces.map((p) => <Radio key={p} value={p} label={t(`pfb.place.${p}`)} description={t(`pfb.place.${p}.help`)} />)}
              </Stack>
            </Radio.Group>
            {draft.place !== 'listsFirst' && <Alert color="yellow" role="status" title={t('pfb.list.place.title')}>{t('pfb.ipSettings.place.warning')}</Alert>}
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.place.permit')}</Text>
          </Stack>
        </Paper>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-combined">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-combined">{t('pfb.ipSettings.combined.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.combined.intro')}</Text>
            <Checkbox.Group value={draft.combined} onChange={(v) => patch({ combined: v as PfbClass[] })} error={err('combined')} aria-label={t('pfb.ipSettings.combined.title')}>
              <Group gap="md">{pfbClasses.map((c) => <Checkbox key={c} value={c} label={t(`pfb.class.${c}`)} />)}</Group>
            </Checkbox.Group>
          </Stack>
        </Paper>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-asn">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-asn">{t('pfb.ipSettings.asn.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.asn.intro')}</Text>
            <SecretField label={t('pfb.ipSettings.asn.token')} stored={storedToken} value={draft.token} dropped={draft.dropToken} error={err('ipinfoToken')}
              onChange={(token) => patch({ token, dropToken: false })} onDrop={() => patch({ dropToken: !draft.dropToken, token: '' })} />
          </Stack>
        </Paper>
      </Stack>
    </SettingsFrame>
  );
}
