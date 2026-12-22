import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import {
  ActionIcon, Alert, Badge, Button, Checkbox, Group, Paper, Radio, ScrollArea, Stack, Switch, Table, Tabs, Text, Title,
} from '@mantine/core';
import { useCallback, useRef, useState } from 'react';
import { ApiClient, ApiError, reportError } from '../api';
import { engineText, locale, t } from '../i18n';
import {
  combinedEntries, familyName, latestCheck, listDraftOf, listFigures, listPayload, pfbActions, pfbClasses, pfbDefaultSettings, pfbEvery, pfbPlaces, secretPayload,
  type PfbClass, type PfbCredentials, type PfbFamily, type PfbIPList, type PfbIPSettings, type PfbPlace, type PfbScript, type PfbStatus,
} from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { FirewallCounters, OrderedList, SavedObject, Session, Snapshot } from '../types';
import { usePfbSettingsForm, type LoadedSettings } from '../pfbSettingsForm';
import { usePolledResource, useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';
import { EditMark, Grip } from './Marks';
import { PfbListEditor } from './PfbListEditor';
import { DeleteModal, ScriptsSection } from './PfbScriptsCredentials';
import { CounterFigures } from './FirewallCounters';
import { Linked, SecretField, SettingsFrame } from './PfbSettingsForm';

interface PfbIPScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = 'general' | PfbFamily;
const tabs: Tab[] = ['general', 'ipv4', 'ipv6'];

const actionColor: Record<string, string> = { deny: 'red', permit: 'green', match: 'blue', alias: 'gray' };

// What the page knows of one list's content: whether it is in force and how far, and what failed. It infers no time:
// Core's check time is the only one it shows.
function ListState({ list, status, statusRead, timeZone }: { list: PfbIPList; status?: PfbStatus; statusRead: boolean; timeZone: string }) {
  // Whether a list saved as off still works is the status's to say, as for one that is on.
  if (!statusRead) return null;
  if (!status) return <Text size="sm" c="dimmed">{t('pfb.lists.state.unknown')}</Text>;
  const live = (status.lists ?? []).some((l) => l?.id === list.id);
  if (!list.enabled) return <Text size="sm" c="dimmed">{t(live ? 'pfb.lists.state.offPending' : 'pfb.lists.state.off')}</Text>;
  const failures = (status.failures ?? []).filter((f) => f?.id === list.id);
  const checked = latestCheck(status, list.id);
  const first = !status.update && !checked; // a running Update proves nothing either way
  return (
    <Stack gap={2}>
      {!live ? <Text size="sm">{status.applyPending ? t('pfb.lists.state.confirm') : <Linked text={(place) => t('pfb.lists.state.notApplied', { place })} to="/changes" place={t('nav.changes')} />}</Text>
        : first ? <Text size="sm">{t('pfb.lists.state.first')}</Text> : (
          <>
            {status.waiting && <Text size="sm">{t('pfb.lists.state.waits')}</Text>}
            {checked ? <Text size="sm" className="tabular">{t('pfb.lists.state.checked', { time: formatTimestamp(checked, timeZone) })}</Text>
              : !status.waiting && failures.length === 0 && <Text size="sm">{t('pfb.lists.state.inEffect')}</Text>}
          </>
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

const number = new Intl.NumberFormat(locale);

// InFirewall is what the firewall's set of the list holds now and what its rules matched. A list the loaded rules do
// not hold has neither yet: it is off, or not applied.
function InFirewall({ list, counters }: { list: PfbIPList; counters: FirewallCounters }) {
  const f = listFigures(counters, list);
  if (!f) return null;
  if (!f.held) return <Text size="sm" c="dimmed">{t(list.enabled ? 'pfb.lists.firewall.notHeld' : 'pfb.lists.firewall.off')}</Text>;
  return (
    <Stack gap={2}>
      <Text size="sm" className="tabular">{f.entries === null ? t('pfb.lists.firewall.entriesUnknown') : t('pfb.lists.firewall.entries', { count: f.entries, number: number.format(f.entries) })}</Text>
      {f.hits ? <CounterFigures count={f.hits} blocked={false} /> : <Text size="xs" c="dimmed">{t('pfb.lists.noRule')}</Text>}
      {f.hits && f.sinceLoad && <Text size="xs" c="dimmed">{t('pfb.lists.firewall.sinceLoad')}</Text>}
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

function Row({ item, position, status, statusRead, canWrite, unlocked, busy, timeZone, counters, onToggle, onEdit, onDelete }: {
  item: SavedObject<PfbIPList>; position: number; status?: PfbStatus; statusRead: boolean; canWrite: boolean; unlocked: boolean; busy: boolean; timeZone: string; counters?: FirewallCounters;
  onToggle(): void; onEdit(): void; onDelete(): void;
}) {
  const list = item.value;
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: list.id, disabled: !unlocked || busy });
  const title = t('pfb.lists.row.title', { position, name: list.name });
  const action = pfbActions.includes(list.action) ? list.action : 'alias';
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
        <Badge variant="light" color={actionColor[action]}>{t(`pfb.action.${action}`)}</Badge>
        <Text size="xs" c="dimmed">{directions(list)}</Text>
      </Table.Td>
      <Table.Td data-label={t('pfb.lists.column.updates')}>
        <Text size="sm">{every && pfbEvery.includes(every) ? t(`pfb.every.${every}`) : '—'}</Text>
        <Text size="xs" c="dimmed">{t('pfb.lists.feeds', { count: (list.feeds ?? []).length })}{list.entries?.trim() ? ` · ${t('pfb.lists.ownEntries')}` : ''}</Text>
      </Table.Td>
      <Table.Td data-label={t('pfb.lists.column.state')}><ListState list={list} status={status} statusRead={statusRead} timeZone={timeZone} /></Table.Td>
      {counters && <Table.Td data-label={t('pfb.lists.column.firewall')}><InFirewall list={list} counters={counters} /></Table.Td>}
      <Table.Td className="rule-actions">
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
  // What the firewall holds of each list and what its rules matched. Each read runs the realizer, which counts a set's
  // entries again only when the Outpost replaced its file.
  const counters = usePolledResource(useCallback(() => (statusRead ? api.ruleCounters() : Promise.resolve(undefined)), [api, statusRead]), onSessionLost, 15_000);
  const saved = async () => { onSaved(); await Promise.all([resource.reload(), status.reload()]); };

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
          {(['ipv4', 'ipv6'] as const).map((family) => {
            const count = resource.data?.lists.items.filter((i) => i.value.family === family).length;
            return <Tabs.Tab key={family} value={family}>{count === undefined ? familyName[family] : t('pfb.ip.tab.lists', { family: familyName[family], count })}</Tabs.Tab>;
          })}
        </Tabs.List>
        <Tabs.Panel value="general" pt="md">
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => (
              <Stack gap="lg">
                <IPSettingsForm api={api} loaded={data.settings} readSeq={readSeq} canWrite={canWrite} counters={counters.data} onSaved={() => void saved()} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />
                <Paper withBorder p="md"><ScriptsSection api={api} items={data.scripts} lists={data.lists.items.map((i) => i.value)} canWrite={canWrite} onChanged={() => void saved()} onSessionLost={onSessionLost} /></Paper>
                <Text size="sm" c="dimmed"><Linked text={(place) => t('pfb.ip.credentialsMoved', { place })} to="/pfblockerng/feeds" place={t('pfb.page.feedsCredentials')} /></Text>
              </Stack>
            )}
          </Loaded>
        </Tabs.Panel>
        {(['ipv4', 'ipv6'] as const).map((family) => (
          <Tabs.Panel key={family} value={family} pt="md">
            {statusRead && status.error && <Alert color="orange" role="alert" title={t('pfb.lists.statusUnavailable')} mb="sm">{status.error}</Alert>}
            <Loaded resource={resource} what={t('pfb.ip.what')}>
              {(data) => (
                <Lists api={api} family={family} data={data} status={status.data} statusRead={statusRead} statusPending={status.loading && !status.data} canWrite={canWrite} timeZone={timeZone} counters={counters.data}
                  onSaved={saved} onReload={resource.reload} onGeneral={() => setTab('general')} onSessionLost={onSessionLost} />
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

function Lists({ api, family, data, status, statusRead, statusPending, canWrite, timeZone, counters, onSaved, onReload, onGeneral, onSessionLost }: {
  api: ApiClient; family: PfbFamily; data: ListsData; status?: PfbStatus; statusRead: boolean; statusPending: boolean; canWrite: boolean; timeZone: string; counters?: FirewallCounters;
  onSaved(): Promise<void>; onReload(): Promise<void>; onGeneral(): void; onSessionLost(): void;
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
      // The rows show what was saved once the page has read it, not the order or state before.
      await onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 412) setError(t('pfb.lists.conflict'));
      else reportError(requestError, onSessionLost, setError);
      if (requestError instanceof ApiError && requestError.status === 401) return;
      await onReload();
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
    const from = order.indexOf(String(active.id));
    const to = over ? order.indexOf(String(over.id)) : -1;
    // A row that a read took away during the drag moves nothing.
    if (busy || from < 0 || to < 0 || from === to) return;
    const next = arrayMove(order, from, to);
    setMoved(next);
    let k = 0;
    const whole = all.map((i) => (i.value.family === family ? next[k++] : i.value.id));
    void change(() => api.orderPfbLists(whole, data.lists.version)).then(() => { if (document.activeElement === document.body) document.getElementById(`grip-${active.id}`)?.focus(); });
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <Text size="sm" c="dimmed" maw={640}><Linked text={(place) => t('pfb.lists.order', { place })} onClick={onGeneral} place={t('pfb.page.ipGeneral')} /></Text>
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
                  <Table.Thead><Table.Tr><Table.Th>#</Table.Th><Table.Th>{t('pfb.lists.column.on')}</Table.Th><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.list.action')}</Table.Th><Table.Th>{t('pfb.lists.column.updates')}</Table.Th><Table.Th>{t('pfb.lists.column.state')}</Table.Th>{counters && <Table.Th>{t('pfb.lists.column.firewall')}</Table.Th>}<Table.Th>{t('common.actions')}</Table.Th></Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {items.map((item, index) => (
                      <Row key={item.value.id} item={item} position={index + 1} status={status} statusRead={statusRead && !statusPending} canWrite={canWrite} unlocked={unlocked} busy={busy} timeZone={timeZone} counters={counters}
                        onToggle={() => void change(() => api.savePfbList({ ...listPayload(listDraftOf(item.value, family)), enabled: !item.value.enabled }, item))}
                        onEdit={() => setEditing(item)} onDelete={() => setDeleting({ item, position: index + 1 })} />
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            </SortableContext>
          </DndContext>
        </>
      )}
      {counters && items.length > 0 && <Text size="sm" c="dimmed">{t('pfb.lists.firewallHint')}</Text>}
      <Text size="sm" c="dimmed">{statusRead ? <Linked text={(place) => t('pfb.lists.failuresHint', { place })} to="/pfblockerng/update" place={t('page.pfblockerng.update')} /> : t('pfb.update.noStatus')}</Text>
      {editing && (
        <PfbListEditor key={editing === 'new' ? 'new' : editing.value.id} api={api} saved={editing === 'new' ? undefined : editing} family={family}
          index={editing === 'new' ? all.length : all.findIndex((i) => i.value.id === editing.value.id)} snapshot={data.snapshot}
          scripts={data.scripts} credentials={data.credentials} place={place} readOnly={!canWrite} onClose={() => setEditing(undefined)} onConflict={() => void onReload()} onSessionLost={onSessionLost} onAdded={() => void onSaved()}
          onSaved={() => { const open = editing; setEditing((current) => (current === open ? undefined : current)); void onSaved(); }} />
      )}
      <DeleteModal name={deleting?.item.value.name} busy={busy} title={t('pfb.list.delete')} onCancel={() => setDeleting(undefined)}
        onConfirm={() => { const { item } = deleting!; void change(() => api.deletePfbList(item.value.id, item.version)).then(() => setDeleting(undefined)); }} />
    </Stack>
  );
}

// --- The settings of all IP lists

interface IPDraft { place: PfbPlace; combined: PfbClass[]; token: string; dropToken: boolean }

function ipDraftOf(s: PfbIPSettings | null): IPDraft {
  return { place: s?.place ?? pfbDefaultSettings.place, combined: s?.combined ?? [], token: '', dropToken: false };
}

function IPSettingsForm({ api, loaded, readSeq, canWrite, counters, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; counters?: FirewallCounters; onSaved(): void; onConflict(): void; onSessionLost(): void;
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
            <Text size="sm" c="dimmed"><Linked text={(place) => t('pfb.ipSettings.place.permit', { place })} to="/firewall/rules" place={t('pfb.page.rules')} /></Text>
          </Stack>
        </Paper>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-combined">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-combined">{t('pfb.ipSettings.combined.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.combined.intro')}</Text>
            <Checkbox.Group value={draft.combined} onChange={(v) => patch({ combined: v as PfbClass[] })} error={err('combined')} aria-label={t('pfb.ipSettings.combined.title')}>
              <Group gap="md" align="flex-start">{pfbClasses.map((c) => {
                // What the firewall holds of a combined list that is made now: entries per family, as known.
                const held = combinedEntries(counters, c).map((e) => t('pfb.ipSettings.combined.entries', { family: familyName[e.family], entries: e.entries === null ? t('pfb.ipSettings.combined.unknown') : number.format(e.entries) }));
                return <Checkbox key={c} value={c} label={t(`pfb.class.${c}`)} description={held.length > 0 ? held.join(' · ') : undefined} />;
              })}</Group>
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
