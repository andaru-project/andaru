import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import {
  ActionIcon, Alert, Badge, Button, Checkbox, Group, NativeSelect, Paper, Radio, ScrollArea, Stack, Switch, Table, Tabs, Text, TextInput, Title,
} from '@mantine/core';
import { useCallback, useRef, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';
import { ApiClient, ApiError, reportError } from '../api';
import { engineText, t } from '../i18n';
import {
  countryDataFailure, hasCountryAccess, listFailures,
  actionColor, limitOptions, combinedEntries, dropRowErrors, pfbDefaultReputation, reputationLimits, directions, entriesText, familyName, latestCheck, listDraftOf, listFigures, listPayload, pfbActions, pfbClasses, pfbDefaultSettings, pfbPlaces, secretPayload,
  type PfbClass, type PfbCredentials, type PfbReputation, type PfbFailure, type PfbFamily, type PfbFeed, type PfbIPList, type PfbIPSettings, type PfbPlace, type PfbScript, type PfbStatus,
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
import { Linked, SecretField, SettingsFrame, Toggle } from './PfbSettingsForm';
import { CountryPicker } from './PfbCountries';
import { countryNames, someNames } from '../pfbCountries';
import { UnlocksSection } from './PfbUnlocks';
import { newRowKey } from '../dhcpEdit';

interface PfbIPScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = 'general' | 'geoip' | 'reputation' | PfbFamily;
const tabs: Tab[] = ['general', 'geoip', 'reputation', 'ipv4', 'ipv6'];

// failedPart is what failed of a list: a feed or some of its countries or AS numbers, or the list itself.
function failedPart(f: PfbFailure): string {
  if (f.kind === 'feed') return t('pfb.lists.state.feed', { feed: f.name });
  if (f.kind === 'country') return countryNames(f.refs ?? [], 3);
  return f.kind === 'asn' ? someNames(f.refs ?? [], 3) : t('pfb.failures.wholeList');
}

// What the page knows of one list's content: whether it is in force and how far, and what failed. It infers no time:
// Core's check time is the only one it shows.
function ListState({ list, status, statusRead, timeZone }: { list: PfbIPList; status?: PfbStatus; statusRead: boolean; timeZone: string }) {
  // Whether a list saved as off still works is the status's to say, as for one that is on.
  if (!statusRead) return null;
  if (!status) return <Text size="sm" c="dimmed">{t('pfb.lists.state.unknown')}</Text>;
  const live = (status.lists ?? []).some((l) => l?.id === list.id);
  if (!list.enabled) return <Text size="sm" c="dimmed">{t(live ? 'pfb.lists.state.offPending' : 'pfb.lists.state.off')}</Text>;
  const failures = listFailures(status, list);
  const checked = latestCheck(status, list);
  const first = !status.update && !checked; // a running Update proves nothing either way
  return (
    <Stack gap={2}>
      {!live ? <Text size="sm">{status.applyPending ? t('pfb.lists.state.confirm') : <Linked text={(place) => t('pfb.lists.state.notApplied', { place })} to="/changes" place={t('nav.changes')} />}</Text>
        : first ? <Text size="sm">{t('pfb.lists.state.first')}</Text> : (
          <>
            {status.waiting && <Text size="sm">{t(status.applyPending ? 'pfb.lists.state.confirm' : 'pfb.lists.state.waits')}</Text>}
            {checked ? <Text size="sm" className="tabular">{t('pfb.lists.state.checked', { time: formatTimestamp(checked, timeZone) })}</Text>
              : !status.waiting && failures.length === 0 && <Text size="sm">{t('pfb.lists.state.inEffect')}</Text>}
          </>
        )}
      {failures.map((f, i) => (
        <Stack key={`${f.kind}/${f.id}/${i}`} gap={0}>
          <Group gap={4} wrap="wrap">
            <Badge size="xs" variant="light" color="red">{t('pfb.lists.state.failed')}</Badge>
            <Text size="xs" c="dimmed">{failedPart(f)}</Text>
            {f.since && <Text size="xs" c="dimmed" className="tabular">{t('pfb.lists.state.since', { time: formatTimestamp(f.since, timeZone) })}</Text>}
          </Group>
          <Text size="xs">{f.reason ? engineText(f.reason) : t('pfb.failures.noReason')}</Text>
        </Stack>
      ))}
    </Stack>
  );
}

// InFirewall is what the firewall's set of the list holds now and what its rules matched. A list the loaded rules do
// not hold has neither yet: it is off, or not applied.
function InFirewall({ list, counters }: { list: PfbIPList; counters: FirewallCounters }) {
  const f = listFigures(counters, list);
  if (!f) return null;
  if (!f.held) return <Text size="sm" c="dimmed">{t(list.enabled ? 'pfb.lists.firewall.notHeld' : 'pfb.lists.firewall.off')}</Text>;
  return (
    <Stack gap={2}>
      <Text size="sm" className="tabular">{entriesText(f.entries)}</Text>
      {/* An Alias list has no rule, which its action already says. */}
      {f.hits && <CounterFigures count={f.hits} blocked={false} />}
      {f.hits && f.sinceLoad && <Text size="xs" c="dimmed">{t('pfb.lists.firewall.sinceLoad')}</Text>}
    </Stack>
  );
}

// contents says what a list is made of: feeds, countries and AS numbers, those that are off left out.
function contents(list: PfbIPList): string {
  const count = (kind: string) => (list.entries ?? []).filter((e) => e.kind === kind && e.enabled).length;
  const [feeds, countries, asns] = ['feed', 'country', 'asn'].map(count);
  return [
    feeds > 0 || countries + asns === 0 ? t('pfb.lists.feeds', { count: feeds }) : '',
    countries > 0 ? t('pfb.lists.countries', { count: countries }) : '',
    asns > 0 ? t('pfb.lists.asns', { count: asns }) : '',
  ].filter(Boolean).join(' · ');
}

function Row({ item, position, status, statusRead, canWrite, unlocked, busy, timeZone, counters, onToggle, onEdit, onDelete }: {
  item: SavedObject<PfbIPList>; position: number; status?: PfbStatus; statusRead: boolean; canWrite: boolean; unlocked: boolean; busy: boolean; timeZone: string; counters?: FirewallCounters;
  onToggle(): void; onEdit(): void; onDelete(): void;
}) {
  const list = item.value;
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: list.id, disabled: !unlocked || busy });
  const title = t('pfb.lists.row.title', { position, name: list.name });
  const action = pfbActions.includes(list.action) ? list.action : 'alias';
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
      <Table.Td data-label={t('pfb.list.entries')}><Text size="sm">{contents(list)}</Text></Table.Td>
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
  // Firewall › Rules links to a list as ?family=<family>&list=<id>: its tab, with its editor open once, not again when
  // the tab is left and shown again.
  const [search] = useSearchParams();
  const [linked, setLinked] = useState(() => search.get('list') ?? undefined);
  const [tab, setTab] = useState<Tab>(() => (search.get('family') === 'ipv6' ? 'ipv6' : 'ipv4'));
  const readSeq = useRef(0);
  const resource = useResource(useCallback(async () => {
    const seq = ++readSeq.current;
    const [lists, feeds, scripts, credentials, saved, snapshot] = await Promise.all([api.pfbLists(), api.pfbFeeds(), api.pfbScripts(), api.pfbCredentials(), api.pfbSettings(), api.config()]);
    return { lists, feeds: feeds.items, scripts: scripts.items, credentials: credentials.items, settings: { saved, seq } satisfies LoadedSettings, snapshot };
  }, [api]), onSessionLost);
  const status = useResource(useCallback(() => (statusRead ? api.pfbStatus() : Promise.resolve(undefined)), [api, statusRead]), onSessionLost);
  useVisiblePoll(status.refresh, status.data?.updating ? 3_000 : 15_000, statusRead);
  // What the firewall holds of each list and what its rules matched. Each read runs the realizer, which counts the lines
  // of each set's file.
  const counters = usePolledResource(useCallback(() => (statusRead ? api.ruleCounters() : Promise.resolve(undefined)), [api, statusRead]), onSessionLost, 15_000);
  const unlocks = useRef<{ reload(): void }>(null); // there on General only
  const saved = async () => { onSaved(); await Promise.all([resource.reload(), status.reload()]); };
  // What a settings save answered stands on every tab until a read made after it lands: a form shown in between
  // starts from it, not from the read before the save.
  const [answer, setAnswer] = useState<LoadedSettings>();
  const settingsOf = (read: LoadedSettings) => (answer && read.seq <= answer.seq ? answer : read);
  const settingsSaved = (settings: LoadedSettings) => { setAnswer(settings); void saved(); };

  const statusFailed = statusRead && status.error && <Alert color="orange" role="alert" title={t('pfb.lists.statusUnavailable')} mb="sm">{status.error}</Alert>;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('pfb.ip.title')}</Title>
          <Text c="dimmed">{t('pfb.ip.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void status.reload(); void counters.reload(); unlocks.current?.reload(); }}>{t('common.refresh')}</Button>
      </Group>
      <Tabs className="addon-settings-tabs" value={tab} onChange={(value) => { setLinked(undefined); setTab(tabs.includes(value as Tab) ? value as Tab : 'ipv4'); }} keepMounted={false}>
        <Tabs.List>
          <Tabs.Tab value="general">{t('pfb.ip.tab.general')}</Tabs.Tab>
          {(['ipv4', 'ipv6'] as const).map((family) => {
            const count = resource.data?.lists.items.filter((i) => i.value.family === family).length;
            return <Tabs.Tab key={family} value={family}>{count === undefined ? familyName[family] : t('pfb.ip.tab.lists', { family: familyName[family], count })}</Tabs.Tab>;
          })}
          <Tabs.Tab value="geoip">{t('pfb.ip.tab.geoip')}</Tabs.Tab>
          <Tabs.Tab value="reputation">{t('pfb.ip.tab.reputation')}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="general" pt="md">
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => (
              <Stack gap="lg">
                <UnlocksSection ref={unlocks} api={api} canChange={session.capabilities.includes('configuration.apply')} onSessionLost={onSessionLost} />
                <IPSettingsForm api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} counters={counters.data} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />
                <Paper withBorder p="md"><ScriptsSection api={api} items={data.scripts} feeds={data.feeds} canWrite={canWrite} onChanged={() => void saved()} onSessionLost={onSessionLost} /></Paper>
                <Text size="sm" c="dimmed"><Linked text={(place) => t('pfb.ip.credentialsMoved', { place })} to="/pfblockerng/feeds?tab=credentials" place={t('pfb.page.feedsCredentials')} /></Text>
              </Stack>
            )}
          </Loaded>
        </Tabs.Panel>
        <Tabs.Panel value="geoip" pt="md">
          {statusFailed}
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => <GeoIPForm api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} status={status.data} timeZone={timeZone} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />}
          </Loaded>
        </Tabs.Panel>
        <Tabs.Panel value="reputation" pt="md">
          {statusFailed}
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => <ReputationForm api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} status={status.data} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />}
          </Loaded>
        </Tabs.Panel>
        {(['ipv4', 'ipv6'] as const).map((family) => (
          <Tabs.Panel key={family} value={family} pt="md">
            {statusFailed}
            {counters.error && counters.data && <Alert color="orange" role="alert" title={t('common.countersStale')} mb="sm">{counters.error}</Alert>}
            <Loaded resource={resource} what={t('pfb.ip.what')}>
              {(data) => (
                <Lists api={api} family={family} data={{ ...data, settings: settingsOf(data.settings) }} status={status.data} statusRead={statusRead} statusPending={status.loading && !status.data} canWrite={canWrite} timeZone={timeZone} counters={counters.data} open={tab === search.get('family') ? linked : undefined}
                  onSaved={saved} onReload={resource.reload} onGeneral={() => { setLinked(undefined); setTab('general'); }} onSessionLost={onSessionLost} />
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
  feeds: Array<SavedObject<PfbFeed>>;
  scripts: Array<SavedObject<PfbScript>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  settings: LoadedSettings;
  snapshot: Snapshot;
}

function Lists({ api, family, data, status, statusRead, statusPending, canWrite, timeZone, counters, open, onSaved, onReload, onGeneral, onSessionLost }: {
  api: ApiClient; family: PfbFamily; data: ListsData; status?: PfbStatus; statusRead: boolean; statusPending: boolean; canWrite: boolean; timeZone: string; counters?: FirewallCounters; open?: string;
  onSaved(): Promise<void>; onReload(): Promise<void>; onGeneral(): void; onSessionLost(): void;
}) {
  const [unlocked, setUnlocked] = useState(false);
  const [editing, setEditing] = useState<SavedObject<PfbIPList> | 'new' | undefined>(() => data.lists.items.find((i) => i.value.id === open && i.value.family === family));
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
                  <Table.Thead><Table.Tr><Table.Th>#</Table.Th><Table.Th>{t('pfb.lists.column.on')}</Table.Th><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.list.action')}</Table.Th><Table.Th>{t('pfb.list.entries')}</Table.Th><Table.Th>{t('pfb.lists.column.state')}</Table.Th>{counters && <Table.Th>{t('pfb.lists.column.firewall')}</Table.Th>}<Table.Th>{t('common.actions')}</Table.Th></Table.Tr></Table.Thead>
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
          lists={all} feeds={data.feeds} scripts={data.scripts} credentials={data.credentials} place={place} countryAccess={hasCountryAccess(data.settings.saved?.value)} readOnly={!canWrite} onClose={() => setEditing(undefined)} onConflict={() => void onReload()} onSessionLost={onSessionLost} onAdded={() => void onSaved()}
          onSaved={() => { const open = editing; setEditing((current) => (current === open ? undefined : current)); void onSaved(); }} />
      )}
      <DeleteModal name={deleting?.item.value.name} busy={busy} title={t('pfb.list.delete')} onCancel={() => setDeleting(undefined)}
        onConfirm={() => { const { item } = deleting!; void change(() => api.deletePfbList(item.value.id, item.version)).then(() => setDeleting(undefined)); }} />
    </Stack>
  );
}

// --- The settings of all IP lists

interface SuppressedDraft { key: number; address: string; description: string }
interface IPDraft {
  place: PfbPlace; combined: PfbClass[]; token: string; dropToken: boolean;
  suppression: boolean; suppressed: SuppressedDraft[]; limitV4: number; limitV6: number; killStates: boolean;
}

function ipDraftOf(s: PfbIPSettings | null): IPDraft {
  return {
    place: s?.place ?? pfbDefaultSettings.place, combined: s?.combined ?? [], token: '', dropToken: false,
    suppression: s?.suppression ?? pfbDefaultSettings.suppression,
    suppressed: (s?.suppressed ?? []).map((e) => ({ key: newRowKey(), address: e.address, description: e.description ?? '' })),
    limitV4: (s ?? pfbDefaultSettings).suppressionLimitV4 ?? 0, limitV6: (s ?? pfbDefaultSettings).suppressionLimitV6 ?? 0, killStates: Boolean(s?.killStates),
  };
}

function IPSettingsForm({ api, loaded, readSeq, canWrite, counters, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; counters?: FirewallCounters; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: ipDraftOf, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, setErrors, saved } = form;
  // A row left wholly blank is not an entry: a save drops it, so a refusal's row is the one typed.
  const typed = draft.suppressed.filter((e) => e.address.trim() || e.description.trim());
  const setRow = (i: number, change: Partial<SuppressedDraft>) => patch({ suppressed: draft.suppressed.map((e, j) => (j === i ? { ...e, ...change } : e)) });
  const storedToken = saved?.ipinfoToken;
  const change = () => {
    const suppressed = typed.map((e) => ({ address: e.address.trim(), ...(e.description.trim() ? { description: e.description } : {}) }));
    return {
      place: draft.place,
      combined: draft.combined.length > 0 ? pfbClasses.filter((c) => draft.combined.includes(c)) : undefined,
      ipinfoToken: draft.dropToken ? undefined : secretPayload(draft.token, storedToken, 'pfb_ipinfo'),
      suppression: draft.suppression,
      suppressed: suppressed.length > 0 ? suppressed : undefined,
      suppressionLimitV4: draft.limitV4 || undefined,
      suppressionLimitV6: draft.limitV6 || undefined,
      killStates: draft.killStates || undefined,
    };
  };
  const submit = (e: FormEvent) => {
    if (typed.length < draft.suppressed.length) patch({ suppressed: typed });
    void form.submit(e, () => new Map(), change);
  };
  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.ipSettings.save')} onSubmit={submit}>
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
                const held = combinedEntries(counters, c).map((e) => t('pfb.ipSettings.combined.entries', { family: familyName[e.family], entries: entriesText(e.entries) }));
                return <Checkbox key={c} value={c} label={t(`pfb.class.${c}`)} description={held.length > 0 ? held.join(' · ') : undefined} />;
              })}</Group>
            </Checkbox.Group>
          </Stack>
        </Paper>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-suppression">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-suppression">{t('pfb.ipSettings.suppression.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.suppression.intro')}</Text>
            <Toggle readOnly={!canWrite} label={t('pfb.ipSettings.suppression.on')} description={t('pfb.ipSettings.suppression.offHelp')}
              checked={draft.suppression} error={err('suppression')} onChange={(suppression) => patch({ suppression })} />
            <Stack gap="xs" role="group" aria-labelledby="pfb-suppressed">
              <div>
                <Text size="sm" fw={500} id="pfb-suppressed">{t('pfb.ipSettings.suppression.addresses')}</Text>
                <Text size="xs" c="dimmed">{t('pfb.ipSettings.suppression.accepted')}</Text>
              </div>
              {draft.suppressed.length === 0 && <Text size="sm" c="dimmed">{t('pfb.ipSettings.suppression.none')}</Text>}
              {draft.suppressed.map((e, i) => (
                <Paper key={e.key} withBorder p="xs" role="group" aria-label={t('pfb.ipSettings.suppression.row', { number: i + 1 })}>
                  <div className="suppressed-row">
                    <TextInput classNames={{ input: 'mono-input' }} label={t('pfb.ipSettings.suppression.address')} placeholder="198.51.100.0/24" maxLength={64} value={e.address}
                      error={err(`suppressed/${i}/address`) ?? err(`suppressed/${i}`)}
                      onChange={(ev) => setRow(i, { address: ev.currentTarget.value })} />
                    <TextInput label={t('common.description')} maxLength={4096} value={e.description} error={err(`suppressed/${i}/description`)}
                      onChange={(ev) => setRow(i, { description: ev.currentTarget.value })} />
                    {canWrite && <Button size="xs" variant="subtle" color="red" aria-label={t('pfb.ipSettings.suppression.remove', { address: e.address.trim() || String(i + 1) })}
                      onClick={() => { patch({ suppressed: draft.suppressed.filter((_, j) => j !== i) }); setErrors((m) => dropRowErrors(m, i, 'suppressed')); }}>{t('common.remove')}</Button>}
                  </div>
                </Paper>
              ))}
            </Stack>
            {err('suppressed') && <Text size="xs" className="error-text" role="alert">{err('suppressed')}</Text>}
            {canWrite && <Group><Button size="xs" variant="light" disabled={draft.suppressed.length >= 4096} onClick={() => patch({ suppressed: [...draft.suppressed, { key: newRowKey(), address: '', description: '' }] })}>{t('pfb.ipSettings.suppression.add')}</Button></Group>}
            <Group gap="md" align="flex-start" wrap="wrap">
              <NativeSelect label={t('pfb.ipSettings.suppression.limitV4')} data={limitOptions(t('pfb.ipSettings.suppression.noLimit'), 17)} w="fit-content"
                value={String(draft.limitV4)} error={err('suppressionLimitV4')} onChange={(e) => patch({ limitV4: Number(e.currentTarget.value) })} />
              <NativeSelect label={t('pfb.ipSettings.suppression.limitV6')} data={limitOptions(t('pfb.ipSettings.suppression.noLimit'), 64)} w="fit-content"
                value={String(draft.limitV6)} error={err('suppressionLimitV6')} onChange={(e) => patch({ limitV6: Number(e.currentTarget.value) })} />
            </Group>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.suppression.limitHelp')}</Text>
          </Stack>
        </Paper>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-kill-states">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-kill-states">{t('pfb.ipSettings.killStates.title')}</Title>
            <Toggle readOnly={!canWrite} label={t('pfb.ipSettings.killStates.on')} description={t('pfb.ipSettings.killStates.help')}
              checked={draft.killStates} error={err('killStates')} onChange={(killStates) => patch({ killStates })} />
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.killStates.exempt')}</Text>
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

// --- GeoIP: the access to MaxMind, where the country data comes from

const geoipDraftOf = (s: PfbIPSettings | null) => ({ account: s?.maxmind?.account ?? '', key: '', dropKey: false });

function GeoIPForm({ api, loaded, readSeq, canWrite, status, timeZone, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; status?: PfbStatus; timeZone: string; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: geoipDraftOf, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  // Without an access Core counts a daily check that asked nothing, and an old failure is not one of this access.
  const access = hasCountryAccess(saved);
  const checkedAt = access ? status?.countriesCheckedAt : undefined;
  const failed = access ? countryDataFailure(status) : undefined;
  const stored = saved?.maxmind?.licenseKey;
  const account = draft.account.trim();
  const licenseKey = draft.dropKey ? undefined : secretPayload(draft.key, stored, 'pfb_maxmind');
  // Both or neither: MaxMind takes no account without a key, nor the other way round.
  const check = () => {
    const found = new Map<string, string>();
    // The field of a removed key is disabled, so the account ID says it.
    if (account && draft.dropKey) found.set('maxmind/account', t('pfb.geoip.check.dropped'));
    else if (account && !licenseKey) found.set('maxmind/licenseKey', t('pfb.geoip.check.key'));
    if (!account && licenseKey) found.set('maxmind/account', t('pfb.geoip.check.account'));
    return found;
  };
  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.geoip.save')} onSubmit={(e) => void form.submit(e, check, () => ({ maxmind: account && licenseKey ? { account, licenseKey } : undefined }))}>
      <Paper withBorder p="md" component="section" aria-labelledby="pfb-geoip">
        <Stack gap="sm">
          <Title order={3} size="h5" id="pfb-geoip">{t('pfb.geoip.title')}</Title>
          <Text size="sm" c="dimmed">{t('pfb.geoip.intro')}</Text>
          <Text size="sm" c="dimmed">{t('pfb.geoip.where')}</Text>
          <TextInput label={t('pfb.geoip.account')} inputMode="numeric" autoComplete="off" maxLength={20} classNames={{ input: 'mono-input' }} value={draft.account} error={err('maxmind/account') ?? err('maxmind')}
            onChange={(e) => patch({ account: e.currentTarget.value })} />
          <SecretField label={t('pfb.geoip.key')} stored={stored} value={draft.key} dropped={draft.dropKey} error={err('maxmind/licenseKey')}
            onChange={(key) => patch({ key, dropKey: false })} onDrop={() => patch({ dropKey: !draft.dropKey, key: '' })} />
          <Text size="sm" c="dimmed">{t('pfb.geoip.when')}</Text>
          {failed && <Alert color="orange" role="status" title={failed.since ? t('pfb.geoip.failed', { time: formatTimestamp(failed.since, timeZone) }) : undefined}>{engineText(failed.reason!)}</Alert>}
          {checkedAt && <Text size="sm" className="tabular">{t('pfb.geoip.checked', { time: formatTimestamp(checkedAt, timeZone) })}</Text>}
        </Stack>
      </Paper>
    </SettingsFrame>
  );
}

// --- Reputation: whole /24s blocked where the IPv4 Deny lists hold many of their addresses

const reputationDraftOf = (s: PfbIPSettings | null): PfbReputation => ({ ...pfbDefaultReputation, ...s?.reputation });

function ReputationForm({ api, loaded, readSeq, canWrite, status, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; status?: PfbStatus; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: reputationDraftOf, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  const excluded = draft.excludedCountries ?? [];
  // A limit set elsewhere, such as by the command line, is offered with pfBlockerNG's own.
  const limits = (current: number) => [...new Set([...reputationLimits, current])].sort((a, b) => a - b).map((n) => ({ value: String(n), label: String(n) }));
  // Core tells no list of missing country data, so the page says what it means where it matters.
  const uncertain = !hasCountryAccess(saved) || Boolean(countryDataFailure(status));
  const missing = (what: 'dMax' | 'excluded') => uncertain && <Alert color="yellow" role="status" title={t('pfb.countries.missing.title')}>{t(`pfb.countries.missing.${what}`, { place: t('pfb.page.geoip') })}</Alert>;
  const mode = (name: 'max' | 'dMax' | 'pMax') => {
    const limit = `${name}Limit` as const;
    return (
      <Paper withBorder p="md" component="section" aria-labelledby={`pfb-${name}`}>
        <Stack gap="sm">
          <Title order={3} size="h5" id={`pfb-${name}`}>{t(`pfb.reputation.${name}.title`)}</Title>
          <Text size="sm" c="dimmed">{t(`pfb.reputation.${name}.intro`)}</Text>
          <Toggle readOnly={!canWrite} label={t(`pfb.reputation.${name}.on`)} checked={draft[name]} error={err(`reputation/${name}`)} onChange={(on) => patch({ [name]: on })} />
          {name === 'dMax' && draft.dMax && missing('dMax')}
          <NativeSelect label={t(`pfb.reputation.${name}.limit`)} description={t(`pfb.reputation.${name}.limitHelp`)} data={limits(draft[limit])} w="fit-content"
            value={String(draft[limit])} error={err(`reputation/${limit}`)} onChange={(e) => patch({ [limit]: Number(e.currentTarget.value) })} />
          <Text size="sm" c="dimmed">{t(`pfb.reputation.${name}.example`)}</Text>
        </Stack>
      </Paper>
    );
  };
  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.reputation.save')} onSubmit={(e) => void form.submit(e, () => new Map(), () => ({ reputation: { ...draft, excludedCountries: excluded.length > 0 ? excluded : undefined } }))}>
      <Stack>
        <Text size="sm" c="dimmed">{t('pfb.reputation.intro')}</Text>
        {err('reputation') && <Text size="xs" className="error-text" role="alert">{err('reputation')}</Text>}
        {mode('max')}
        {mode('dMax')}
        {mode('pMax')}
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-excluded">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-excluded">{t('pfb.reputation.excluded.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.reputation.excluded.intro')}</Text>
            {excluded.length > 0 && missing('excluded')}
            <CountryPicker api={api} label={t('pfb.reputation.excluded.title')} value={excluded} readOnly={!canWrite} error={err('reputation/excludedCountries')} onChange={(excludedCountries) => patch({ excludedCountries })} onSessionLost={onSessionLost} />
            <Text size="sm" c="dimmed">{t('pfb.reputation.excluded.example')}</Text>
          </Stack>
        </Paper>
        <Text size="sm" c="dimmed">{t('pfb.reputation.both')}</Text>
      </Stack>
    </SettingsFrame>
  );
}
