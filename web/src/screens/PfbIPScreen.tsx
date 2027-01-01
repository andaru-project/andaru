import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import {
  Anchor, ActionIcon, Alert, Badge, Button, Checkbox, Group, NativeSelect, Paper, Radio, ScrollArea, Stack, Switch, Table, Tabs, Text, TextInput, Title,
} from '@mantine/core';
import { useCallback, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { ApiClient, ApiError, reportError } from '../api';
import { newer } from '../changes';
import { engineText, locale, t } from '../i18n';
import {
  countryDataFailure, feedPath, missingCountryAccess, listFailures,
  limitOptions, combinedEntries, pfbDefaultReputation, reputationLimits, directions, entriesText, familyName, latestCheck, listDraftOf, listFigures, listPayload, pfbActions, pfbClasses, pfbASNSources, pfbCountrySources, pfbDefaultSettings, pfbPlaces, secretPayload, sourceName,
  type PfbASNSource, type PfbClass, type PfbCredentials, type PfbReputation, type PfbFailure, type PfbFamily, type PfbFeed, type PfbIPList, type PfbIPSettings, type PfbPlace, type PfbScript, type PfbSource, type PfbStatus,
} from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { FirewallCounters, OrderedList, SavedObject, SecretView, Session, Snapshot } from '../types';
import { usePfbSettingsForm, type FormOnTab, type LoadedSettings } from '../pfbSettingsForm';
import { HAProxyForm } from '../pfblockerng/HAProxyForm';
import { usePolledResource, useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';
import { EditMark, ErrorDot, Grip } from './Marks';
import { PfbListEditor } from './PfbListEditor';
import { DeleteModal, ScriptsSection } from './PfbScriptsCredentials';
import { CounterFigures } from './FirewallCounters';
import { Linked, SecretField, SettingsFrame, Toggle } from './PfbSettingsForm';
import { CountryPicker } from './PfbCountries';
import { countryNames, someNames } from '../pfbCountries';
import { UnlocksSection } from './PfbUnlocks';

interface PfbIPScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = 'general' | 'geoip' | 'reputation' | 'crowdsec' | 'haproxy' | PfbFamily;
const tabs: Tab[] = ['general', 'geoip', 'reputation', 'crowdsec', 'haproxy', 'ipv4', 'ipv6'];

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
            {f.kind === 'feed' ? <Anchor component={Link} to={feedPath(f)} size="xs">{failedPart(f)}</Anchor> : <Text size="xs" c="dimmed">{failedPart(f)}</Text>}
            {f.since && <Text size="xs" c="dimmed" className="tabular">{t('pfb.lists.state.since', { time: formatTimestamp(f.since, timeZone) })}</Text>}
          </Group>
          <Text size="xs">{f.reason ? engineText(f.reason) : t('pfb.failures.noReason')}</Text>
        </Stack>
      ))}
    </Stack>
  );
}

// InFirewall is what the firewall's set of the list holds now and what its rules matched. A list the loaded rules do
// not hold has neither yet: it is off, or not applied. An Exempt list has none of its own.
function InFirewall({ list, counters }: { list: PfbIPList; counters: FirewallCounters }) {
  const f = listFigures(counters, list);
  if (!f) return null;
  if (!f.held) {
    if (!list.enabled) return <Text size="sm" c="dimmed">{t('pfb.lists.firewall.off')}</Text>;
    return <Text size="sm" c="dimmed">{t(list.action === 'exempt' ? 'pfb.lists.firewall.exempt' : 'pfb.lists.firewall.notHeld')}</Text>;
  }
  return (
    <Stack gap={2}>
      <Text size="sm" className="tabular">{entriesText(f.entries)}</Text>
      {/* An Alias or Exempt list has no rule, which its action already says. */}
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
        <Group gap="xs">
          <Text size="sm" fw={600} ff="monospace">{list.name}</Text>
          {list.enabled && listFailures(status, list).length > 0 && <Badge className="narrow-only" size="xs" variant="light" color="red">{t('pfb.lists.state.failed')}</Badge>}
        </Group>
        {list.description && <Text size="xs" c="dimmed">{list.description}</Text>}
      </Table.Td>
      <Table.Td className="one-line" data-label={t('pfb.list.action')} data-column="does">
        <Badge variant="light" color="gray">{t(`pfb.action.${action}`)}</Badge>
        <Text size="xs" c="dimmed">{directions(list)}</Text>
      </Table.Td>
      <Table.Td data-label={t('pfb.list.entries')} data-column="does"><Text size="sm">{contents(list)}</Text></Table.Td>
      <Table.Td data-label={t('pfb.lists.column.state')}><ListState list={list} status={status} statusRead={statusRead} timeZone={timeZone} /></Table.Td>
      {counters && <Table.Td className="labelled" data-label={t('pfb.lists.column.firewall')}><InFirewall list={list} counters={counters} /></Table.Td>}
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

export function PfbIPScreen({ api, session, onSaved, onSessionLost }: PfbIPScreenProps) {
  const timeZone = useTimeZone();
  const canWrite = session.capabilities.includes('configuration.write');
  const statusRead = session.capabilities.includes('status.read');
  // Firewall › Rules links to a list as ?family=<family>&list=<id>: its tab, with its editor open once, not again when
  // the tab is left and shown again. Other pages link to a tab as ?tab=<tab>.
  const [search] = useSearchParams();
  const [linked, setLinked] = useState(() => search.get('list') ?? undefined);
  const [tab, setTab] = useState<Tab>(() => tabs.find((name) => name === search.get('tab')) ?? (search.get('family') === 'ipv6' ? 'ipv6' : 'ipv4'));
  // A settings form stays once its tab was opened: its edits, and a refused save, are there when the tab is shown again.
  const [opened, setOpened] = useState([tab]);
  if (!opened.includes(tab)) setOpened([...opened, tab]);
  // The tabs whose form has a refusal, marked also while another tab is shown.
  const [refused, setRefused] = useState<Partial<Record<Tab, boolean>>>({});
  const [onRefused] = useState(() => {
    const of = (name: Tab) => (now: boolean) => setRefused((all) => ({ ...all, [name]: now }));
    return { general: of('general'), geoip: of('geoip'), reputation: of('reputation'), crowdsec: of('crowdsec'), haproxy: of('haproxy') };
  });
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
  const unlocks = useRef<{ reload(): void }>(null); // there once General was opened
  const saved = async () => { onSaved(); await Promise.all([resource.reload(), status.reload()]); };
  // What a settings save answered stands on every tab until a read made after it lands: a form shown in between
  // starts from it, not from the read before the save.
  const [answer, setAnswer] = useState<LoadedSettings>();
  // The answer of an earlier save may come last: the newer version stands.
  const newerSettings = (a: LoadedSettings, b: LoadedSettings) => newer(a.saved?.version ?? '0', b.saved?.version ?? '0');
  const settingsOf = (read: LoadedSettings) => (answer && read.seq <= answer.seq && !newerSettings(read, answer) ? answer : read);
  const settingsSaved = (settings: LoadedSettings) => { setAnswer((last) => (last && newerSettings(last, settings) ? last : settings)); void saved(); };

  const statusFailed = statusRead && status.error && <Alert color="orange" role="alert" title={t('pfb.lists.statusUnavailable')} mb="sm">{status.error}</Alert>;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('pfb.ip.title')}</Title>
          <Text c="dimmed">{t('pfb.ip.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void status.reload(); void counters.reload(); if (tab === 'general') unlocks.current?.reload(); }}>{t('common.refresh')}</Button>
      </Group>
      {/* display-none: Mantine's other way ends the effects of a hidden form, and the hook then drops the answer of a save. */}
      <Tabs value={tab} onChange={(value) => { setLinked(undefined); setTab(tabs.includes(value as Tab) ? value as Tab : 'ipv4'); }} keepMounted={false} keepMountedMode="display-none">
        <Tabs.List>
          <Tabs.Tab value="general" rightSection={refused.general && <ErrorDot />}>{t('pfb.ip.tab.general')}</Tabs.Tab>
          {(['ipv4', 'ipv6'] as const).map((family) => {
            const count = resource.data?.lists.items.filter((i) => i.value.family === family).length;
            return <Tabs.Tab key={family} value={family}>{count === undefined ? familyName[family] : t('pfb.ip.tab.lists', { family: familyName[family], count })}</Tabs.Tab>;
          })}
          <Tabs.Tab value="geoip" rightSection={refused.geoip && <ErrorDot />}>{t('pfb.ip.tab.geoip')}</Tabs.Tab>
          <Tabs.Tab value="reputation" rightSection={refused.reputation && <ErrorDot />}>{t('pfb.ip.tab.reputation')}</Tabs.Tab>
          <Tabs.Tab value="crowdsec" rightSection={refused.crowdsec && <ErrorDot />}>{t('pfb.ip.tab.crowdsec')}</Tabs.Tab>
          <Tabs.Tab value="haproxy" rightSection={refused.haproxy && <ErrorDot />}>{t('pfb.ip.tab.haproxy')}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="general" pt="md" keepMounted={opened.includes('general')}>
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => (
              <Stack gap="lg">
                <UnlocksSection ref={unlocks} shown={tab === 'general'} api={api} canChange={session.capabilities.includes('configuration.apply')} onSessionLost={onSessionLost} />
                <IPSettingsForm shown={tab === 'general'} onRefused={onRefused.general} api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} counters={counters.data} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />
                <Paper withBorder p="md"><ScriptsSection api={api} items={data.scripts} feeds={data.feeds} canWrite={canWrite} onChanged={() => void saved()} onSessionLost={onSessionLost} /></Paper>
                <Text size="sm" c="dimmed"><Linked text={(place) => t('pfb.ip.credentialsMoved', { place })} to="/pfblockerng/feeds?tab=credentials" place={t('pfb.page.feedsCredentials')} /></Text>
              </Stack>
            )}
          </Loaded>
        </Tabs.Panel>
        <Tabs.Panel value="geoip" pt="md" keepMounted={opened.includes('geoip')}>
          {statusFailed}
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => <GeoIPForm shown={tab === 'geoip'} onRefused={onRefused.geoip} api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} status={status.data} timeZone={timeZone} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />}
          </Loaded>
        </Tabs.Panel>
        <Tabs.Panel value="reputation" pt="md" keepMounted={opened.includes('reputation')}>
          {statusFailed}
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => <ReputationForm shown={tab === 'reputation'} onRefused={onRefused.reputation} api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} status={status.data} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />}
          </Loaded>
        </Tabs.Panel>
        <Tabs.Panel value="crowdsec" pt="md" keepMounted={opened.includes('crowdsec')}>
          {statusFailed}
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => <CrowdSecForm shown={tab === 'crowdsec'} onRefused={onRefused.crowdsec} api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} status={status.data} timeZone={timeZone} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />}
          </Loaded>
        </Tabs.Panel>
        <Tabs.Panel value="haproxy" pt="md" keepMounted={opened.includes('haproxy')}>
          {statusFailed}
          <Loaded resource={resource} what={t('pfb.ip.what')}>
            {(data) => <HAProxyForm shown={tab === 'haproxy'} onRefused={onRefused.haproxy} api={api} loaded={settingsOf(data.settings)} readSeq={readSeq} canWrite={canWrite} status={status.data} onSaved={settingsSaved} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} />}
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
                <Table className="data-table rules compact" verticalSpacing="xs" aria-label={t('pfb.lists.table', { family: familyName[family] })}>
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
          lists={all} feeds={data.feeds} scripts={data.scripts} credentials={data.credentials} place={place} missingAccess={missingCountryAccess(data.settings.saved?.value)} readOnly={!canWrite} onClose={() => setEditing(undefined)} onConflict={() => void onReload()} onSessionLost={onSessionLost} onAdded={() => void onSaved()}
          onSaved={() => { const open = editing; setEditing((current) => (current === open ? undefined : current)); void onSaved(); }} />
      )}
      <DeleteModal name={deleting?.item.value.name} busy={busy} title={t('pfb.list.delete')} onCancel={() => setDeleting(undefined)}
        onConfirm={() => { const { item } = deleting!; void change(() => api.deletePfbList(item.value.id, item.version)).then(() => setDeleting(undefined)); }} />
    </Stack>
  );
}

// --- The settings of all IP lists

interface IPDraft {
  place: PfbPlace; combined: PfbClass[];
  reservedFilter: boolean; limitV4: number; limitV6: number; killStates: boolean;
}

function ipDraftOf(s: PfbIPSettings | null): IPDraft {
  return {
    place: s?.place ?? pfbDefaultSettings.place, combined: s?.combined ?? [],
    reservedFilter: s?.reservedFilter ?? pfbDefaultSettings.reservedFilter,
    limitV4: (s ?? pfbDefaultSettings).cidrLimitV4 ?? 0, limitV6: (s ?? pfbDefaultSettings).cidrLimitV6 ?? 0, killStates: Boolean(s?.killStates),
  };
}

function IPSettingsForm({ api, loaded, readSeq, canWrite, counters, shown, onRefused, onSaved, onConflict, onSessionLost }: FormOnTab & {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; counters?: FirewallCounters; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: ipDraftOf, shown, onRefused, onSaved, onConflict, onSessionLost });
  const { draft, patch, err } = form;
  const change = () => ({
    place: draft.place,
    combined: draft.combined.length > 0 ? pfbClasses.filter((c) => draft.combined.includes(c)) : undefined,
    reservedFilter: draft.reservedFilter,
    cidrLimitV4: draft.limitV4 || undefined,
    cidrLimitV6: draft.limitV6 || undefined,
    killStates: draft.killStates || undefined,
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
                const held = combinedEntries(counters, c).map((e) => t('pfb.ipSettings.combined.entries', { family: familyName[e.family], entries: entriesText(e.entries) }));
                return <Checkbox key={c} value={c} label={t(`pfb.class.${c}`)} description={held.length > 0 ? held.join(' · ') : undefined} />;
              })}</Group>
            </Checkbox.Group>
          </Stack>
        </Paper>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-reserved-filter">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-reserved-filter">{t('pfb.ipSettings.reservedFilter.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.reservedFilter.intro')}</Text>
            <Toggle readOnly={!canWrite} label={t('pfb.ipSettings.reservedFilter.on')} description={t('pfb.ipSettings.reservedFilter.offHelp')}
              checked={draft.reservedFilter} error={err('reservedFilter')} onChange={(reservedFilter) => patch({ reservedFilter })} />
            <Group gap="md" align="flex-start" wrap="wrap">
              <NativeSelect label={t('pfb.ipSettings.reservedFilter.limitV4')} data={limitOptions(t('pfb.ipSettings.reservedFilter.noLimit'), 17)} w="fit-content"
                value={String(draft.limitV4)} error={err('cidrLimitV4')} onChange={(e) => patch({ limitV4: Number(e.currentTarget.value) })} />
              <NativeSelect label={t('pfb.ipSettings.reservedFilter.limitV6')} data={limitOptions(t('pfb.ipSettings.reservedFilter.noLimit'), 64)} w="fit-content"
                value={String(draft.limitV6)} error={err('cidrLimitV6')} onChange={(e) => patch({ limitV6: Number(e.currentTarget.value) })} />
            </Group>
            <Text size="sm" c="dimmed">{t('pfb.ipSettings.reservedFilter.limitHelp')}</Text>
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
      </Stack>
    </SettingsFrame>
  );
}

// --- GeoIP: where the data of countries and of AS numbers comes from, and the access to it

// What a token field holds: what was typed, and whether the stored one goes.
interface TokenDraft { typed: string; drop: boolean; stored?: SecretView }

const tokenDraftOf = (stored?: SecretView): TokenDraft => ({ typed: '', drop: false, stored });
const tokenPayload = (d: TokenDraft, prefix: string) => (d.drop ? undefined : secretPayload(d.typed, d.stored, prefix));

const geoipDraftOf = (s: PfbIPSettings | null) => ({
  countrySource: s?.countrySource ?? 'maxmind' as PfbSource, asnSource: s?.asnSource ?? 'ipinfo' as PfbASNSource,
  account: s?.maxmind?.account ?? '', maxmind: tokenDraftOf(s?.maxmind?.licenseKey), ipinfo: tokenDraftOf(s?.ipinfoToken), ip2location: tokenDraftOf(s?.ip2locationToken),
});

const signup: Record<PfbSource, string> = { maxmind: 'https://www.maxmind.com/en/geolite2/signup', ipinfo: 'https://ipinfo.io/signup', ip2location: 'https://www.ip2location.com/register' };
const sourceSite: Record<PfbSource, string> = { maxmind: 'https://www.maxmind.com', ipinfo: 'https://ipinfo.io', ip2location: 'https://lite.ip2location.com' };

function GeoIPForm({ api, loaded, readSeq, canWrite, status, timeZone, shown, onRefused, onSaved, onConflict, onSessionLost }: FormOnTab & {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; status?: PfbStatus; timeZone: string; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: geoipDraftOf, shown, onRefused, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  // Without an access Core counts a daily check that asked nothing, and an old failure is not one of this access.
  const access = missingCountryAccess(saved) === undefined;
  const checkedAt = access ? status?.countriesCheckedAt : undefined;
  const failure = countryDataFailure(status);
  const failed = access || failure?.reason?.key === 'pfblockerng.failed.countryOldToken' ? failure : undefined;
  // A source that was chosen, with its token still to come.
  const noToken = (source?: PfbSource) => source && source !== 'maxmind' && !saved?.[`${source}Token`]?.isSet
    && <Alert color="yellow" role="status">{t('pfb.geoip.noToken', { source: sourceName[source] })}</Alert>;
  const account = draft.account.trim();
  const licenseKey = tokenPayload(draft.maxmind, 'pfb_maxmind');
  // Both or neither: MaxMind takes no account without a key, nor the other way round.
  const check = () => {
    const found = new Map<string, string>();
    // The field of a removed key is disabled, so the account ID says it.
    if (account && draft.maxmind.drop) found.set('maxmind/account', t('pfb.geoip.check.dropped'));
    else if (account && !licenseKey) found.set('maxmind/licenseKey', t('pfb.geoip.check.key'));
    if (!account && licenseKey) found.set('maxmind/account', t('pfb.geoip.check.account'));
    return found;
  };
  const change = () => ({
    countrySource: draft.countrySource === 'maxmind' ? undefined : draft.countrySource,
    asnSource: draft.asnSource === 'ipinfo' ? undefined : draft.asnSource,
    maxmind: account && licenseKey ? { account, licenseKey } : undefined,
    ipinfoToken: tokenPayload(draft.ipinfo, 'pfb_ipinfo'),
    ip2locationToken: tokenPayload(draft.ip2location, 'pfb_ip2location'),
  });
  // The access of a source in use, and any other that is stored or typed: what is saved is never hidden.
  const used = (s: PfbSource) => s === draft.countrySource || s === draft.asnSource;
  const kept = (s: PfbSource) => !used(s) && Boolean(draft[s].stored || draft[s].typed || (s === 'maxmind' && account));
  const accesses = [...pfbCountrySources.filter(used), ...pfbCountrySources.filter(kept)];
  const secret = (source: PfbSource, label: string, field: string) => (
    <SecretField label={label} stored={draft[source].stored} value={draft[source].typed} dropped={draft[source].drop} error={err(field)}
      onChange={(typed) => patch({ [source]: { ...draft[source], typed, drop: false } })} onDrop={() => patch({ [source]: { ...draft[source], typed: '', drop: !draft[source].drop } })} />
  );
  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.geoip.save')} onSubmit={(e) => void form.submit(e, check, change)}>
      <Stack>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-geoip">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-geoip">{t('pfb.geoip.countries.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.geoip.where')}</Text>
            <Radio.Group label={t('pfb.geoip.countries.source')} value={draft.countrySource} onChange={(v) => patch({ countrySource: v as PfbSource })} error={err('countrySource')}>
              <Stack gap="xs" mt="xs">
                {pfbCountrySources.map((s) => <Radio key={s} value={s} label={t(`pfb.geoip.source.${s}`)} description={t(`pfb.geoip.countries.${s}`)} />)}
              </Stack>
            </Radio.Group>
            <Text size="sm" c="dimmed">{t('pfb.geoip.when')}</Text>
            {failed && <Alert color="orange" role="status" title={failed.since ? t('pfb.geoip.failed', { time: formatTimestamp(failed.since, timeZone) }) : undefined}>{engineText(failed.reason!)}</Alert>}
            {!failed && noToken(saved?.countrySource)}
            {checkedAt && <Text size="sm" className="tabular">{t('pfb.geoip.checked', { time: formatTimestamp(checkedAt, timeZone) })}</Text>}
          </Stack>
        </Paper>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-asn">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-asn">{t('pfb.geoip.asn.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.geoip.asn.intro')}</Text>
            <Radio.Group label={t('pfb.geoip.asn.source')} value={draft.asnSource} onChange={(v) => patch({ asnSource: v as PfbASNSource })} error={err('asnSource')}>
              <Stack gap="xs" mt="xs">
                {pfbASNSources.map((s) => <Radio key={s} value={s} label={t(`pfb.geoip.source.${s}`)} description={t(`pfb.geoip.asn.${s}`)} />)}
              </Stack>
            </Radio.Group>
            <Text size="sm" c="dimmed">{t('pfb.geoip.asn.when')}</Text>
            {noToken(saved?.asnSource)}
          </Stack>
        </Paper>
        {accesses.map((s) => (
          <Paper key={s} withBorder p="md" component="section" aria-labelledby={`pfb-access-${s}`}>
            <Stack gap="sm">
              <Title order={3} size="h5" id={`pfb-access-${s}`}>{t('pfb.geoip.access.title', { source: sourceName[s] })}</Title>
              <Text size="sm" c="dimmed"><Linked text={(place) => t(`pfb.geoip.access.${s}`, { place })} href={signup[s]} place={t('pfb.geoip.access.signup')} /></Text>
              {!used(s) && <Text size="sm">{t('pfb.geoip.access.unused')}</Text>}
              {s === 'maxmind' ? (
                <>
                  <TextInput label={t('pfb.geoip.account')} inputMode="numeric" autoComplete="off" maxLength={20} classNames={{ input: 'mono-input' }} value={draft.account} error={err('maxmind/account') ?? err('maxmind')}
                    onChange={(e) => patch({ account: e.currentTarget.value })} />
                  {secret(s, t('pfb.geoip.key'), 'maxmind/licenseKey')}
                </>
              ) : secret(s, t('pfb.geoip.token', { source: sourceName[s] }), `${s}Token`)}
              <Text size="xs" c="dimmed"><Linked text={(place) => t(`pfb.geoip.attribution.${s}`, { place })} href={sourceSite[s]} place={sourceSite[s].replace('https://', '')} /></Text>
            </Stack>
          </Paper>
        ))}
        <Text size="sm" c="dimmed"><Linked text={(place) => t('pfb.geoip.now', { kind: t('pfb.update.kind.all'), more: t('pfb.update.more'), place })} to="/pfblockerng/update" place={t('page.pfblockerng.update')} /></Text>
      </Stack>
    </SettingsFrame>
  );
}

// --- CrowdSec: a server elsewhere whose banned addresses the firewall blocks

const number = new Intl.NumberFormat(locale);
const crowdsecDraftOf = (s: PfbIPSettings | null) => ({ enabled: Boolean(s?.crowdsec?.enabled), log: Boolean(s?.crowdsec?.log), url: s?.crowdsec?.url ?? '', key: '', dropKey: false, storedKey: s?.crowdsec?.key });

function CrowdSecForm({ api, loaded, readSeq, canWrite, status, timeZone, shown, onRefused, onSaved, onConflict, onSessionLost }: FormOnTab & {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; status?: PfbStatus; timeZone: string; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: crowdsecDraftOf, shown, onRefused, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  const stored = saved?.crowdsec?.key;
  const url = draft.url.trim();
  // A bouncer key has no spaces, and one pasted with some would be refused.
  const key = draft.dropKey ? undefined : secretPayload(draft.key.trim(), stored, 'pfb_crowdsec');
  // The address and the key, or neither: one is of no use without the other.
  const check = () => {
    const found = new Map<string, string>();
    // The field of a removed key is disabled, so the address says it.
    if (url && draft.dropKey) found.set('crowdsec/url', t('pfb.crowdsec.check.dropped'));
    else if (url && !key) found.set('crowdsec/key', t('pfb.crowdsec.check.key'));
    // The switch for the log is stored with the server, so with none entered yet it would be lost. Taking a stored
    // server away takes the switch with it.
    if (!url && (key || draft.enabled || (draft.log && !saved?.crowdsec))) found.set('crowdsec/url', t('pfb.crowdsec.check.url'));
    return found;
  };
  // What runs follows what is applied, not what is saved: Core's word of it, null when it is saved on and not applied
  // yet, and undefined, with no State section, when there is nothing to say.
  const state = status?.crowdsec ?? (status && saved?.crowdsec?.enabled ? null : undefined);
  const failing = state?.failedAt && (!state.pulledAt || state.failedAt > state.pulledAt) ? state.failedAt : undefined;
  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.crowdsec.save')} onSubmit={(e) => void form.submit(e, check, () => ({ crowdsec: url && key ? { enabled: draft.enabled, url, key, ...(draft.log ? { log: true } : {}) } : undefined }))}>
      <Stack>
        <Paper withBorder p="md" component="section" aria-labelledby="pfb-crowdsec">
          <Stack gap="sm">
            <Title order={3} size="h5" id="pfb-crowdsec">{t('pfb.crowdsec.title')}</Title>
            <Text size="sm" c="dimmed">{t('pfb.crowdsec.intro')}</Text>
            <Text size="sm">{t('pfb.crowdsec.elsewhere')}</Text>
            <Text size="sm" c="dimmed">{t('pfb.crowdsec.order')}</Text>
            <Toggle readOnly={!canWrite} label={t('pfb.crowdsec.on')} checked={draft.enabled} error={err('crowdsec/enabled') ?? err('crowdsec')} onChange={(enabled) => patch({ enabled })} />
            <TextInput label={t('pfb.crowdsec.url')} description={t('pfb.crowdsec.url.help')} type="url" autoComplete="off" maxLength={512} classNames={{ input: 'mono-input' }} value={draft.url} error={err('crowdsec/url')}
              onChange={(e) => patch({ url: e.currentTarget.value })} />
            <SecretField label={t('pfb.crowdsec.key')} stored={stored} value={draft.key} dropped={draft.dropKey} error={err('crowdsec/key')}
              onChange={(value) => patch({ key: value, dropKey: false })} onDrop={() => patch({ dropKey: !draft.dropKey, key: '' })} />
            <Toggle readOnly={!canWrite} label={t('pfb.crowdsec.log')} description={t('pfb.crowdsec.logHelp', { place: t('pfb.page.logs') })}
              checked={draft.log} error={err('crowdsec/log')} onChange={(log) => patch({ log })} />
            <Text size="sm" c="dimmed">{t('pfb.crowdsec.when')}</Text>
          </Stack>
        </Paper>
        {state !== undefined && (
          <Paper withBorder p="md" component="section" aria-labelledby="pfb-crowdsec-state">
            <Stack gap="sm">
              <Title order={3} size="h5" id="pfb-crowdsec-state">{t('pfb.crowdsec.state.title')}</Title>
              {state === null && <Text size="sm">{t('pfb.crowdsec.state.notApplied')}</Text>}
              {state?.running === null && <Alert color="orange" role="status">{t('pfb.crowdsec.state.unknown')}</Alert>}
              {state?.running === false && <Alert color="orange" role="status"><Linked text={(place) => t('pfb.crowdsec.state.stopped', { place })} to="/system/logs" place={t('pfb.page.logs')} /></Alert>}
              {state?.running && (
                <>
                  {failing && <Alert color="orange" role="status" title={t('pfb.crowdsec.state.failed', { time: formatTimestamp(failing, timeZone) })}><Linked text={(place) => t('pfb.crowdsec.state.failedHelp', { place })} to="/system/logs" place={t('pfb.page.logs')} /></Alert>}
                  <Text size="sm" className="tabular">{state.pulledAt ? t('pfb.crowdsec.state.pulled', { time: formatTimestamp(state.pulledAt, timeZone) }) : t('pfb.crowdsec.state.neverPulled')}</Text>
                  {state.pulledAt && <Text size="sm" className="tabular">{t('pfb.crowdsec.state.banned', { v4: number.format(state.bannedV4), v6: number.format(state.bannedV6) })}</Text>}
                </>
              )}
            </Stack>
          </Paper>
        )}
      </Stack>
    </SettingsFrame>
  );
}

// --- Reputation: whole /24s blocked where the IPv4 Deny lists hold many of their addresses

const reputationDraftOf = (s: PfbIPSettings | null): PfbReputation => ({ ...pfbDefaultReputation, ...s?.reputation });

function ReputationForm({ api, loaded, readSeq, canWrite, status, shown, onRefused, onSaved, onConflict, onSessionLost }: FormOnTab & {
  api: ApiClient; loaded: LoadedSettings; readSeq: { current: number }; canWrite: boolean; status?: PfbStatus; onSaved(answer: LoadedSettings): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = usePfbSettingsForm({ api, loaded, readSeq, draftOf: reputationDraftOf, shown, onRefused, onSaved, onConflict, onSessionLost });
  const { draft, patch, err, saved } = form;
  const excluded = draft.excludedCountries ?? [];
  // A limit set elsewhere, such as by the command line, is offered with pfBlockerNG's own.
  const limits = (current: number) => [...new Set([...reputationLimits, current])].sort((a, b) => a - b).map((n) => ({ value: String(n), label: String(n) }));
  // Core tells no list of missing country data, so the page says what it means where it matters.
  const uncertain = missingCountryAccess(saved) !== undefined || Boolean(countryDataFailure(status));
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
