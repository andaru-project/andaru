import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { ActionIcon, Alert, Anchor, Badge, Button, Group, Modal, Paper, ScrollArea, Stack, Switch, Table, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useState } from 'react';
import { Link } from 'react-router';
import { formatAddressRef, formatPortRef, isAddressLiteral, isPortLiteral } from '../aliasLiteral';
import { ApiError, reportError, type ApiClient } from '../api';
import { ruleLists } from '../dynamicAlias';
import { formatAddressAlias, formatPortAlias } from '../format';
import { locale, t } from '../i18n';
import { crowdsecID, entriesText, familyName, listFigures, placedLists } from '../pfblockerng';
import { firewallZone, type FirewallCounters, type Rule, type RuleCount, type RuleSide, type SavedObject, type Session, type Snapshot } from '../types';
import { zoneColorMap } from '../zones';
import { scheduleActive, useMinute } from '../schedules';
import { usePolledResource, useResource } from '../useResource';
import { CounterFigures, PolicyFigures } from './FirewallCounters';
import { Loaded } from './Loaded';
import { LoggedPackets } from './LoggedPackets';
import { EditMark, Grip } from './Marks';
import { RuleEditor } from './RuleEditor';
import { ZoneBadge } from './ZoneBadge';

interface RulesScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

// Names and summaries for what a rule refers to, from the saved configuration the rules were read with.
interface Names {
  zones: Map<string, string>;
  zoneColors: Map<string, string>;
  addresses: Map<string, string>;
  addressSummary: Map<string, string>;
  ports: Map<string, string>;
  portSummary: Map<string, string>;
  schedules: Map<string, { name: string; active: boolean | undefined }>;
}

function names(snapshot: Snapshot, now: Date): Names {
  const byID = (items: Array<{ id: string; name: string }> = []) => new Map(items.map((item) => [item.id, item.name]));
  const addressAliases = snapshot.value.aliases?.addresses ?? [];
  const portAliases = snapshot.value.aliases?.ports ?? [];
  const addresses = byID([...addressAliases, ...ruleLists(snapshot)]);
  const ports = byID(portAliases);
  const addressSummary = new Map<string, string>();
  for (const alias of addressAliases) {
    const summary = formatAddressAlias(alias, addresses);
    if (summary) addressSummary.set(alias.id, summary);
  }
  const portSummary = new Map<string, string>();
  for (const alias of portAliases) {
    const summary = formatPortAlias(alias, ports);
    if (summary) portSummary.set(alias.id, summary);
  }
  return { zones: byID(snapshot.value.zones), zoneColors: zoneColorMap(snapshot.value.zones), addresses, addressSummary, ports, portSummary,
    schedules: new Map((snapshot.value.schedules ?? []).map(({ id, name, ranges }) => [id, { name, active: scheduleActive(ranges, snapshot.value.clock?.timeZone ?? 'UTC', now) }])) };
}

// A mark beside each action's word: the word says it, the mark and the colour help the eye down the column.
// Drawn, not typed: a font may lack the character. A tick, a cross, and a barred circle for "refused, and told so".
// Commas, not spaces, separate the path numbers, so the text guard does not take a path for a sentence.
const actions: Record<Rule['action'], { mark: string; color: string }> = {
  accept: { mark: 'M3,8.5l3.5,3.5L13,4.5', color: 'green' },
  drop: { mark: 'M4,4l8,8M12,4l-8,8', color: 'red' },
  reject: { mark: 'M8,2.5a5.5,5.5,0,1,0,0,11a5.5,5.5,0,1,0,0-11M4.2,4.2l7.6,7.6', color: 'orange' },
};
function ActionMark({ action }: { action: Rule['action'] }) {
  return <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={actions[action].mark} /></svg>;
}

// One side of a rule as it reads: the zones it arrives in or leaves by, then who within them.
function Side({ side, names: known }: { side: RuleSide; names: Names }) {
  const toFirewall = side.zones.includes(firewallZone);
  return (
    <Group gap={6}>
      {side.zones.length === 0 && side.addresses.length === 0 && <Text size="sm" c="dimmed">{t('rules.side.anyNetwork')}</Text>}
      {toFirewall && <Badge variant="filled" color="dark" tt="none">{t('common.thisFirewall')}</Badge>}
      {side.zones.filter((id) => id !== firewallZone).map((id) => <ZoneBadge key={id} name={known.zones.get(id) ?? t('common.unknownZone')} color={known.zoneColors.get(id)} />)}
      {side.not && <Text size="sm" fw={600}>{t('common.not')}</Text>}
      {side.addresses.map((id, idx) => {
        const aliasName = known.addresses.get(id);
        const literal = !aliasName && isAddressLiteral(id);
        return (
          <Badge key={`${id}-${idx}`} className={literal ? undefined : 'alias'} ff={literal ? 'monospace' : undefined} variant="default" tt="none" title={known.addressSummary.get(id)}>
            {aliasName ?? (literal ? id : t('aliases.unknown'))}
          </Badge>
        );
      })}
    </Group>
  );
}

// The ports a rule or a list's rule takes, as aliases and literals.
function Ports({ ports, names: known }: { ports: string[]; names: Names }) {
  if (ports.length === 0) return <Text size="sm" c="dimmed">{t('rules.row.anyPort')}</Text>;
  return (
    <Group gap={6}>
      {ports.map((id, idx) => {
        const aliasName = known.ports.get(id);
        const literal = !aliasName && isPortLiteral(id);
        return (
          <Badge key={`${id}-${idx}`} className={literal ? undefined : 'alias'} ff={literal ? 'monospace' : undefined} variant="default" tt="none" title={known.portSummary.get(id)}>
            {aliasName ?? (literal ? id : t('aliases.unknown'))}
          </Badge>
        );
      })}
    </Group>
  );
}

// A rule is moved by its grip alone, by touch, pointer or keyboard; anywhere else on the row a finger scrolls.
function Row({ item, position, names: known, counters, canWrite, canReadLogs, unlocked, busy, onToggle, onEdit, onDelete }: {
  item: SavedObject<Rule>; position: number; names: Names; counters?: Record<string, RuleCount>; canWrite: boolean; canReadLogs: boolean; unlocked: boolean; busy: boolean;
  onToggle(): void; onEdit(): void; onDelete(): void;
}) {
  const rule = item.value;
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: rule.id, disabled: !unlocked || busy });
  // Names may repeat, so a control says the rule's place as well.
  const schedule = known.schedules.get(rule.schedule ?? '');
  const title = t('rules.row.title', { position, name: rule.name });
  return (
    <Table.Tr ref={setNodeRef} id={rule.id} className="rule" data-disabled={!rule.enabled || undefined} data-dragging={isDragging || undefined} style={{ transform: CSS.Translate.toString(transform), transition }}>
      <Table.Td data-label={t('rules.column.position')} data-column="position">
        <Group gap="xs" wrap="nowrap">
          {/* While a save is out the grip stays, so the keyboard keeps its place, and looks as idle as it is. */}
          {unlocked && <ActionIcon className="widget-grip" size="lg" variant="subtle" color="gray" id={`grip-${rule.id}`} data-disabled={busy || undefined} ref={setActivatorNodeRef} {...attributes} {...listeners} aria-label={t('rules.row.move', { title })}><Grip /></ActionIcon>}
          <Text size="sm" className="tabular">{position}</Text>
        </Group>
      </Table.Td>
      <Table.Td data-label={t('rules.column.enabled')} data-column="enabled">
        {/* While the order is unlocked only the grips act, so a finger near one changes nothing else: the state is
            then said in words, as a disabled switch reads as off whatever it holds. */}
        {canWrite && !unlocked ? <Switch checked={rule.enabled} disabled={busy} onChange={onToggle} aria-label={t('rules.row.enable', { title })} /> : <Text size="sm">{t(rule.enabled ? 'common.on' : 'common.off')}</Text>}
      </Table.Td>
      <Table.Td data-label={t('rules.column.action')} data-column="action">
        <Group gap={6} wrap="nowrap">
          <Badge color={actions[rule.action].color} variant="light" leftSection={<ActionMark action={rule.action} />}>{t(`rules.action.${rule.action}`)}</Badge>
          {rule.log && <Badge variant="outline" color="gray">{t('rules.row.logs')}</Badge>}
        </Group>
      </Table.Td>
      <Table.Td data-label={t('rules.column.from')}><Side side={rule.from} names={known} /></Table.Td>
      <Table.Td data-label={t('rules.column.to')}><Side side={rule.to} names={known} /></Table.Td>
      <Table.Td data-label={t('rules.column.ports')}><Ports ports={rule.ports} names={known} /></Table.Td>
      <Table.Td data-label={t('rules.column.name')} data-column="name"><Text size="sm" fw={600}>{rule.name}</Text>{rule.description && <Text size="sm" c="dimmed">{rule.description}</Text>}{schedule && <Text size="sm" c="dimmed">{t(schedule.active === undefined ? 'rules.row.schedule' : schedule.active ? 'rules.row.scheduleActive' : 'rules.row.scheduleOver', { schedule: schedule.name })}</Text>}{canReadLogs && rule.log && <LoggedPackets id={rule.id} name={title} />}</Table.Td>
      {/* A rule the counters do not name has matched nothing since it was added. */}
      {counters && <Table.Td data-label={t('rules.column.traffic')}><CounterFigures count={counters[rule.id]} blocked={rule.action !== 'accept'} /></Table.Td>}
      {canWrite && (
        <Table.Td className="rule-actions">
          <Group gap="xs" wrap="nowrap">
            <Button size="compact-xs" variant="default" disabled={busy || unlocked} aria-label={t('rules.row.edit', { title })} onClick={onEdit}>{t('common.edit')}</Button>
            <Button size="compact-xs" variant="subtle" color="red" disabled={busy || unlocked} aria-label={t('rules.row.delete', { title })} onClick={onDelete}>{t('common.delete')}</Button>
          </Group>
        </Table.Td>
      )}
    </Table.Tr>
  );
}

type PlacedList = NonNullable<NonNullable<Snapshot['value']['pfblockerng']>['ipLists']>[number];

// ListRules are the rules of pfBlockerNG's lists that stand together at one place among the others: read only, each
// with what the firewall holds of its list and what it matched when the counters can be read. Each direction says which
// uplinks or zones it is for; its addresses are the other side's, not the list's.
function ListRules({ lists, counters, after, names: known, canWrite, canReadLogs }: { lists: PlacedList[]; counters?: FirewallCounters; after: boolean; names: Names; canWrite: boolean; canReadLogs: boolean }) {
  if (lists.length === 0) return null;
  const id = after ? 'list-rules-after' : 'list-rules-before';
  return (
    <Paper component="section" withBorder p="md" aria-labelledby={id}>
      <Title order={3} size="h5" id={id}>{t(after ? 'rules.lists.after' : 'rules.lists.before')}</Title>
      <Text size="sm" c="dimmed" mb="xs">
        {t('rules.lists.intro')}
        {lists.some((l) => l.action === 'match') && <> {t('rules.lists.match')}</>}
        {after && lists.some((l) => l.outbound) && <> {t('rules.lists.ownConnections')}</>}
        {canWrite && <> {t('rules.lists.change.before')}<Anchor component={Link} to="/pfblockerng/ip" inherit>{t('rules.lists.change.link')}</Anchor>{t('rules.lists.change.after')}</>}
      </Text>
      <ScrollArea>
        <Table className="data-table" verticalSpacing="xs" aria-labelledby={id}>
          <Table.Thead><Table.Tr><Table.Th>{t('rules.column.action')}</Table.Th><Table.Th>{t('rules.lists.column.list')}</Table.Th>{counters && <Table.Th>{t('rules.lists.column.held')}</Table.Th>}{counters && <Table.Th>{t('rules.column.traffic')}</Table.Th>}</Table.Tr></Table.Thead>
          <Table.Tbody>
            {lists.map((l) => {
              const f = listFigures(counters, l);
              const crowdsec = l.id === crowdsecID;
              const family = crowdsec ? t('rules.lists.bothFamilies') : familyName[l.family];
              return (
                <Table.Tr key={l.id}>
                  <Table.Td data-label={t('rules.column.action')}>
                    <Group gap={6} wrap="nowrap">
                      <Badge variant="light" color="gray">{t(`pfb.action.${l.action as 'deny' | 'permit' | 'match'}`)}</Badge>
                      {l.log === false && <Badge variant="outline" color="gray">{t('rules.lists.notLogged')}</Badge>}
                    </Group>
                    {(['inbound', 'outbound'] as const).map((dir) => {
                      const rule = l[dir];
                      if (!rule) return null;
                      const zones = rule.zones ?? [];
                      const addresses = rule.addresses ?? [];
                      return (
                        <Stack key={dir} gap={2} mt={4}>
                          {/* The filter keeps an inbound Permit out of what reaches the firewall: it would open every service there. */}
                          {dir === 'inbound' && l.action === 'permit' && <Text size="xs" c="dimmed">{t('rules.lists.inbound.through')}</Text>}
                          <Group gap={6}>
                            <Text size="xs" c="dimmed">{t(`rules.lists.${dir}.by`)}</Text>
                            {zones.length > 0 ? <Side side={{ zones, addresses: [] }} names={known} /> : <Text size="xs" c="dimmed">{t('rules.lists.anyUplink')}</Text>}
                          </Group>
                          {addresses.length > 0 && (
                            <Group gap={6}>
                              <Text size="xs" c="dimmed">{t(`rules.lists.${dir}.other`)}</Text>
                              <Side side={{ zones: [], addresses, not: rule.not }} names={known} />
                            </Group>
                          )}
                          {(rule.ports?.length ?? 0) > 0 && <Ports ports={rule.ports!} names={known} />}
                        </Stack>
                      );
                    })}
                  </Table.Td>
                  <Table.Td data-label={t('rules.lists.column.list')}>
                    <Anchor component={Link} to={crowdsec ? '/pfblockerng/ip?tab=crowdsec' : `/pfblockerng/ip?family=${l.family}&list=${encodeURIComponent(l.id)}`} size="sm" fw={600} aria-label={t('rules.lists.link', { name: l.name, family })}>{l.name}</Anchor>
                    <Text size="xs" c="dimmed">{family}</Text>
                    {canReadLogs && l.log !== false && <LoggedPackets id={l.id} name={`${l.name}, ${family}`} />}
                  </Table.Td>
                  {f && (
                    <Table.Td data-label={t('rules.lists.column.held')}>
                      <Text size="sm" className="tabular" c={f.held && f.entries !== 0 ? undefined : 'dimmed'}>
                        {!f.held ? t('pfb.lists.firewall.notHeld') : f.entries === 0 ? t('rules.lists.empty') : entriesText(f.entries)}
                      </Text>
                    </Table.Td>
                  )}
                  {f && (
                    <Table.Td data-label={t('rules.column.traffic')}>
                      {f.held ? <CounterFigures count={f.hits} blocked={false} /> : <Text size="sm" c="dimmed">—</Text>}
                      {f.held && f.sinceLoad && <Text size="xs" c="dimmed">{t('pfb.lists.firewall.sinceLoad')}</Text>}
                    </Table.Td>
                  )}
                </Table.Tr>
              );
            })}
          </Table.Tbody>
        </Table>
      </ScrollArea>
    </Paper>
  );
}

export function RulesScreen({ api, session, onSaved, onSessionLost }: RulesScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const now = useMinute();
  const canReadLogs = session.capabilities.includes('logs.read');
  // The rules with their versions, and the configuration they name things from. They are two reads: when a save
  // landed between them they are read again, twice at most, so a rule seldom names an alias the page has not got.
  const resource = useResource(useCallback(async () => {
    for (let tries = 0; ; tries++) {
      const [list, snapshot] = await Promise.all([api.rules(), api.config()]);
      if (list.savedVersion === snapshot.savedVersion || tries === 2) return { list, snapshot };
    }
  }, [api]), onSessionLost);
  // Read on their own, so the rules never wait for them, and again every 10 s while the page shows, as traffic
  // moves them; counters that cannot be read leave their column out.
  const canReadStatus = session.capabilities.includes('status.read');
  const countersRead = usePolledResource(useCallback(async () => (canReadStatus ? api.ruleCounters() : undefined), [api, canReadStatus]), onSessionLost, 10_000);
  const firewallCounters = countersRead.data;
  const counters = firewallCounters?.rules;
  const [filter, setFilter] = useState('');
  const [unlocked, setUnlocked] = useState(false);
  const [editing, setEditing] = useState<SavedObject<Rule> | 'new'>();
  const [deleting, setDeleting] = useState<{ item: SavedObject<Rule>; position: number }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [moved, setMoved] = useState<string[]>();
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 4 } }), useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }));

  // A save that fails because the saved rules changed underneath shows what is saved now and says so: the page
  // never guesses what the other change was.
  async function change(send: () => Promise<unknown>) {
    setBusy(true);
    setError('');
    try {
      await send();
      onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 412) setError(t('rules.conflict'));
      else reportError(requestError, onSessionLost, setError);
      if (requestError instanceof ApiError && requestError.status === 401) return;
    }
    await resource.reload();
    setMoved(undefined);
    setBusy(false);
  }
  // The filter field shows only with rules to filter, so only then does it lock anything.
  const filtered = filter.trim() !== '' && (resource.data?.list.items.length ?? 0) > 0;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div><Title order={2}>{t('rules.title')}</Title><Text c="dimmed">{t('rules.intro')}</Text></div>
        {canWrite && resource.data && (
          <Group gap="xs">
            {/* A move among hidden rows would be a guess, so the order stays locked while the filter hides any. */}
            <Button size="xs" variant="default" disabled={!unlocked && (filtered || resource.data.list.items.length < 2)} leftSection={<EditMark editing={unlocked} />} onClick={() => setUnlocked(!unlocked)}>{t(unlocked ? 'common.done' : 'rules.editOrder')}</Button>
            <Button size="xs" disabled={unlocked} onClick={() => setEditing('new')}>{t('rules.add')}</Button>
          </Group>
        )}
      </Group>
      {error && <Alert color="red" role="alert" title={t('rules.notChanged')} withCloseButton onClose={() => setError('')}>{error}</Alert>}
      {countersRead.error && firewallCounters && <Alert color="orange" role="alert" title={t('common.countersStale')}>{countersRead.error}</Alert>}
      <Loaded resource={resource} what={t('rules.what')}>
        {({ list, snapshot }) => {
          const known = names(snapshot, now);
          // While a move is being saved the list shows it at once; a rule saved meanwhile comes after.
          const saved = list.items.map((item) => item.value.id);
          const order = moved ? [...moved, ...saved.filter((id) => !moved.includes(id))] : saved;
          const byID = new Map(list.items.map((item) => [item.value.id, item]));
          const items = order.flatMap((id) => byID.get(id) ?? []);
          // Every word of the filter must be somewhere in what the row shows.
          const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
          const matches = (rule: Rule) => {
            const row = [rule.name, rule.description ?? '', rule.action, t(`rules.action.${rule.action}`), rule.log ? t('rules.row.logs') : '', known.schedules.get(rule.schedule ?? '')?.name ?? '', rule.from.not || rule.to.not ? t('common.not') : '',
              ...[...rule.from.zones, ...rule.to.zones].map((id) => (id === firewallZone ? t('common.thisFirewall') : known.zones.get(id) ?? t('common.unknownZone'))),
              ...[...rule.from.addresses, ...rule.to.addresses].map((id) => formatAddressRef(id, known.addresses)),
              ...rule.ports.map((id) => formatPortRef(id, known.ports))].join(' ').toLowerCase();
            return words.every((word) => row.includes(word));
          };
          const shown = items.map((item, index) => ({ item, position: index + 1 })).filter(({ item }) => matches(item.value));
          const management = snapshot.value.segments.find((segment) => segment.id === snapshot.value.management?.segment);
          const sources = (snapshot.value.management?.allowedSources ?? []).map((id) => formatAddressRef(id, known.addresses));
          // The anti-lockout rule takes SSH's port only while SSH is on.
          const ssh = snapshot.value.management?.ssh;
          const sshPort = ssh?.enabled ? String(ssh.port) : '';
          const sourceList = new Intl.ListFormat(locale).format(sources);
          function antiLockout(segment: string) {
            if (sources.length > 0) {
              return sshPort ? t('rules.fixed.managementSources', { segment, sources: sourceList, port: sshPort }) : t('rules.fixed.managementSourcesWeb', { segment, sources: sourceList });
            }
            return sshPort ? t('rules.fixed.management', { segment, port: sshPort }) : t('rules.fixed.managementWeb', { segment });
          }
          // The forwards the filter lets in by itself: enabled ones that translate and keep their own rule.
          const forwards = (snapshot.value.nat?.portForwards ?? []).filter((forward) => forward.enabled && !forward.noRedirect && forward.filterRule === 'auto').length;
          // pfBlockerNG's lists that have a rule, before and after the port forwards and own rules.
          // CrowdSec's two sets have one row: a Deny in both directions on every uplink.
          const crowdsec: PlacedList | undefined = snapshot.value.pfblockerng?.ipSettings?.crowdsec?.enabled
            ? { id: crowdsecID, name: t('pfb.crowdsec.title'), enabled: true, family: 'ipv4', action: 'deny', inbound: {}, outbound: {}, log: Boolean(snapshot.value.pfblockerng.ipSettings.crowdsec.log) } : undefined;
          const lists = placedLists(snapshot.value.pfblockerng?.ipLists ?? [], snapshot.value.pfblockerng?.ipSettings?.place, crowdsec);

          const title = (id: UniqueIdentifier) => byID.get(String(id))?.value.name ?? t('rules.drag.theRule');
          const place = (id: UniqueIdentifier) => t('common.drag.place', { position: order.indexOf(String(id)) + 1, total: order.length });
          const announcements: Announcements = {
            onDragStart: ({ active }) => t('common.drag.start', { item: title(active.id), place: place(active.id) }),
            onDragOver: ({ active, over }) => (over ? t('common.drag.over', { item: title(active.id), place: place(over.id) }) : undefined),
            onDragEnd: ({ active, over }) => (over ? t('common.drag.end', { item: title(active.id), place: place(over.id) }) : t('common.drag.putBack', { item: title(active.id) })),
            onDragCancel: ({ active }) => t('common.drag.cancel', { item: title(active.id), place: place(active.id) }),
          };
          const instructions = { draggable: t('rules.drag.instructions') };
          // A drop is a saved edit: the whole order, guarded by the list's version.
          function dropped({ active, over }: DragEndEvent) {
            if (busy || !over || active.id === over.id) return;
            const next = arrayMove(order, order.indexOf(String(active.id)), order.indexOf(String(over.id)));
            setMoved(next);
            // The row is put elsewhere in the page, which can take the focus off its grip: it goes back there.
            void change(() => api.orderRules(next, list.version)).then(() => { if (document.activeElement === document.body) document.getElementById(`grip-${active.id}`)?.focus(); });
          }

          return (
            <Stack>
              {!management && (
                <Alert color="orange" title={t('common.noManagement.title')}>
                  {t('common.noManagement.text')} <Anchor component={Link} to="/network/interfaces">{t('common.noManagement.link')}</Anchor>{t('common.noManagement.end')}
                </Alert>
              )}
              {management && (
                <Paper component="section" withBorder p="md" aria-labelledby="fixed-rules">
                  <Title order={3} size="h5" mb="xs" id="fixed-rules">{t('rules.fixed.title')}</Title>
                  <ul className="fixed-rules">
                    <li>{t('rules.fixed.established')}</li>
                    <li>{t('rules.fixed.local')}</li>
                    <li><strong>{t('rules.fixed.antiLockout')}</strong> {antiLockout(management.name)}</li>
                    {forwards > 0 && lists.before.length === 0 && <li>{t('rules.fixed.forwards', { forwards })}</li>}
                  </ul>
                </Paper>
              )}
              <ListRules lists={lists.before} counters={firewallCounters} after={false} names={known} canWrite={canWrite} canReadLogs={canReadLogs} />
              {/* The port forwards' rules stand after the lists placed before them, as the filter has them. */}
              {management && forwards > 0 && lists.before.length > 0 && (
                <Paper withBorder p="md"><Text size="sm">{t('rules.fixed.forwards', { forwards })}</Text></Paper>
              )}
              {list.items.length === 0 ? (
                <Alert role="status" title={t('rules.empty.title')}>{t(management && lists.after.length === 0 ? 'rules.empty.dropped' : 'rules.empty.none')}</Alert>
              ) : (
                <>
                  <TextInput label={t('rules.filter.label')} placeholder={t('rules.filter.placeholder')} value={filter} onChange={(event) => { setFilter(event.currentTarget.value); setUnlocked(false); }} />
                  {canWrite && filtered && list.items.length > 1 && <Text c="dimmed" size="sm">{t('rules.filter.locked')}</Text>}
                  {unlocked && <Text c="dimmed" size="sm">{t('rules.dragHint')}</Text>}
                  <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={dropped} accessibility={{ announcements, screenReaderInstructions: instructions }}>
                    <SortableContext items={order} strategy={verticalListSortingStrategy}>
                      <ScrollArea>
                        <Table className="data-table rules" verticalSpacing="xs">
                          <Table.Thead><Table.Tr><Table.Th>#</Table.Th><Table.Th>{t('rules.column.on')}</Table.Th><Table.Th>{t('rules.column.action')}</Table.Th><Table.Th>{t('rules.column.from')}</Table.Th><Table.Th>{t('rules.column.to')}</Table.Th><Table.Th>{t('rules.column.ports')}</Table.Th><Table.Th>{t('rules.column.name')}</Table.Th>{counters && <Table.Th>{t('rules.column.traffic')}</Table.Th>}{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
                          <Table.Tbody>
                            {shown.map(({ item, position }) => (
                              <Row key={item.value.id} item={item} position={position} names={known} counters={counters} canWrite={canWrite} canReadLogs={canReadLogs} unlocked={unlocked} busy={busy}
                                onToggle={() => void change(() => api.saveRule({ ...item.value, enabled: !item.value.enabled }, item))}
                                onEdit={() => setEditing(item)} onDelete={() => setDeleting({ item, position })} />
                            ))}
                          </Table.Tbody>
                        </Table>
                      </ScrollArea>
                    </SortableContext>
                  </DndContext>
                  {shown.length === 0 && <Text c="dimmed" size="sm">{t('rules.filter.noMatch')}</Text>}
                </>
              )}
              <ListRules lists={lists.after} counters={firewallCounters} after names={known} canWrite={canWrite} canReadLogs={canReadLogs} />
              {management && (list.items.length > 0 || lists.after.length > 0) && <Text c="dimmed" size="sm">{t('rules.elseDropped')}</Text>}
              {management && firewallCounters && <PolicyFigures policies={firewallCounters.policies} logged={canReadLogs && snapshot.value.logs?.firewall?.defaultPolicy === true} />}
              {editing && (
                <RuleEditor key={editing === 'new' ? 'new' : editing.value.id} api={api} rule={editing === 'new' ? undefined : editing.value} snapshot={snapshot} onClose={() => setEditing(undefined)} onSessionLost={onSessionLost} onAbandoned={setError}
                  onSave={async (rule) => {
                    try {
                      await api.saveRule(rule, editing === 'new' ? undefined : editing);
                    } catch (error) {
                      // The rule may have changed or gone underneath, or been saved with the answer lost: the
                      // page reads what is saved, so the panel, once closed, opens on that.
                      if (!(error instanceof ApiError && error.status === 401)) await resource.reload();
                      throw error;
                    }
                    onSaved();
                    // A rule just added is not hidden by a filter typed before it.
                    if (editing === 'new') setFilter('');
                    await resource.reload();
                  }} />
              )}
            </Stack>
          );
        }}
      </Loaded>
      <Modal opened={Boolean(deleting)} onClose={() => setDeleting(undefined)} title={t('rules.delete.title')} centered lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
        <Stack>
          <Text>{t('rules.delete.before', { position: deleting?.position ?? '' })}<strong>{deleting?.item.value.name}</strong>{t('rules.delete.after')}</Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setDeleting(undefined)}>{t('common.cancel')}</Button>
            <Button color="red" loading={busy} onClick={() => { const { item } = deleting!; void change(() => api.deleteRule(item.value.id, item.version)).then(() => setDeleting(undefined)); }}>{t('rules.delete.title')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
