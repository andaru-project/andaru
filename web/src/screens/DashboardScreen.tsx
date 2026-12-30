import { DndContext, KeyboardSensor, PointerSensor, closestCenter, pointerWithin, useDroppable, useSensor, useSensors, type Announcements, type CollisionDetection, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { ActionIcon, Alert, Anchor, Badge, Button, Group, Loader, Paper, Stack, Text, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { useElementSize } from '@mantine/hooks';
import { Link } from 'react-router';
import { reportError, type ApiClient } from '../api';
import type { ChangeState } from '../changes';
import { t } from '../i18n';
import { arrange, columnsFor, dropAt, readAcross, withHidden, withShown } from '../dashboardLayout';
import { namesByInterface, zonesByInterface } from '../zones';
import { stateColor, stateLabel, type DashboardLayout, type NotificationList, type Preferences, type Session, type SystemInfo, type UpdateStatus } from '../types';
import { usePolledResource, useResource, useVisiblePoll, type Resource } from '../useResource';
import { Address } from './Address';
import { Loaded } from './Loaded';
import { EditMark, Grip } from './Marks';
import { FirewallWidget } from './FirewallCounters';
import { GettingStartedCard } from './GettingStartedCard';
import { NotificationsWidget } from './NotificationsScreen';
import { PfbWidget } from './PfbWidget';
import { RecentActivityWidget } from './RecentActivityWidget';
import { ResourcesWidget } from './ResourcesWidget';
import { SystemWidget } from './SystemWidget';
import { TrafficWidget, type TrafficChoice } from './TrafficWidget';
import { InterfaceName } from './InterfaceName';
import { ZoneBadge } from './ZoneBadge';

interface DashboardScreenProps {
  api: ApiClient;
  session: Session;
  system: Resource<{ info: SystemInfo; loadedAt: number } | undefined>;
  notifications: Resource<NotificationList | undefined>;
  update?: UpdateStatus;
  // The applies, for the getting-started card; the shell follows them.
  changes?: ChangeState;
  onSessionLost(): void;
}

// zones says which zone each interface is in, and names what the user named its link, both by interface name;
// empty for an account that may not read the saved configuration, or before it has been read.
interface WidgetProps { api: ApiClient; zones: Map<string, string>; zoneColors?: Map<string, string>; names: Map<string, string>; onSessionLost(): void }

const pollMilliseconds = 10_000;

// The room below a column's last widget, while the layout is unlocked: a widget dropped there goes to the end of it.
const columnEnd = 'column-end:';
function ColumnEnd({ column }: { column: number }) {
  const { setNodeRef, isOver } = useDroppable({ id: `${columnEnd}${column}` });
  return <div ref={setNodeRef} className="widget-column-end" data-over={isOver || undefined} />;
}

// A pointer drops on what it is over, a widget or a column's end; the keyboard, which has no pointer, on what is
// closest.
const underPointer: CollisionDetection = (args) => {
  const under = pointerWithin(args);
  return under.length > 0 ? under : closestCenter(args);
};

// A widget is dragged by its grip alone: anywhere else on it, a finger scrolls the page. The grip is a button, so
// the keyboard moves a widget through the same control (Space or Enter picks up and drops, the arrows move,
// Escape puts back). Translate, not Transform: widgets differ in height, and a scaled one is distorted.
// While a widget is carried over another column, the one it would drop before is marked; its own column makes room.
function Widget({ id, title, to, more, unlocked, onHide, children }: { id: string; title: string; to?: string; more?: string; unlocked: boolean; onHide(): void; children: ReactNode }) {
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging, isOver, active, data } = useSortable({ id, disabled: !unlocked });
  const across = isOver && active?.data.current?.sortable?.containerId !== data.sortable.containerId;
  return (
    <Paper ref={setNodeRef} className="widget" data-dragging={isDragging || undefined} data-over={across || undefined} style={{ transform: CSS.Translate.toString(transform), transition }} component="section" withBorder p="md" aria-labelledby={`widget-${id}`}>
      <Group justify="space-between" align="flex-start" wrap="nowrap" mb="sm">
        {/* Every title looks the same. Where a page has the full view, a link at the other edge names it. */}
        <Title order={3} size="h5" id={`widget-${id}`}>{title}</Title>
        <Group gap="xs" wrap="nowrap">
          {to && more && <Anchor component={Link} to={to} size="sm" aria-label={`${title}: ${more}`}>{more} <span aria-hidden="true">→</span></Anchor>}
          {unlocked && <Button size="compact-xs" variant="default" aria-label={t('dashboard.widget.hideLabel', { title })} onClick={onHide}>{t('dashboard.widget.hide')}</Button>}
          {unlocked && <ActionIcon className="widget-grip" size="xl" variant="subtle" color="gray" ref={setActivatorNodeRef} {...attributes} {...listeners} aria-label={t('dashboard.widget.move', { title })}><Grip /></ActionIcon>}
        </Group>
      </Group>
      {children}
    </Paper>
  );
}

function InterfacesWidget({ api, zones, zoneColors, names, onSessionLost }: WidgetProps) {
  const resource = usePolledResource(useCallback(() => api.links(), [api]), onSessionLost, pollMilliseconds);
  return (
    <Loaded resource={resource} what={t('dashboard.interfaces.what')}>
      {({ items }) => {
        const links = items.filter((link) => link.linkType !== 'loopback');
        if (links.length === 0) return <Text c="dimmed">{t('dashboard.interfaces.none')}</Text>;
        return (
          <ul className="plain-list">
            {links.map((link) => {
              const zone = zones.get(link.name);
              return (
                <li key={link.name}>
                  <Group gap="xs"><InterfaceName device={link.name} names={names} /><ZoneBadge name={zone} color={zone ? zoneColors?.get(zone) : undefined} /><Badge variant="dot" color={stateColor[link.operState] ?? 'gray'}>{stateLabel(link.operState)}</Badge></Group>
                  {link.addresses.filter((address) => address.scope !== 'link').map((address) => <Address key={address.address} value={`${address.address}/${address.prefixLength}`} size="xs" />)}
                </li>
              );
            })}
          </ul>
        );
      }}
    </Loaded>
  );
}

// One line for an interface and its prefix, the same for the uplink that holds the delegation and for every
// place a part of it went: who, in which zone, what.
function PrefixLine({ device, names, zone, color, note, prefix }: { device: string; names: Map<string, string>; zone: string | undefined; color?: string; note?: string; prefix: string | null | undefined }) {
  return (
    <div>
      <Group gap="xs"><InterfaceName device={device} names={names} /><ZoneBadge name={zone} color={color} />{note && <Text size="sm" c="dimmed">{note}</Text>}</Group>
      {prefix ? <Address value={prefix} size="xs" /> : <Text className="error-text" size="sm">{t('dashboard.prefixes.noPrefix')}</Text>}
    </div>
  );
}

function PrefixesWidget({ api, zones, zoneColors, names, onSessionLost }: WidgetProps) {
  const resource = usePolledResource(useCallback(() => api.prefixes(), [api]), onSessionLost, pollMilliseconds);
  return (
    <Loaded resource={resource} what={t('dashboard.prefixes.what')}>
      {({ wans }) => {
        if (wans.length === 0) return <Text c="dimmed">{t('dashboard.prefixes.none')}</Text>;
        return (
          <ul className="plain-list">
            {wans.map((wan) => {
              const wanZone = zones.get(wan.interface);
              return (
                <li key={wan.interface}>
                  <PrefixLine device={wan.interface} names={names} zone={wanZone} color={wanZone ? zoneColors?.get(wanZone) : undefined} note={t('dashboard.prefixes.delegated')} prefix={wan.current?.prefix} />
                  {/* A segment's subnet ID and a pool's are separate number spaces, so the prefix is the key. */}
                  <ul className="plain-list prefix-parts">
                    {wan.segments.filter((place) => place.prefix).map((place) => {
                      const z = zones.get(place.interface);
                      return <li key={place.prefix}><PrefixLine device={place.interface} names={names} zone={z} color={z ? zoneColors?.get(z) : undefined} prefix={place.prefix} /></li>;
                    })}
                    {wan.pools.filter((place) => place.prefix).map((place) => {
                      const z = zones.get(place.interface);
                      return <li key={place.prefix}><PrefixLine device={place.interface} names={names} zone={z} color={z ? zoneColors?.get(z) : undefined} note={t('dashboard.prefixes.pool')} prefix={place.prefix} /></li>;
                    })}
                  </ul>
                  {wan.notFitting.length > 0 && <Text className="error-text" size="sm">{t('dashboard.prefixes.noRoom', { names: wan.notFitting.join(', ') })}</Text>}
                </li>
              );
            })}
          </ul>
        );
      }}
    </Loaded>
  );
}

const noZones = new Map<string, string>();

export function DashboardScreen({ api, session, system, notifications, update, changes, onSessionLost }: DashboardScreenProps) {
  // Which zone each interface is in comes from the saved configuration, for accounts that may read it. It is
  // read when the dashboard opens, and again until it has been read: it changes with a save, which is made on
  // another page. zonesKnown says the answer is in, so a choice that depends on it can be made; an account
  // that may not read the configuration has its answer at once, and it is that there are none to know.
  const canReadConfig = session.capabilities.includes('configuration.read');
  const zoneMap = useResource(useCallback(async () => {
    if (!canReadConfig) return { zones: noZones, zoneColors: noZones, names: noZones, snapshot: undefined };
    const snapshot = await api.config();
    const preview = await api.previewNetwork(snapshot.savedVersion);
    const zones = zonesByInterface(snapshot, preview);
    const zoneColors = new Map(snapshot.value.zones.filter((z) => z.color).map((z) => [z.name, z.color!]));
    return { zones, zoneColors, names: namesByInterface(snapshot, preview), snapshot };
  }, [api, canReadConfig]), onSessionLost);
  useVisiblePoll(zoneMap.refresh, pollMilliseconds, !zoneMap.data);
  // A save moves the saved head, here or in another browser; the getting-started card reads the settings again.
  // A reload, not a refresh: a read still out may hold the old settings, and the newest read wins.
  const head = changes?.head;
  const readHead = useRef(head);
  const reloadZoneMap = zoneMap.reload;
  useEffect(() => {
    if (head === readHead.current) return;
    readHead.current = head;
    void reloadZoneMap();
  }, [head, reloadZoneMap]);
  const zones = zoneMap.data?.zones ?? noZones;
  const zoneColors = zoneMap.data?.zoneColors ?? noZones;
  const names = zoneMap.data?.names ?? noZones;
  const zonesKnown = zoneMap.data !== undefined;
  const trafficChoice = useState<TrafficChoice>({});
  const all: Array<{ id: string; title: string; to?: string; more?: string; capability: string; body: ReactNode }> = [
    { id: 'system', title: t('dashboard.system.title'), to: '/system/details', more: t('dashboard.system.more'), capability: 'status.read', body: <Loaded resource={system} what={t('system.what')}>{(loaded) => loaded && <SystemWidget info={loaded.info} loadedAt={loaded.loadedAt} update={update} />}</Loaded> },
    { id: 'interfaces', title: t('dashboard.interfaces.title'), to: '/network/interfaces', more: t('dashboard.interfaces.more'), capability: 'status.read', body: <InterfacesWidget api={api} zones={zones} zoneColors={zoneColors} names={names} onSessionLost={onSessionLost} /> },
    { id: 'resources', title: t('dashboard.resources.title'), capability: 'status.read', body: <ResourcesWidget api={api} onSessionLost={onSessionLost} /> },
    { id: 'traffic', title: t('dashboard.traffic.title'), capability: 'status.read', body: <TrafficWidget api={api} zones={zones} zoneColors={zoneColors} names={names} zonesKnown={zonesKnown} choice={trafficChoice} onSessionLost={onSessionLost} /> },
    { id: 'prefixes', title: t('dashboard.prefixes.title'), capability: 'status.read', body: <PrefixesWidget api={api} zones={zones} zoneColors={zoneColors} names={names} onSessionLost={onSessionLost} /> },
    { id: 'firewall', title: t('dashboard.firewall.title'), ...(canReadConfig && { to: '/firewall/rules', more: t('dashboard.firewall.more') }), capability: 'status.read', body: <FirewallWidget api={api} onSessionLost={onSessionLost} /> },
    { id: 'pfblockerng', title: t('dashboard.pfb.title'), to: '/pfblockerng/update', more: t('dashboard.pfb.more'), capability: canReadConfig ? 'configuration.read' : 'status.read', body: <PfbWidget api={api} session={session} onSessionLost={onSessionLost} /> },
    { id: 'activity', title: t('dashboard.activity.title'), to: '/system/audit', more: t('dashboard.activity.more'), capability: 'audit.read', body: <RecentActivityWidget api={api} onSessionLost={onSessionLost} /> },
    { id: 'notifications', title: t('dashboard.notifications.title'), to: '/system/notifications', more: t('dashboard.notifications.more'), capability: 'notifications.read', body: <NotificationsWidget resource={notifications} /> },
  ];
  const allowed = all.filter((widget) => session.capabilities.includes(widget.capability));

  // The layout is kept with the account. It is read before any widget shows, so a hidden widget never loads (but for
  // the notifications, which the header shares) and nothing jumps; what the user then changes shows at once and is
  // saved behind it. While it cannot be read the default order shows and the layout stays locked: a save would replace
  // preferences this page has not seen.
  const preferences = useResource(useCallback(() => api.preferences(), [api]), onSessionLost);
  useVisiblePoll(preferences.refresh, pollMilliseconds, !preferences.data);
  const [edited, setEdited] = useState<DashboardLayout>();
  const [unlocked, setUnlocked] = useState(false);
  const [saveError, setSaveError] = useState('');
  const editButton = useRef<HTMLButtonElement>(null);
  const pageTitle = useRef<HTMLHeadingElement>(null);
  const layout = arrange(all.map((widget) => widget.id), edited ?? preferences.data?.dashboard);
  const placed = layout.order.flatMap((id) => allowed.filter((widget) => widget.id === id));
  const shown = placed.filter((widget) => !layout.hidden.includes(widget.id));
  const hidden = placed.filter((widget) => layout.hidden.includes(widget.id));
  // As many columns as fit at 20rem each, one before the width is known. The widgets are dealt to them in turn,
  // so they read across in their order and each column is as tall as its own widgets.
  const { ref: gridRef, width: gridWidth } = useElementSize();
  const columnCount = Math.max(1, Math.floor((gridWidth + 16) / (320 + 16)));
  const shownIds = shown.map((widget) => widget.id);
  const columnIds = columnsFor(shownIds, columnCount, layout.columns?.[columnCount]);
  const columns = columnIds.map((column) => column.map((id) => shown.find((widget) => widget.id === id)!));
  // A drag starts after a few pixels, so a tap on the grip is not one.
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 4 } }), useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }));

  // Saves go one at a time, and a save that a newer one has overtaken is not sent: every save is the whole layout.
  // Each is laid over the document as it is now, which another tab may have changed since this page loaded. The engine
  // keeps no version of it to refuse a save by, so of two layouts the last one wins. What this page changed is kept until
  // it is saved, so one overtaken or failed save loses none of it.
  const sending = useRef(Promise.resolve());
  const newest = useRef(0);
  const changed = useRef<Preferences>({});
  function store(patch: Preferences) {
    changed.current = { ...changed.current, ...patch };
    setSaveError('');
    const mine = ++newest.current;
    sending.current = sending.current.then(async () => {
      if (mine !== newest.current) return;
      try {
        await api.savePreferences({ ...await api.preferences(), ...changed.current });
        if (mine === newest.current) changed.current = {};
      } catch (error) {
        if (mine === newest.current) reportError(error, onSessionLost, setSaveError);
      }
    });
  }
  function save(next: DashboardLayout) {
    setEdited(next);
    store({ dashboard: next });
  }
  const [dismissed, setDismissed] = useState(false);
  function dismiss() {
    setDismissed(true);
    store({ gettingStartedDismissed: true });
    (editButton.current ?? pageTitle.current)?.focus();
  }
  const snapshot = zoneMap.data?.snapshot;
  const showGettingStarted = snapshot && changes && preferences.data && !dismissed && preferences.data.gettingStartedDismissed !== true;
  // The button that hid or showed a widget goes with it; focus goes to the edit button, not to the top of the page.
  function toggle(id: string) {
    save({ ...layout, hidden: layout.hidden.includes(id) ? layout.hidden.filter((item) => item !== id) : [...layout.hidden, id] });
    editButton.current?.focus();
  }

  // What a screen reader hears while a widget moves: its title and its place, not the library's identifiers.
  const name = (id: UniqueIdentifier) => all.find((widget) => widget.id === id)?.title ?? String(id);
  const place = (id: UniqueIdentifier) => {
    if (String(id).startsWith(columnEnd)) return columnCount > 1 ? t('dashboard.drag.columnEnd', { column: Number(String(id).slice(columnEnd.length)) + 1 }) : t('dashboard.drag.end');
    const column = columnIds.findIndex((items) => items.includes(String(id)));
    // A widget that left the page while it was carried has no place to name.
    if (column < 0) return t('dashboard.drag.gone');
    const position = { position: columnIds[column].indexOf(String(id)) + 1, total: columnIds[column].length };
    return columnCount > 1 ? t('dashboard.drag.positionInColumn', { ...position, column: column + 1 }) : t('dashboard.drag.position', position);
  };
  const announcements: Announcements = {
    onDragStart: ({ active }) => t('dashboard.drag.start', { name: name(active.id), place: place(active.id) }),
    onDragOver: ({ active, over }) => (over ? t('dashboard.drag.over', { name: name(active.id), place: place(over.id) }) : undefined),
    onDragEnd: ({ active, over }) => (over ? t('dashboard.drag.drop', { name: name(active.id), place: place(over.id) }) : t('dashboard.drag.putBack', { name: name(active.id) })),
    onDragCancel: ({ active }) => t('dashboard.drag.cancel', { name: name(active.id), place: place(active.id) }),
  };
  const instructions = { draggable: t('dashboard.drag.instructions') };

  // A drop lands on a widget, or on the room below a column's last one. What is saved is the columns as they now
  // are, for this column count beside those made at others, and the same read across for a count not arranged.
  function dropped({ active, over }: DragEndEvent) {
    if (!over || active.id === over.id) return;
    const target = String(over.id);
    const end = target.startsWith(columnEnd);
    const column = end ? Number(target.slice(columnEnd.length)) : columnIds.findIndex((items) => items.includes(target));
    // The arrangement keeps the hidden widgets where they were, so one shown again comes back to its place.
    const base = withHidden(layout.columns?.[columnCount], columnIds, shownIds, layout.order);
    const next = dropAt(base, String(active.id), column, end ? undefined : target);
    const shownNext = next.map((items) => items.filter((id) => shownIds.includes(id)));
    if (JSON.stringify(shownNext) === JSON.stringify(columnIds)) return;
    save({ ...layout, order: withShown(layout.order, shownIds, readAcross(shownNext)), columns: { ...layout.columns, [columnCount]: next } });
  }

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={2} ref={pageTitle} tabIndex={-1}>{t('page.root')}</Title>
        {allowed.length > 0 && <Group gap="xs">
          {unlocked && <Button size="xs" variant="default" onClick={() => save({})}>{t('dashboard.layout.reset')}</Button>}
          {/* The name says what a press does, so it is not also a pressed button. */}
          <Button ref={editButton} size="xs" variant="default" disabled={!preferences.data} leftSection={<EditMark editing={unlocked} />} onClick={() => setUnlocked(!unlocked)}>{unlocked ? t('common.done') : t('dashboard.layout.edit')}</Button>
        </Group>}
      </Group>
      {allowed.length > 0 && preferences.error && !preferences.data && <Text c="dimmed" size="sm">{t('dashboard.layout.unavailable', { error: preferences.error })}</Text>}
      {saveError && <Alert color="red" role="alert" title={t('dashboard.notSaved')}>{saveError}</Alert>}
      {showGettingStarted && <GettingStartedCard snapshot={snapshot} changes={changes} capabilities={session.capabilities} onDismiss={dismiss} />}
      {allowed.length === 0 ? <Alert role="status">{t('dashboard.noWidgets')}</Alert> : !preferences.data && !preferences.error ? <Loader aria-label={t('dashboard.layout.loading')} /> : (
        <DndContext sensors={sensors} collisionDetection={underPointer} onDragEnd={dropped} accessibility={{ announcements, screenReaderInstructions: instructions }}>
          <div className="widget-columns" ref={gridRef} data-unlocked={unlocked || undefined}>
            {columns.map((column, index) => (
              <SortableContext key={index} items={columnIds[index]} strategy={verticalListSortingStrategy}>
                <div className="widget-column">
                  {column.map(({ id, title, to, more, body }) => <Widget key={id} id={id} title={title} to={to} more={more} unlocked={unlocked} onHide={() => toggle(id)}>{body}</Widget>)}
                  {unlocked && <ColumnEnd column={index} />}
                </div>
              </SortableContext>
            ))}
          </div>
        </DndContext>
      )}
      {allowed.length > 0 && shown.length === 0 && <Alert role="status">{unlocked ? t('dashboard.allHidden') : t('dashboard.allHiddenLocked')}</Alert>}
      {unlocked && hidden.length > 0 && (
        <Paper component="section" withBorder p="md" aria-labelledby="hidden-widgets">
          <Title order={3} size="h5" mb="sm" id="hidden-widgets">{t('dashboard.hidden')}</Title>
          <ul className="plain-list">
            {hidden.map(({ id, title }) => <li key={id}><Group justify="space-between"><Text>{title}</Text><Button size="compact-xs" variant="default" aria-label={t('dashboard.widget.showLabel', { title })} onClick={() => toggle(id)}>{t('dashboard.widget.show')}</Button></Group></li>)}
          </ul>
        </Paper>
      )}
    </Stack>
  );
}
