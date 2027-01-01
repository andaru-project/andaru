import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { ActionIcon, Alert, Anchor, Badge, Button, Group, Modal, Paper, ScrollArea, SegmentedControl, Stack, Switch, Table, Tabs, Text, TextInput, Title, VisuallyHidden } from '@mantine/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { formatAddressRef, isAddressLiteral } from '../aliasLiteral';
import { ApiError, reportError, saveFailure, type ApiClient } from '../api';
import { t } from '../i18n';
import type { OneToOneNat, OutboundNat, OutboundNatMode, PortForward, SavedObject, Session, Snapshot } from '../types';
import { zoneColorMap } from '../zones';
import { useResource } from '../useResource';
import { Address } from './Address';
import { Loaded } from './Loaded';
import { LoggedPackets } from './LoggedPackets';
import { EditMark, Grip } from './Marks';
import { OneToOneEditor, PortForwardEditor } from './NatEditors';
import { ZoneBadge } from './ZoneBadge';

interface NatScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const tabs = ['port-forwards', 'one-to-one', 'outbound'];

const protocolLabel = (protocol: PortForward['protocol']) => t(protocol === 'tcp-udp' ? 'common.protocol.tcpUdp' : `common.protocol.${protocol}`);

function orderedEntries<T extends { id: string }>(
  items: Array<SavedObject<T>>,
  pendingOrder: string[] | undefined,
): { order: string[]; byId: Map<string, SavedObject<T>>; ordered: Array<SavedObject<T>> } {
  const savedOrder = items.map((item) => item.value.id);
  const order = pendingOrder
    ? [...pendingOrder, ...savedOrder.filter((id) => !pendingOrder.includes(id))]
    : savedOrder;
  const byId = new Map(items.map((item) => [item.value.id, item]));
  const ordered = order.flatMap((id) => byId.get(id) ?? []);
  return { order, byId, ordered };
}

function NatOrderToolbar({
  description, canWrite, unlocked, filtered, count, addLabel, onToggleUnlock, onAdd,
}: {
  description: string;
  canWrite: boolean;
  unlocked: boolean;
  filtered: boolean;
  count: number;
  addLabel: string;
  onToggleUnlock(): void;
  onAdd(): void;
}) {
  return (
    <Group justify="space-between" align="flex-end" wrap="wrap">
      <Text size="sm" c="dimmed">{description}</Text>
      {canWrite && (
        <Group gap="xs">
          <Button
            size="xs"
            variant="default"
            disabled={!unlocked && (filtered || count < 2)}
            leftSection={<EditMark editing={unlocked} />}
            onClick={onToggleUnlock}
          >
            {t(unlocked ? 'common.done' : 'nat.editOrder')}
          </Button>
          <Button size="xs" disabled={unlocked} onClick={onAdd}>{addLabel}</Button>
        </Group>
      )}
    </Group>
  );
}

function PortForwardRow({
  item, position, zones, zoneColors, addresses, canWrite, canReadLogs, unlocked, busy, onToggle, onEdit, onDelete,
}: {
  item: SavedObject<PortForward>;
  position: number;
  zones: Map<string, string>;
  zoneColors: Map<string, string>;
  addresses: Map<string, string>;
  canWrite: boolean;
  canReadLogs: boolean;
  unlocked: boolean;
  busy: boolean;
  onToggle(): void;
  onEdit(): void;
  onDelete(): void;
}) {
  const pf = item.value;
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: pf.id, disabled: !unlocked || busy });
  const title = t('nat.forward.rowTitle', { position, name: pf.name });

  return (
    <Table.Tr ref={setNodeRef} id={pf.id} className="rule" data-disabled={!pf.enabled || undefined} data-dragging={isDragging || undefined} style={{ transform: CSS.Translate.toString(transform), transition }}>
      <Table.Td data-label={t('nat.column.position')} data-column="position">
        <Group gap="xs" wrap="nowrap">
          {unlocked && (
            <ActionIcon className="widget-grip" size="lg" variant="subtle" color="gray" id={`grip-${pf.id}`} data-disabled={busy || undefined} ref={setActivatorNodeRef} {...attributes} {...listeners} aria-label={t('nat.row.move', { title })}>
              <Grip />
            </ActionIcon>
          )}
          <Text size="sm" className="tabular">{position}</Text>
        </Group>
      </Table.Td>
      <Table.Td data-label={t('nat.column.enabled')} data-column="enabled">
        {canWrite && !unlocked
          ? <Switch checked={pf.enabled} disabled={busy} onChange={onToggle} aria-label={t('nat.row.enable', { title })} />
          : <Text size="sm">{t(pf.enabled ? 'common.on' : 'common.off')}</Text>}
      </Table.Td>
      <Table.Td data-label={t('nat.column.ingress')}>
        <Group gap={6}>
          {pf.ingressZones.map((id) => <ZoneBadge key={id} name={zones.get(id) ?? t('common.unknownZone')} color={zoneColors.get(id)} />)}
        </Group>
      </Table.Td>
      <Table.Td data-label={t('nat.column.match')}>
        <Stack gap={2}>
          <Group gap={6} wrap="wrap">
            <Badge size="xs" variant="light" color="gray" className="plain-badge">{protocolLabel(pf.protocol)}</Badge>
            <Text size="sm" ff="monospace">{pf.ports}</Text>
            {pf.family === 'ipv6' && <Badge size="xs" variant="light" color="teal" className="plain-badge">{t('common.family.ipv6')}</Badge>}
          </Group>
          <Group gap={4} wrap="wrap">
            {pf.from.length > 0 && (
              <Text size="xs" c="dimmed">
                {t(pf.fromNegated ? 'nat.forward.fromNot' : 'nat.forward.from', { sources: pf.from.map((id) => formatAddressRef(id, addresses)).join(', ') })}
              </Text>
            )}
            <Text size="xs" c="dimmed">
              {t(pf.toNegated ? 'nat.forward.toNot' : 'nat.forward.to', { destination: pf.to.self ? t('nat.forward.thisFirewall') : formatAddressRef(pf.to.address ?? '', addresses) })}
            </Text>
          </Group>
        </Stack>
      </Table.Td>
      <Table.Td data-label={t('nat.column.target')}>
        {pf.noRedirect ? (
          <Badge size="xs" variant="light" color="gray" className="plain-badge">{t('nat.forward.noRedirect')}</Badge>
        ) : (
          <Stack gap={2}>
            <Group gap={4} wrap="wrap">
              {pf.target?.self
                ? <Badge size="xs" variant="filled" color="dark" tt="none">{t('common.thisFirewall')}</Badge>
                : <Address value={pf.target?.address ?? ''} />}
              {pf.targetPort !== undefined && <Text size="xs" ff="monospace">:{pf.targetPort}</Text>}
            </Group>
            <Group gap={4} wrap="wrap">
              {pf.filterRule === 'auto' && <Badge size="xs" variant="light" color="green" className="plain-badge">{t('nat.forward.autoRule')}</Badge>}
              {pf.reflection && <Badge size="xs" variant="outline" color="gray">{t('nat.reflection')}</Badge>}
              {pf.log && <Badge size="xs" variant="outline" color="gray">{t('nat.forward.logs')}</Badge>}
            </Group>
          </Stack>
        )}
      </Table.Td>
      <Table.Td data-label={t('nat.column.name')} data-column="name">
        <Text size="sm" fw={600}>{pf.name}</Text>
        {pf.description && <Text size="sm" c="dimmed">{pf.description}</Text>}
        {canReadLogs && pf.log && !pf.noRedirect && <LoggedPackets id={pf.id} name={title} />}
      </Table.Td>
      {canWrite && (
        <Table.Td className="rule-actions">
          <Group gap="xs" wrap="nowrap">
            <Button size="compact-xs" variant="default" disabled={busy || unlocked} aria-label={t('nat.row.edit', { title })} onClick={onEdit}>{t('common.edit')}</Button>
            <Button size="compact-xs" variant="subtle" color="red" disabled={busy || unlocked} aria-label={t('nat.row.delete', { title })} onClick={onDelete}>{t('common.delete')}</Button>
          </Group>
        </Table.Td>
      )}
    </Table.Tr>
  );
}

function OneToOneRow({
  item, position, zones, zoneColors, addresses, canWrite, unlocked, busy, onToggle, onEdit, onDelete,
}: {
  item: SavedObject<OneToOneNat>;
  position: number;
  zones: Map<string, string>;
  zoneColors: Map<string, string>;
  addresses: Map<string, string>;
  canWrite: boolean;
  unlocked: boolean;
  busy: boolean;
  onToggle(): void;
  onEdit(): void;
  onDelete(): void;
}) {
  const entry = item.value;
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: entry.id, disabled: !unlocked || busy });
  const title = t('nat.oneToOne.rowTitle', { position, name: entry.name });

  return (
    <Table.Tr ref={setNodeRef} id={entry.id} className="rule" data-disabled={!entry.enabled || undefined} data-dragging={isDragging || undefined} style={{ transform: CSS.Translate.toString(transform), transition }}>
      <Table.Td data-label={t('nat.column.position')} data-column="position">
        <Group gap="xs" wrap="nowrap">
          {unlocked && (
            <ActionIcon className="widget-grip" size="lg" variant="subtle" color="gray" id={`grip-${entry.id}`} data-disabled={busy || undefined} ref={setActivatorNodeRef} {...attributes} {...listeners} aria-label={t('nat.row.move', { title })}>
              <Grip />
            </ActionIcon>
          )}
          <Text size="sm" className="tabular">{position}</Text>
        </Group>
      </Table.Td>
      <Table.Td data-label={t('nat.column.enabled')} data-column="enabled">
        {canWrite && !unlocked
          ? <Switch checked={entry.enabled} disabled={busy} onChange={onToggle} aria-label={t('nat.row.enable', { title })} />
          : <Text size="sm">{t(entry.enabled ? 'common.on' : 'common.off')}</Text>}
      </Table.Td>
      <Table.Td data-label={t('nat.column.zone')}>
        <ZoneBadge name={zones.get(entry.zone) ?? t('common.unknownZone')} color={zoneColors.get(entry.zone)} />
      </Table.Td>
      <Table.Td data-label={t('nat.column.external')}>
        {entry.noBinat
          ? <Badge size="xs" variant="light" color="gray" className="plain-badge">{t('nat.oneToOne.noBinat')}</Badge>
          : <Address value={entry.external ?? ''} />}
      </Table.Td>
      <Table.Td data-label={t('nat.column.internal')}>
        <Address value={entry.internal} />
      </Table.Td>
      <Table.Td data-label={t('nat.column.destination')}>
        <Group gap={4} wrap="wrap">
          {entry.noBinat || entry.destination.length === 0 ? (
            <Text size="sm" c="dimmed">{t('nat.oneToOne.anyDestination')}</Text>
          ) : (
            <>
              {entry.destinationNegated && <Text size="sm" fw={600}>{t('common.not')}</Text>}
              {entry.destination.map((id, idx) => {
                const aliasName = addresses.get(id);
                const literal = !aliasName && isAddressLiteral(id);
                return (
                  <Badge key={`${id}-${idx}`} className={literal ? undefined : 'alias'} ff={literal ? 'monospace' : undefined} variant="default" tt="none">
                    {aliasName ?? (literal ? id : t('aliases.unknown'))}
                  </Badge>
                );
              })}
            </>
          )}
          {entry.reflection && <Badge size="xs" variant="outline" color="gray">{t('nat.reflection')}</Badge>}
        </Group>
      </Table.Td>
      <Table.Td data-label={t('nat.column.name')} data-column="name">
        <Text size="sm" fw={600}>{entry.name}</Text>
        {entry.description && <Text size="sm" c="dimmed">{entry.description}</Text>}
      </Table.Td>
      {canWrite && (
        <Table.Td className="rule-actions">
          <Group gap="xs" wrap="nowrap">
            <Button size="compact-xs" variant="default" disabled={busy || unlocked} aria-label={t('nat.row.edit', { title })} onClick={onEdit}>{t('common.edit')}</Button>
            <Button size="compact-xs" variant="subtle" color="red" disabled={busy || unlocked} aria-label={t('nat.row.delete', { title })} onClick={onDelete}>{t('common.delete')}</Button>
          </Group>
        </Table.Td>
      )}
    </Table.Tr>
  );
}

export function NatScreen({ api, session, onSaved, onSessionLost }: NatScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const readSeq = useRef(0);
  const load = useCallback(async () => {
    const seq = ++readSeq.current;
    for (let tries = 0; ; tries++) {
      const [forwards, oneToOne, outbound, snapshot] = await Promise.all([
        api.portForwards(),
        api.oneToOneNats(),
        api.outboundNat(),
        api.config(),
      ]);
      if ((forwards.savedVersion === snapshot.savedVersion && oneToOne.savedVersion === snapshot.savedVersion) || tries === 2) {
        return { forwards, oneToOne, outbound, snapshot, seq };
      }
    }
  }, [api]);

  const resource = useResource(load, onSessionLost);

  // Another page links to an entry as ?tab=<tab>#<id>.
  const [search] = useSearchParams();
  const [tab, setTab] = useState<string>(() => tabs.find((name) => name === search.get('tab')) ?? 'port-forwards');
  const [filter, setFilter] = useState('');
  const [unlocked, setUnlocked] = useState(false);
  const [editingForward, setEditingForward] = useState<SavedObject<PortForward> | 'new'>();
  const [editingOneToOne, setEditingOneToOne] = useState<SavedObject<OneToOneNat> | 'new'>();
  const [deleting, setDeleting] = useState<
    | { kind: 'port-forward'; item: SavedObject<PortForward>; position: number }
    | { kind: 'one-to-one'; item: SavedObject<OneToOneNat>; position: number }
  >();
  const [moved, setMoved] = useState<{ tab: 'port-forwards' | 'one-to-one'; order: string[] }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  // Outbound NAT singleton state.
  const [outboundOverride, setOutboundOverride] = useState<{ value: SavedObject<OutboundNat> | null; afterSeq: number } | undefined>();
  const [outboundMode, setOutboundMode] = useState<OutboundNatMode>('none');
  const [outboundBaseVersion, setOutboundBaseVersion] = useState('0');
  const [outboundDirty, setOutboundDirty] = useState(false);
  const [seenData, setSeenData] = useState<{ snapshot: Snapshot; outbound: SavedObject<OutboundNat> | null; seq: number } | undefined>();
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  if (resource.data && resource.data !== seenData && !busy) {
    setSeenData(resource.data);
    const supersedes = !outboundOverride || resource.data.seq > outboundOverride.afterSeq;
    if (supersedes) {
      if (outboundOverride) setOutboundOverride(undefined);
      if (!outboundDirty) {
        setOutboundMode(resource.data.outbound?.value.mode ?? 'none');
        setOutboundBaseVersion(resource.data.outbound?.version ?? '0');
      }
    }
  }

  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );

  async function change(send: () => Promise<unknown>, conflict: 'portForwards' | 'oneToOne') {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      await send();
      onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 412) {
        setError(t(`nat.conflict.${conflict}`));
      } else {
        reportError(requestError, onSessionLost, setError);
      }
      if (requestError instanceof ApiError && requestError.status === 401) return;
    }
    await resource.reload();
    if (mounted.current) {
      setMoved(undefined);
      setBusy(false);
    }
  }

  async function saveOutbound() {
    if (!canWrite || busy) return;
    setBusy(true);
    setError('');
    try {
      const saved = await api.saveOutboundNat({ mode: outboundMode }, outboundBaseVersion);
      if (!mounted.current) return;
      setOutboundOverride({ value: saved, afterSeq: readSeq.current });
      setOutboundMode(saved.value.mode);
      setOutboundBaseVersion(saved.version);
      setOutboundDirty(false);
      onSaved();
      await resource.reload();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 401) return onSessionLost();
      if (mounted.current) setError(saveFailure(requestError, new Map(), t('nat.outbound.noun'), 'reset'));
      if (requestError instanceof ApiError && requestError.status === 412) {
        await resource.reload();
      }
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  function switchTab(next: string | null) {
    if (!next || next === tab || busy) return;
    setTab(next);
    setFilter('');
    setUnlocked(false);
    setMoved(undefined);
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div>
          <Title order={2}>{t('nat.title')}</Title>
          <Text c="dimmed">{t('nat.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('common.refresh')}</Button>
      </Group>

      {error && <Alert color="red" role="alert" title={t('nat.notChanged')} withCloseButton onClose={() => setError('')}>{error}</Alert>}

      <Loaded resource={resource} what={t('nat.what')}>
        {({ forwards, oneToOne, outbound, snapshot }) => {
          const zones = new Map(snapshot.value.zones.map((z) => [z.id, z.name]));
          const zoneColors = zoneColorMap(snapshot.value.zones);
          const addresses = new Map((snapshot.value.aliases?.addresses ?? []).map((a) => [a.id, a.name]));
          const management = snapshot.value.segments.find((s) => s.id === snapshot.value.management?.segment);
          const effectiveOutbound = outboundOverride ? outboundOverride.value : outbound;
          const savedOutboundMode: OutboundNatMode = effectiveOutbound?.value.mode ?? 'none';
          const outboundServerVersion = effectiveOutbound?.version ?? '0';
          const outboundRemoteChanged = outboundDirty && outboundServerVersion !== outboundBaseVersion;

          const words = filter.toLowerCase().split(/\s+/).filter(Boolean);

          const { order: pfOrder, byId: pfById, ordered: pfItems } = orderedEntries(
            forwards.items,
            moved?.tab === 'port-forwards' ? moved.order : undefined,
          );
          const pfFiltered = filter.trim() !== '' && forwards.items.length > 0;
          const pfShown = pfItems
            .map((item, idx) => ({ item, position: idx + 1 }))
            .filter(({ item }) => {
              if (words.length === 0) return true;
              const pf = item.value;
              const text = [
                pf.name, pf.description ?? '', pf.protocol, pf.ports, pf.family ?? 'ipv4',
                pf.target?.address ?? (pf.target?.self ? t('nat.forward.thisFirewall') : ''),
                pf.targetPort !== undefined ? String(pf.targetPort) : '',
                ...pf.ingressZones.map((id) => zones.get(id) ?? ''),
                ...pf.from.map((id) => formatAddressRef(id, addresses, '')),
                pf.to.address ? formatAddressRef(pf.to.address, addresses, '') : t('nat.forward.thisFirewall'),
              ].join(' ').toLowerCase();
              return words.every((w) => text.includes(w));
            });

          const { order: o2oOrder, byId: o2oById, ordered: o2oItems } = orderedEntries(
            oneToOne.items,
            moved?.tab === 'one-to-one' ? moved.order : undefined,
          );
          const o2oFiltered = filter.trim() !== '' && oneToOne.items.length > 0;
          const o2oShown = o2oItems
            .map((item, idx) => ({ item, position: idx + 1 }))
            .filter(({ item }) => {
              if (words.length === 0) return true;
              const entry = item.value;
              const text = [
                entry.name, entry.description ?? '', entry.external ?? '', entry.internal,
                zones.get(entry.zone) ?? '',
                ...entry.destination.map((id) => formatAddressRef(id, addresses, '')),
              ].join(' ').toLowerCase();
              return words.every((w) => text.includes(w));
            });

          const makeAnnouncements = (order: string[], titleOf: (id: UniqueIdentifier) => string): Announcements => {
            const place = (id: UniqueIdentifier) => t('common.drag.place', { position: order.indexOf(String(id)) + 1, total: order.length });
            return {
              onDragStart: ({ active }) => t('common.drag.start', { item: titleOf(active.id), place: place(active.id) }),
              onDragOver: ({ active, over }) => (over ? t('common.drag.over', { item: titleOf(active.id), place: place(over.id) }) : undefined),
              onDragEnd: ({ active, over }) => (over ? t('common.drag.end', { item: titleOf(active.id), place: place(over.id) }) : t('common.drag.putBack', { item: titleOf(active.id) })),
              onDragCancel: ({ active }) => t('common.drag.cancel', { item: titleOf(active.id), place: place(active.id) }),
            };
          };
          const instructions = { draggable: t('nat.dragInstructions') };

          function handleDrop(
            tabKey: 'port-forwards' | 'one-to-one',
            order: string[],
            version: string,
            conflict: 'portForwards' | 'oneToOne',
            saveOrder: (ids: string[], ver: string) => Promise<unknown>,
          ) {
            return ({ active, over }: DragEndEvent) => {
              if (busy || !over || active.id === over.id) return;
              const next = arrayMove(order, order.indexOf(String(active.id)), order.indexOf(String(over.id)));
              setMoved({ tab: tabKey, order: next });
              void change(() => saveOrder(next, version), conflict).then(() => {
                if (document.activeElement === document.body) document.getElementById(`grip-${active.id}`)?.focus();
              });
            };
          }

          return (
            <Stack>
              {!management && (
                <Alert color="orange" title={t('common.noManagement.title')}>
                  {t('common.noManagement.text')}{' '}
                  <Anchor component={Link} to="/network/interfaces">{t('common.noManagement.link')}</Anchor>{t('common.noManagement.end')}
                </Alert>
              )}

              <Tabs value={tab} onChange={switchTab}>
                <Tabs.List>
                  <Tabs.Tab value="port-forwards">{t('nat.tab.portForwards', { count: forwards.items.length })}</Tabs.Tab>
                  <Tabs.Tab value="one-to-one">{t('nat.tab.oneToOne', { count: oneToOne.items.length })}</Tabs.Tab>
                  <Tabs.Tab value="outbound">{t('nat.tab.outbound')}</Tabs.Tab>
                </Tabs.List>

                <Tabs.Panel value="port-forwards" pt="md">
                  <Stack>
                    <NatOrderToolbar
                      description={t('nat.forward.intro')}
                      canWrite={canWrite}
                      unlocked={unlocked}
                      filtered={pfFiltered}
                      count={forwards.items.length}
                      addLabel={t('nat.forward.add')}
                      onToggleUnlock={() => setUnlocked(!unlocked)}
                      onAdd={() => setEditingForward('new')}
                    />

                    {forwards.items.length === 0 ? (
                      <Alert role="status" title={t('nat.forward.empty.title')}>{t('nat.forward.empty.text')}</Alert>
                    ) : (
                      <>
                        <TextInput
                          label={t('nat.forward.filter.label')}
                          placeholder={t('nat.forward.filter.placeholder')}
                          value={filter}
                          onChange={(e) => { setFilter(e.currentTarget.value); setUnlocked(false); }}
                        />
                        {canWrite && pfFiltered && forwards.items.length > 1 && (
                          <Text c="dimmed" size="sm">{t('nat.filterLocked')}</Text>
                        )}
                        {unlocked && <Text c="dimmed" size="sm">{t('nat.dragHint')}</Text>}
                        <DndContext
                          sensors={sensors}
                          collisionDetection={closestCenter}
                          onDragEnd={handleDrop('port-forwards', pfOrder, forwards.version, 'portForwards', (ids, ver) => api.orderPortForwards(ids, ver))}
                          accessibility={{
                            announcements: makeAnnouncements(pfOrder, (id) => pfById.get(String(id))?.value.name ?? t('nat.forward.thePortForward')),
                            screenReaderInstructions: instructions,
                          }}
                        >
                          <SortableContext items={pfOrder} strategy={verticalListSortingStrategy}>
                            <ScrollArea>
                              <Table className="data-table rules" verticalSpacing="xs">
                                <Table.Thead>
                                  <Table.Tr>
                                    <Table.Th>#</Table.Th>
                                    <Table.Th>{t('nat.column.on')}</Table.Th>
                                    <Table.Th>{t('nat.column.ingress')}</Table.Th>
                                    <Table.Th>{t('nat.column.match')}</Table.Th>
                                    <Table.Th>{t('nat.column.target')}</Table.Th>
                                    <Table.Th>{t('nat.column.name')}</Table.Th>
                                    {canWrite && <Table.Th><VisuallyHidden>{t('common.actions')}</VisuallyHidden></Table.Th>}
                                  </Table.Tr>
                                </Table.Thead>
                                <Table.Tbody>
                                  {pfShown.map(({ item, position }) => (
                                    <PortForwardRow
                                      key={item.value.id}
                                      item={item}
                                      position={position}
                                      zones={zones}
                                      zoneColors={zoneColors}
                                      addresses={addresses}
                                      canWrite={canWrite}
                                      canReadLogs={session.capabilities.includes('logs.read')}
                                      unlocked={unlocked}
                                      busy={busy}
                                      onToggle={() => {
                                        const { id: _id, ...rest } = item.value;
                                        void _id;
                                        void change(() => api.savePortForward({ ...rest, enabled: !item.value.enabled }, item), 'portForwards');
                                      }}
                                      onEdit={() => setEditingForward(item)}
                                      onDelete={() => setDeleting({ kind: 'port-forward', item, position })}
                                    />
                                  ))}
                                </Table.Tbody>
                              </Table>
                            </ScrollArea>
                          </SortableContext>
                        </DndContext>
                        {pfShown.length === 0 && <Text c="dimmed" size="sm">{t('nat.forward.filter.noMatch')}</Text>}
                      </>
                    )}
                  </Stack>
                </Tabs.Panel>

                <Tabs.Panel value="one-to-one" pt="md">
                  <Stack>
                    <NatOrderToolbar
                      description={t('nat.oneToOne.intro')}
                      canWrite={canWrite}
                      unlocked={unlocked}
                      filtered={o2oFiltered}
                      count={oneToOne.items.length}
                      addLabel={t('nat.oneToOne.add')}
                      onToggleUnlock={() => setUnlocked(!unlocked)}
                      onAdd={() => setEditingOneToOne('new')}
                    />

                    {oneToOne.items.length === 0 ? (
                      <Alert role="status" title={t('nat.oneToOne.empty.title')}>{t('nat.oneToOne.empty.text')}</Alert>
                    ) : (
                      <>
                        <TextInput
                          label={t('nat.oneToOne.filter.label')}
                          placeholder={t('nat.oneToOne.filter.placeholder')}
                          value={filter}
                          onChange={(e) => { setFilter(e.currentTarget.value); setUnlocked(false); }}
                        />
                        {canWrite && o2oFiltered && oneToOne.items.length > 1 && (
                          <Text c="dimmed" size="sm">{t('nat.filterLocked')}</Text>
                        )}
                        {unlocked && <Text c="dimmed" size="sm">{t('nat.dragHint')}</Text>}
                        <DndContext
                          sensors={sensors}
                          collisionDetection={closestCenter}
                          onDragEnd={handleDrop('one-to-one', o2oOrder, oneToOne.version, 'oneToOne', (ids, ver) => api.orderOneToOneNats(ids, ver))}
                          accessibility={{
                            announcements: makeAnnouncements(o2oOrder, (id) => o2oById.get(String(id))?.value.name ?? t('nat.oneToOne.theEntry')),
                            screenReaderInstructions: instructions,
                          }}
                        >
                          <SortableContext items={o2oOrder} strategy={verticalListSortingStrategy}>
                            <ScrollArea>
                              <Table className="data-table rules" verticalSpacing="xs">
                                <Table.Thead>
                                  <Table.Tr>
                                    <Table.Th>#</Table.Th>
                                    <Table.Th>{t('nat.column.on')}</Table.Th>
                                    <Table.Th>{t('nat.column.zone')}</Table.Th>
                                    <Table.Th>{t('nat.column.external')}</Table.Th>
                                    <Table.Th>{t('nat.column.internal')}</Table.Th>
                                    <Table.Th>{t('nat.column.destination')}</Table.Th>
                                    <Table.Th>{t('nat.column.name')}</Table.Th>
                                    {canWrite && <Table.Th><VisuallyHidden>{t('common.actions')}</VisuallyHidden></Table.Th>}
                                  </Table.Tr>
                                </Table.Thead>
                                <Table.Tbody>
                                  {o2oShown.map(({ item, position }) => (
                                    <OneToOneRow
                                      key={item.value.id}
                                      item={item}
                                      position={position}
                                      zones={zones}
                                      zoneColors={zoneColors}
                                      addresses={addresses}
                                      canWrite={canWrite}
                                      unlocked={unlocked}
                                      busy={busy}
                                      onToggle={() => {
                                        const { id: _id, ...rest } = item.value;
                                        void _id;
                                        void change(() => api.saveOneToOneNat({ ...rest, enabled: !item.value.enabled }, item), 'oneToOne');
                                      }}
                                      onEdit={() => setEditingOneToOne(item)}
                                      onDelete={() => setDeleting({ kind: 'one-to-one', item, position })}
                                    />
                                  ))}
                                </Table.Tbody>
                              </Table>
                            </ScrollArea>
                          </SortableContext>
                        </DndContext>
                        {o2oShown.length === 0 && <Text c="dimmed" size="sm">{t('nat.oneToOne.filter.noMatch')}</Text>}
                      </>
                    )}
                  </Stack>
                </Tabs.Panel>

                <Tabs.Panel value="outbound" pt="md">
                  <Paper withBorder p="md" radius="sm">
                    <Stack gap="sm" align="flex-start">
                      <div>
                        <Text fw={600}>{t('nat.outbound.title')}</Text>
                        <Text size="sm" c="dimmed">
                          {t('nat.outbound.intro')}
                        </Text>
                      </div>
                      {outboundRemoteChanged && (
                        <Alert color="yellow" role="status" title={t('nat.outbound.changed.title')}>
                          {t('nat.outbound.changed.text')}
                        </Alert>
                      )}
                      <SegmentedControl
                        aria-label={t('nat.outbound.mode')}
                        disabled={!canWrite || busy}
                        value={outboundMode}
                        onChange={(value) => {
                          const next = value as OutboundNatMode;
                          setOutboundMode(next);
                          const dirty = effectiveOutbound === null || next !== savedOutboundMode;
                          setOutboundDirty(dirty);
                          if (!dirty) setOutboundBaseVersion(outboundServerVersion);
                        }}
                        data={[
                          { value: 'automatic', label: t('nat.outbound.automatic') },
                          { value: 'none', label: t('nat.outbound.none') },
                        ]}
                      />
                      {canWrite && (
                        <Group gap="xs">
                          <Button
                            loading={busy}
                            disabled={outboundRemoteChanged || (outboundMode === savedOutboundMode && !outboundDirty)}
                            onClick={() => void saveOutbound()}
                          >
                            {t('nat.outbound.save')}
                          </Button>
                          {outboundDirty && (
                            <Button
                              variant="default"
                              disabled={busy}
                              onClick={() => {
                                setOutboundMode(savedOutboundMode);
                                setOutboundBaseVersion(outboundServerVersion);
                                setOutboundDirty(false);
                              }}
                            >
                              {t('nat.outbound.reset')}
                            </Button>
                          )}
                        </Group>
                      )}
                    </Stack>
                  </Paper>
                </Tabs.Panel>
              </Tabs>

              {editingForward && (
                <PortForwardEditor
                  key={editingForward === 'new' ? 'new' : `${editingForward.value.id}:${editingForward.version}`}
                  api={api}
                  entry={editingForward === 'new' ? undefined : editingForward.value}
                  snapshot={snapshot}
                  onClose={() => setEditingForward(undefined)}
                  onSessionLost={onSessionLost}
                  onAbandoned={setError}
                  onSave={async (value) => {
                    try {
                      await api.savePortForward(value, editingForward === 'new' ? undefined : editingForward);
                    } catch (err) {
                      if (err instanceof ApiError && (err.status === 404 || err.status === 412)) void resource.reload();
                      throw err;
                    }
                    onSaved();
                    void resource.reload();
                  }}
                />
              )}

              {editingOneToOne && (
                <OneToOneEditor
                  key={editingOneToOne === 'new' ? 'new' : `${editingOneToOne.value.id}:${editingOneToOne.version}`}
                  api={api}
                  entry={editingOneToOne === 'new' ? undefined : editingOneToOne.value}
                  snapshot={snapshot}
                  onClose={() => setEditingOneToOne(undefined)}
                  onSessionLost={onSessionLost}
                  onAbandoned={setError}
                  onSave={async (value) => {
                    try {
                      await api.saveOneToOneNat(value, editingOneToOne === 'new' ? undefined : editingOneToOne);
                    } catch (err) {
                      if (err instanceof ApiError && (err.status === 404 || err.status === 412)) void resource.reload();
                      throw err;
                    }
                    onSaved();
                    void resource.reload();
                  }}
                />
              )}

              <Modal opened={deleting !== undefined} onClose={() => setDeleting(undefined)} title={t(deleting?.kind === 'port-forward' ? 'nat.forward.delete.title' : 'nat.oneToOne.delete.title')} centered>
                {deleting && (
                  <Stack>
                    <Text size="sm">
                      {t(deleting.kind === 'port-forward' ? 'nat.forward.delete.before' : 'nat.oneToOne.delete.before', { position: deleting.position })}
                      <strong>{deleting.item.value.name}</strong>{t('nat.delete.after')}
                    </Text>
                    <Group justify="flex-end" gap="xs">
                      <Button variant="default" disabled={busy} onClick={() => setDeleting(undefined)}>{t('common.cancel')}</Button>
                      <Button
                        color="red"
                        loading={busy}
                        onClick={() => {
                          const target = deleting;
                          setDeleting(undefined);
                          if (target.kind === 'port-forward') {
                            void change(() => api.deletePortForward(target.item.value.id, target.item.version), 'portForwards');
                          } else {
                            void change(() => api.deleteOneToOneNat(target.item.value.id, target.item.version), 'oneToOne');
                          }
                        }}
                      >
                        {t('common.delete')}
                      </Button>
                    </Group>
                  </Stack>
                )}
              </Modal>
            </Stack>
          );
        }}
      </Loaded>
    </Stack>
  );
}
