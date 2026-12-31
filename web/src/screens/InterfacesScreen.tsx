import { Alert, Badge, Button, ComboboxChevron, Group, Loader, Menu, ScrollArea, Stack, Table, Tabs, Text, Title, VisuallyHidden } from '@mantine/core';
import { useCallback, useState } from 'react';
import { ApiClient, reportError } from '../api';
import { t } from '../i18n';
import { addressLines, isPort, raModeFrom, supportsRouterAdvertisements } from '../interfaceEdit';
import { stateColor, stateLabel, type ConfigBatchOperation, type LinkStatus, type LldpNeighbor, type Preview, type SavedLink, type SavedObject, type Segment, type Session, type Snapshot, type VirtualLinkKind } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { bindingFindings, kernelName } from '../zones';
import { Address } from './Address';
import { InterfaceEditor } from './InterfaceEditor';
import { ManagementPanel } from './ManagementPanel';
import { SaveAlert } from './SaveAlert';
import { ZoneBadge } from './ZoneBadge';

// webCertificateSha256 is the served certificate's fingerprint, from the system description the shell polls.
interface InterfacesScreenProps { api: ApiClient; session: Session; webCertificateSha256?: string; onSaved(): void; onSessionLost(): void }

// What the panel opens on: the saved objects as read just now, with their versions, and the port on the box.
// It keeps the snapshot it opened with, so a poll that fails to read the configuration does not close it.
// Unbound are the segments not bound on this node, which an interface without a segment may take.
interface Editing { link?: SavedObject<SavedLink>; segment?: SavedObject<Segment>; unbound?: Array<SavedObject<Segment>>; live?: LinkStatus; newKind?: VirtualLinkKind; snapshot: Snapshot }

const missing = t('interfaces.state.missing');
const unresolved = t('interfaces.state.unresolved');
const disabled = t('interfaces.state.disabled');
const unboundLabel: Record<string, string> = { HARDWARE_MISSING: missing, HARDWARE_AMBIGUOUS: unresolved, SECRET_UNRESOLVED: unresolved };

// Protocol names, the same in every language.
const vlanLabel = 'VLAN';
const pppoeLabel = 'PPPoE';

interface Row { key: string; live?: LinkStatus; saved?: SavedLink; state?: string; finding?: string; conflict?: boolean }

function join(links: LinkStatus[], snapshot: Snapshot, preview: Preview): Row[] {
  const resolved = new Map(preview.resolved.map((item) => [item.link, item.interface]));
  const findings = bindingFindings(preview, snapshot);
  const onDevice = new Map<string, SavedLink[]>();
  const unbound: Row[] = [];
  snapshot.value.links.forEach((link, index) => {
    const finding = findings.get(index);
    const name = finding ? undefined : kernelName(link, snapshot.value.links, resolved);
    if (name && links.some((live) => live.name === name)) onDevice.set(name, [...(onDevice.get(name) ?? []), link]);
    else unbound.push({ key: link.id, saved: link, state: !link.enabled ? disabled : finding ? unboundLabel[finding.code] ?? t('interfaces.state.notRealized') : link.kind === 'ethernet' ? unresolved : missing, finding: finding?.message });
  });
  return [
    ...links.flatMap((live) => {
      const saved = onDevice.get(live.name) ?? [];
      if (saved.length === 0) return [{ key: live.name, live }];
      return saved.map((link) => ({ key: `${live.name} ${link.id}`, live, saved: link, conflict: saved.length > 1 }));
    }),
    ...unbound,
  ];
}

const lldpCapabilityLabel: Record<string, string> = {
  other: t('interfaces.lldp.capability.other'),
  repeater: t('interfaces.lldp.capability.repeater'),
  bridge: t('interfaces.lldp.capability.bridge'),
  'wlan-ap': 'WLAN AP',
  router: t('interfaces.lldp.capability.router'),
  telephone: t('interfaces.lldp.capability.telephone'),
  docsis: 'DOCSIS',
  station: t('interfaces.lldp.capability.station'),
  'customer-vlan': 'C-VLAN',
  'service-vlan': 'S-VLAN',
  tpmr: 'TPMR',
};

function lldpBadgeLabel(link: SavedLink): string | undefined {
  if (link.kind !== 'ethernet') return undefined;
  const rx = Boolean(link.lldp && link.lldp !== 'off');
  const tx = Boolean(link.emitLldp && link.emitLldp !== 'off');
  if (rx && tx) return t('interfaces.lldp.badge.both');
  if (rx) return t('interfaces.lldp.badge.receive');
  if (tx) return t('interfaces.lldp.badge.emit');
  return undefined;
}

function LldpNeighborsPanel({ api, onSessionLost, deviceNames, hasLldpEnabled }: {
  api: ApiClient;
  onSessionLost(): void;
  deviceNames: Map<string, string>;
  hasLldpEnabled: boolean;
}) {
  const load = useCallback(async () => (await api.lldpNeighbors()).items, [api]);
  const resource = useResource(load, onSessionLost);
  useVisiblePoll(resource.refresh, 10_000);

  if (!resource.data && !resource.error) {
    return <div role="status" aria-label={t('interfaces.lldp.loading')}><Loader /></div>;
  }

  const items: LldpNeighbor[] = resource.data ?? [];
  return (
    <Stack>
      <Group justify="space-between" align="center">
        <Text c="dimmed" size="sm">{t('interfaces.lldp.description')}</Text>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('interfaces.lldp.refresh')}</Button>
      </Group>
      {resource.error && <Alert color="red" role="alert" title={t('interfaces.lldp.failed')}>{resource.error}</Alert>}
      {resource.data && (items.length === 0 ? (
        <Alert role="status">
          {hasLldpEnabled
            ? t('interfaces.lldp.none')
            : t('interfaces.lldp.noneDisabled')}
        </Alert>
      ) : (
        <ScrollArea>
          <Table verticalSpacing="sm" withTableBorder className="data-table" aria-label={t('interfaces.lldp.neighbors')}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th scope="col">{t('interfaces.column.interface')}</Table.Th>
                <Table.Th scope="col">{t('interfaces.lldp.column.neighbor')}</Table.Th>
                <Table.Th scope="col">{t('interfaces.lldp.column.chassisId')}</Table.Th>
                <Table.Th scope="col">{t('interfaces.lldp.column.remotePort')}</Table.Th>
                <Table.Th scope="col">{t('interfaces.lldp.column.capabilities')}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {items.map((item, idx) => {
                const configuredName = deviceNames.get(item.interface);
                return (
                  <Table.Tr key={`${item.ifIndex}-${item.chassisId}-${item.portId}-${idx}`}>
                    <Table.Td data-label={t('interfaces.column.interface')}>
                      <Text ff="monospace" fw={600}>{item.interface}</Text>
                      {configuredName && configuredName !== item.interface && <Text size="sm" c="dimmed">{configuredName}</Text>}
                    </Table.Td>
                    <Table.Td data-label={t('interfaces.lldp.column.neighbor')}>
                      <Text fw={600}>{item.systemName || '—'}</Text>
                      {item.systemDescription && <Text size="sm" c="dimmed">{item.systemDescription}</Text>}
                    </Table.Td>
                    <Table.Td data-label={t('interfaces.lldp.column.chassisId')}>
                      <Text ff="monospace" size="sm">{item.chassisId || '—'}</Text>
                    </Table.Td>
                    <Table.Td data-label={t('interfaces.lldp.column.remotePort')}>
                      <Text ff="monospace" size="sm">{item.portId || '—'}</Text>
                      {item.portDescription && item.portDescription !== item.portId && <Text size="sm" c="dimmed">{item.portDescription}</Text>}
                    </Table.Td>
                    <Table.Td data-label={t('interfaces.lldp.column.capabilities')}>
                      {item.capabilities.length > 0 ? (
                        <Group gap={4}>
                          {item.capabilities.map((cap) => <Badge key={cap} size="xs" variant="light">{lldpCapabilityLabel[cap] ?? cap}</Badge>)}
                        </Group>
                      ) : <Text c="dimmed">—</Text>}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      ))}
    </Stack>
  );
}

export function InterfacesScreen({ api, session, webCertificateSha256, onSaved, onSessionLost }: InterfacesScreenProps) {
  const canReadConfig = session.capabilities.includes('configuration.read');
  const canWrite = canReadConfig && session.capabilities.includes('configuration.write');
  const [tab, setTab] = useState<'interfaces' | 'lldp'>('interfaces');
  const [editing, setEditing] = useState<Editing>();
  const [opening, setOpening] = useState('');
  const [error, setError] = useState('');
  const [saveError, setSaveError] = useState('');
  const load = useCallback(async () => {
    let savedError = '';
    // The saved side is optional: when it fails, the live links still show.
    const loadSaved = async () => {
      try {
        const snapshot = await api.config();
        return { snapshot, preview: await api.previewNetwork(snapshot.savedVersion) };
      } catch (error) {
        reportError(error, onSessionLost, (message) => { savedError = message; });
        return null;
      }
    };
    const [links, saved] = await Promise.all([api.links(), canReadConfig ? loadSaved() : Promise.resolve(null)]);
    return { links: links.items, saved, savedError };
  }, [api, canReadConfig, onSessionLost]);
  const resource = useResource(load, onSessionLost);
  useVisiblePoll(resource.refresh, 10_000);

  if (!resource.data) return resource.error ? <Stack><Title order={2}>{t('interfaces.title')}</Title><Alert color="red" role="alert" title={t('interfaces.failed')}>{resource.error}</Alert></Stack> : <Loader aria-label={t('interfaces.loading')} />;

  const { links, saved, savedError } = resource.data;
  // The loopback is not a port anyone configures: it shows only if the configuration names it.
  const all = (saved ? join(links, saved.snapshot, saved.preview) : links.map((live): Row => ({ key: live.name, live })))
    .filter((row) => row.saved || row.live?.linkType !== 'loopback');
  // One row per configured interface; what the box has beyond them goes to a table of its own.
  const configured = all.filter((row) => row.saved);
  const others = all.filter((row) => !row.saved);
  const segmentOf = (link: SavedLink): Segment | undefined => saved?.snapshot.value.segments.find((segment) => segment.link === link.id);
  const zoneOf = (id: string) => saved?.snapshot.value.zones.find((zone) => zone.id === id);
  const zoneName = (id: string) => zoneOf(id)?.name ?? id;
  const linkName = (id: string) => saved?.snapshot.value.links.find((link) => link.id === id)?.name ?? t('interfaces.anotherLink');
  // The panel reads the objects again, so a save is guarded by the versions they have now.
  const edit = async (key: string, live: LinkStatus | undefined, link: SavedLink | undefined, segment: Segment | undefined) => {
    if (opening) return;
    setOpening(key);
    setError('');
    try {
      // The configuration too: which segment is the management one, the zones and the rest the panel reads.
      const [savedLink, savedSegment, snapshot, segments] = await Promise.all([
        link ? api.configObject<SavedLink>('links', link.id) : Promise.resolve(undefined),
        segment ? api.configObject<Segment>('segments', segment.id) : Promise.resolve(undefined),
        api.config(),
        segment ? Promise.resolve(undefined) : api.segments(),
      ]);
      // The two reads are apart: a segment moved to another link meanwhile would be written back onto this one.
      if (savedSegment && savedSegment.value.link !== savedLink?.value.id) setError(t('interfaces.changedWhileOpening'));
      else setEditing({ link: savedLink, segment: savedSegment, unbound: segments?.items.filter((item) => !item.value.link), live, snapshot });
    } catch (failure) {
      reportError(failure, onSessionLost, setError);
    } finally {
      setOpening('');
    }
  };
  const createVirtual = async (kind: VirtualLinkKind) => {
    if (opening) return;
    setOpening('new:');
    setError('');
    try {
      const [snapshot, segments] = await Promise.all([api.config(), api.segments()]);
      setEditing({ newKind: kind, unbound: segments.items.filter((item) => !item.value.link), snapshot });
    } catch (failure) {
      reportError(failure, onSessionLost, setError);
    } finally {
      setOpening('');
    }
  };
  const save = async (operations: ConfigBatchOperation[]) => {
    await api.applyConfigChanges(operations);
    onSaved();
    void resource.reload();
  };
  // Edits start from the saved configuration: without it, nothing on the page says what is saved.
  const editable = canWrite && Boolean(saved);

  // What a link is, said only when it is not a plain Ethernet port.
  const kindLine = (link: SavedLink) => {
    if (link.kind === 'vlan') return link.parent ? t('interfaces.kind.vlan', { id: link.vlanId ?? '', parent: linkName(link.parent) }) : t('interfaces.kind.vlanOwnParent', { id: link.vlanId ?? '' });
    if (link.kind === 'pppoe') {
      const base = link.parent ? t('interfaces.kind.pppoe', { parent: linkName(link.parent) }) : t('interfaces.kind.pppoeOwnParent');
      return link.password?.unresolved ? `${base} · ${t('interfaces.kind.passwordUnresolved')}` : base;
    }
    if (link.kind === 'bridge') {
      const names = (link.members ?? []).map(linkName);
      const detail = [link.stp ? 'STP' : undefined, names.length > 0 ? names.join(', ') : t('interfaces.kind.noMembers')].filter(Boolean).join(' · ');
      return t('interfaces.kind.bridge', { detail });
    }
    if (link.kind === 'bond') {
      const names = (link.members ?? []).map(linkName);
      const detail = [link.mode, names.join(', ')].filter(Boolean).join(' · ');
      return detail ? t('interfaces.kind.bondDetail', { detail }) : t('interfaces.kind.bond');
    }
    return undefined;
  };
  const addressesCell = (live: LinkStatus | undefined, segment: Segment | undefined, linkKind?: SavedLink['kind']) => {
    const lines = addressLines(live, segment);
    if (lines.length === 0) return <Text c="dimmed">—</Text>;
    const raMode = segment && supportsRouterAdvertisements(linkKind ?? 'ethernet', segment.addressing.ipv6.mode)
      ? raModeFrom(segment.addressing.ipv6.ra)
      : 'disabled';
    return lines.map((line) => (
      <div key={line.family} className="address-line">
        <Text size="xs" c="dimmed">
          {[line.family, line.method, line.family === 'IPv6' && raMode !== 'disabled' ? t('interfaces.raBadge', { mode: raMode }) : undefined].filter(Boolean).join(' · ')}
        </Text>
        {line.addresses.map((address) => <Address key={address} value={address} />)}
        {line.pending.length > 0 && <Group gap={6} align="baseline"><Badge size="xs" color="yellow" variant="light" style={{ '--badge-color': 'var(--mantine-color-text)' }}>{t('interfaces.pending')}</Badge><div>{line.pending.map((address) => <Address key={address} value={address} />)}</div></Group>}
      </div>
    ));
  };
  const stateBadge = (live: LinkStatus | undefined, state: string | undefined) => live
    ? <Badge variant="dot" color={stateColor[live.operState] ?? 'gray'}>{stateLabel(live.operState)}</Badge>
    : <Badge variant="dot" color={state === disabled ? 'gray' : 'red'}>{state}</Badge>;
  const actionButton = (key: string, label: string, ariaLabel: string, onClick: () => void, variant: 'default' | 'light') => (
    <Button size="xs" variant={variant} loading={opening === key} disabled={Boolean(opening) && opening !== key} aria-label={ariaLabel} onClick={onClick}>{label}</Button>
  );

  // Links the configuration does not name: hardware ports can be added; without the configuration, every link.
  const othersTable = (
    <ScrollArea><Table verticalSpacing="sm" withTableBorder className="data-table interfaces"><Table.Thead><Table.Tr><Table.Th>{t('interfaces.column.device')}</Table.Th><Table.Th>{t('interfaces.column.state')}</Table.Th><Table.Th>{t('interfaces.column.addresses')}</Table.Th>{editable && <Table.Th><VisuallyHidden>{t('interfaces.column.actions')}</VisuallyHidden></Table.Th>}</Table.Tr></Table.Thead><Table.Tbody>
      {others.map(({ key, live }) => live && (
        <Table.Tr key={key}>
          <Table.Td data-label={t('interfaces.column.device')}>
            <Text ff="monospace" fw={600}>{live.name}</Text>
            <Text c="dimmed" size="sm"><Text span ff="monospace" inherit>{live.linkAddress || t('interfaces.noMac')}</Text>{live.kind && ` · ${live.kind}`}{live.mtu !== 1500 && ` · ${t('interfaces.mtu', { mtu: live.mtu })}`}</Text>
          </Table.Td>
          <Table.Td data-label={t('interfaces.column.state')} data-column="state">{stateBadge(live, undefined)}</Table.Td>
          <Table.Td data-label={t('interfaces.column.addresses')}>{addressesCell(live, undefined)}</Table.Td>
          {editable && <Table.Td>{isPort(live) && actionButton(key, t('interfaces.add'), t('interfaces.addLabel', { name: live.name }), () => void edit(key, live, undefined, undefined), 'light')}</Table.Td>}
        </Table.Tr>
      ))}
    </Table.Tbody></Table></ScrollArea>
  );

  const deviceNames = new Map<string, string>();
  for (const row of configured) {
    if (row.live && row.saved) deviceNames.set(row.live.name, row.saved.name);
  }
  const hasLldpEnabled = Boolean(saved?.snapshot.value.links.some((link) => link.kind === 'ethernet' && link.lldp && link.lldp !== 'off'));

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div><Title order={2}>{t('interfaces.title')}</Title><Text c="dimmed">{saved ? t('interfaces.description') : t('interfaces.descriptionLive')}</Text></div>
        <Group gap="xs">
          {editable && tab === 'interfaces' && (
            <Menu position="bottom-end">
              <Menu.Target>
                <Button size="xs" rightSection={<ComboboxChevron size="xs" style={{ color: 'currentColor' }} />} loading={opening === 'new:'} disabled={Boolean(opening) && opening !== 'new:'}>{t('interfaces.addVirtual')}</Button>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Item onClick={() => void createVirtual('vlan')}>{vlanLabel}</Menu.Item>
                <Menu.Item onClick={() => void createVirtual('bridge')}>{t('interfaces.virtual.bridge')}</Menu.Item>
                <Menu.Item onClick={() => void createVirtual('bond')}>{t('interfaces.virtual.bond')}</Menu.Item>
                <Menu.Item onClick={() => void createVirtual('pppoe')}>{pppoeLabel}</Menu.Item>
              </Menu.Dropdown>
            </Menu>
          )}
          {tab === 'interfaces' && <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('interfaces.refresh')}</Button>}
        </Group>
      </Group>
      <Tabs value={tab} onChange={(value) => setTab(value === 'lldp' ? 'lldp' : 'interfaces')}>
        <Tabs.List mb="md">
          <Tabs.Tab value="interfaces">{t('interfaces.title')}</Tabs.Tab>
          <Tabs.Tab value="lldp">{t('interfaces.lldp.neighbors')}</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="interfaces">
          <Stack>
            {error && <Alert color="red" role="alert" title={t('interfaces.openFailed')} withCloseButton onClose={() => setError('')}>{error}</Alert>}
            {saveError && <SaveAlert title={t('interfaces.saveFailed')} withCloseButton onClose={() => setSaveError('')}>{saveError}</SaveAlert>}
            {resource.error && <Alert color="red" role="alert" title={t('interfaces.failed')}>{resource.error}</Alert>}
            {savedError && <Alert color="red" role="alert" title={t('interfaces.savedFailed')}>{savedError} {t('interfaces.liveOnly')}</Alert>}
            {!canReadConfig && <Alert color="gray" role="status">{t('interfaces.noConfigRead')}</Alert>}
            {all.length === 0 ? <Alert role="status">{t('interfaces.noLinks')}</Alert> : !saved ? othersTable : (
              <>
                {configured.length === 0 ? <Alert role="status">{t('interfaces.noConfigured')}</Alert> : (
                  <ScrollArea><Table verticalSpacing="sm" withTableBorder className="data-table interfaces"><Table.Thead><Table.Tr><Table.Th>{t('interfaces.column.interface')}</Table.Th><Table.Th>{t('interfaces.column.device')}</Table.Th><Table.Th>{t('interfaces.column.state')}</Table.Th><Table.Th>{t('interfaces.column.addresses')}</Table.Th>{editable && <Table.Th><VisuallyHidden>{t('interfaces.column.actions')}</VisuallyHidden></Table.Th>}</Table.Tr></Table.Thead><Table.Tbody>
                    {configured.map(({ key, live, saved: link, state, finding, conflict }) => {
                      if (!link) return null;
                      const segment = segmentOf(link);
                      const management = segment !== undefined && saved.snapshot.value.management?.segment === segment.id;
                      const kind = kindLine(link);
                      const lldpTag = lldpBadgeLabel(link);
                      const mtu = live && live.mtu !== link.mtu ? t('interfaces.mtuChange', { from: live.mtu, to: link.mtu }) : link.mtu !== 1500 ? t('interfaces.mtu', { mtu: link.mtu }) : undefined;
                      return (
                        <Table.Tr key={key}>
                          {/* The interface as configured: its name, zone and role; its kind and segment only when unusual. */}
                          <Table.Td data-label={t('interfaces.column.interface')}>
                            <Group gap="xs">
                              <Text fw={600}>{link.name}</Text>
                              {segment && <ZoneBadge name={zoneName(segment.zone)} color={zoneOf(segment.zone)?.color} />}
                              {conflict && <Badge color="red" variant="light">{t('interfaces.conflict')}</Badge>}
                            </Group>
                            {/* Under the name: the interface's role, and its kind and segment when they are not the usual. */}
                            {(management || kind || lldpTag || !segment || segment.name !== link.name) && (
                              <Group gap="xs" mt={4}>
                                {management && <Badge variant="light">{t('interfaces.management')}</Badge>}
                                {(kind || lldpTag || !segment || segment.name !== link.name) && <Text c="dimmed" size="sm">{[kind, lldpTag, !segment ? t('interfaces.noSegment') : segment.name !== link.name ? t('interfaces.segment', { name: segment.name }) : undefined].filter(Boolean).join(' · ')}</Text>}
                              </Group>
                            )}
                            {finding && <Text size="sm" className="error-text">{finding}</Text>}
                          </Table.Td>
                          <Table.Td data-label={t('interfaces.column.device')}>
                            {live ? <Text ff="monospace">{live.name}</Text> : <Text c="dimmed">{t('interfaces.noDevice')}</Text>}
                            {(live?.linkAddress || link.permanentMac || mtu) && <Text c="dimmed" size="sm"><Text span ff="monospace" inherit>{live?.linkAddress || link.permanentMac}</Text>{mtu && <>{(live?.linkAddress || link.permanentMac) && ' · '}{mtu}</>}</Text>}
                          </Table.Td>
                          <Table.Td data-label={t('interfaces.column.state')} data-column="state">
                            {stateBadge(live, state)}
                            {/* Applied, a disabled link is down: only while it is still up is the change waiting. */}
                            {live && !link.enabled && live.flags.some((flag) => flag.toUpperCase() === 'UP') && <Text size="xs" c="dimmed">{t('interfaces.pendingOff')}</Text>}
                          </Table.Td>
                          <Table.Td data-label={t('interfaces.column.addresses')}>{addressesCell(live, segment, link.kind)}</Table.Td>
                          {editable && <Table.Td>{actionButton(key, t('interfaces.edit'), t('interfaces.editLabel', { name: link.name }), () => void edit(key, live, link, segment), 'default')}</Table.Td>}
                        </Table.Tr>
                      );
                    })}
                  </Table.Tbody></Table></ScrollArea>
                )}
                {others.length > 0 && (
                  <>
                    <div><Title order={3} size="h4">{t('interfaces.others.title')}</Title><Text c="dimmed" size="sm">{t('interfaces.others.description')}</Text></div>
                    {othersTable}
                  </>
                )}
              </>
            )}
            <ManagementPanel
              api={api}
              snapshot={saved?.snapshot}
              webCertificateSha256={webCertificateSha256}
              canWrite={editable}
              canManageCertificates={session.capabilities.includes('certificates.manage')}
              onSaved={() => { onSaved(); void resource.reload(); }}
              onRefresh={() => void resource.reload()}
              onSessionLost={onSessionLost}
            />
          </Stack>
        </Tabs.Panel>
        <Tabs.Panel value="lldp">
          {tab === 'lldp' && <LldpNeighborsPanel api={api} onSessionLost={onSessionLost} deviceNames={deviceNames} hasLldpEnabled={hasLldpEnabled} />}
        </Tabs.Panel>
      </Tabs>
      {editing && (
        <InterfaceEditor key={editing.link ? `link:${editing.link.value.id}` : editing.live ? `live:${editing.live.name}` : `new:${editing.newKind}`} {...editing} api={api} onClose={() => setEditing(undefined)}
          onSessionLost={onSessionLost} onAbandoned={setSaveError} onSave={save} />
      )}
    </Stack>
  );
}
