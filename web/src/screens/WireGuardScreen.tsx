import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Drawer,
  Fieldset,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  PasswordInput,
  ScrollArea,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
  VisuallyHidden,
} from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState, type Dispatch, type FormEvent, type SetStateAction } from 'react';
import { ApiClient, ApiError, deleteFailure, fieldErrors, reportError, saveFailure } from '../api';
import { triggerDownload } from '../download';
import { bytes } from '../format';
import { encodeQr, qrSvgPath } from '../qr';
import { t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type {
  SavedObject,
  SecretView,
  SecretWrite,
  Segment,
  Session,
  WireGuardInterface,
  WireGuardInterfaceWrite,
  WireGuardPeer,
  WireGuardPeerWrite,
  WireGuardStatusInterface,
  WireGuardStatusPeer,
  Zone,
} from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';
import { SaveAlert } from './SaveAlert';

interface WireGuardScreenProps {
  api: ApiClient;
  session: Session;
  clientPrivateKeys?: Record<string, string>;
  onClientPrivateKeysChange?: Dispatch<SetStateAction<Record<string, string>>>;
  onSaved(): void;
  onSessionLost(): void;
}

interface LoadedWireGuardConfig {
  interfaces: Array<SavedObject<WireGuardInterface>>;
  zones: Zone[];
  segments: Segment[];
}

const STATUS_POLL_MS = 15_000;
const wgIfnamePattern = /^wg([0-9]|[1-9][0-9])$/;
const ifaceFieldPattern = /^\/?(name|description|ifname|zone|listenPort|allowListenSegments|mtu|addresses|privateKeyRef)(?:\/|$)/;
// Examples typed as is in any language.
const ifnamePlaceholder = 'wg0';
const peerEndpointPlaceholder = 'peer.example.com:51820';

/** What the firewall received from a peer and sent to it. A screen reader hears a word for each arrow. */
function Transfer({ peer }: { peer: WireGuardStatusPeer }) {
  return (
    <Text size="xs" className="tabular" c="dimmed">
      <span aria-hidden="true">↓</span><VisuallyHidden>{t('wireguard.live.received')}</VisuallyHidden> {bytes(peer.rxBytes)} · <span aria-hidden="true">↑</span><VisuallyHidden>{t('wireguard.live.sent')}</VisuallyHidden> {bytes(peer.txBytes)}
    </Text>
  );
}

function parseList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function nextIfname(interfaces: Array<SavedObject<WireGuardInterface>>): string {
  const used = new Set(interfaces.map((item) => item.value.ifname));
  for (let i = 0; i <= 99; i++) {
    const candidate = `wg${i}`;
    if (!used.has(candidate)) return candidate;
  }
  return 'wg0';
}

function nextListenPort(interfaces: Array<SavedObject<WireGuardInterface>>): number {
  const used = new Set(interfaces.map((item) => item.value.listenPort));
  for (let port = 51820; port <= 65535; port++) {
    if (!used.has(port)) return port;
  }
  return 51820;
}

type DeleteWireGuardTarget =
  | { kind: 'interface'; iface: SavedObject<WireGuardInterface> }
  | { kind: 'peer'; iface: SavedObject<WireGuardInterface>; peer: WireGuardPeer };

function newSecretName(prefix: string): string {
  const random = new Uint8Array(6);
  globalThis.crypto.getRandomValues(random);
  const suffix = Array.from(random, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${suffix}`;
}

function buildSecretWrite(typed: string, existing: SecretView | undefined, prefix: string): SecretWrite | Record<string, never> {
  if (typed.trim() !== '') {
    return {
      secret: existing?.secret || newSecretName(prefix),
      set: typed.trim(),
      expectedVersion: existing?.version || '0',
    };
  }
  return {};
}

function peerToWrite(peer: WireGuardPeer): WireGuardPeerWrite {
  return {
    id: peer.id,
    name: peer.name,
    ...(peer.description ? { description: peer.description } : {}),
    enabled: peer.enabled,
    publicKey: peer.publicKey,
    ...(peer.presharedKeyRef?.secret ? { presharedKeyRef: {} } : {}),
    ...(peer.allowedIps && peer.allowedIps.length > 0 ? { allowedIps: peer.allowedIps } : {}),
    ...(peer.endpoint ? { endpoint: peer.endpoint } : {}),
    ...(peer.persistentKeepalive !== undefined && peer.persistentKeepalive > 0
      ? { persistentKeepalive: peer.persistentKeepalive }
      : {}),
    routeAllowedIps: peer.routeAllowedIps ?? true,
  };
}

function interfaceToWrite(
  iface: WireGuardInterface,
  peers: WireGuardPeerWrite[],
): WireGuardInterfaceWrite {
  return {
    name: iface.name,
    ...(iface.description ? { description: iface.description } : {}),
    ifname: iface.ifname,
    enabled: iface.enabled,
    ...(iface.zone ? { zone: iface.zone } : {}),
    listenPort: iface.listenPort,
    allowListenPort: iface.allowListenPort ?? true,
    ...(iface.allowListenSegments && iface.allowListenSegments.length > 0
      ? { allowListenSegments: iface.allowListenSegments }
      : {}),
    ...(iface.mtu !== undefined ? { mtu: iface.mtu } : {}),
    ...(iface.addresses && iface.addresses.length > 0 ? { addresses: iface.addresses } : {}),
    privateKeyRef: {},
    ...(peers.length > 0 ? { peers } : {}),
  };
}

function applianceEndpointPlaceholder(port: number): string {
  return `vpn.example.com:${port}`;
}

function shortKey(key: string): string {
  if (key.length <= 16) return key;
  return `${key.slice(0, 10)}…${key.slice(-6)}`;
}

export function WireGuardScreen({
  api,
  session,
  clientPrivateKeys: controlledKeys,
  onClientPrivateKeysChange,
  onSaved,
  onSessionLost,
}: WireGuardScreenProps) {
  const canReadConfig = session.capabilities.includes('configuration.read');
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('vpn.read');
  const canControl = session.capabilities.includes('vpn.control');
  const timeZone = useTimeZone();

  const [notice, setNotice] = useState('');
  const [ifaceEditor, setIfaceEditor] = useState<SavedObject<WireGuardInterface> | 'new' | undefined>(undefined);
  const [peerEditor, setPeerEditor] = useState<{ iface: SavedObject<WireGuardInterface>; peer?: WireGuardPeer } | null>(null);
  const [exportTarget, setExportTarget] = useState<{ iface: WireGuardInterface; peer: WireGuardPeer } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DeleteWireGuardTarget | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [deleteStale, setDeleteStale] = useState(false);
  // Fallback local cache when rendered outside Shell (e.g. unit tests); Shell lifts this to authenticated-session memory.
  const [localKeys, setLocalKeys] = useState<Record<string, string>>({});
  const clientPrivateKeys = controlledKeys ?? localKeys;
  const setClientPrivateKeys = onClientPrivateKeysChange ?? setLocalKeys;

  const loadConfig = useCallback(async (): Promise<LoadedWireGuardConfig | undefined> => {
    if (!canReadConfig) return undefined;
    const [wgRes, zonesRes, segmentsRes] = await Promise.all([
      api.wireguardInterfaces(),
      api.zones(),
      api.segments(),
    ]);
    return {
      interfaces: wgRes.items,
      zones: zonesRes.items.map((item) => item.value),
      segments: segmentsRes.items.map((item) => item.value),
    };
  }, [api, canReadConfig]);

  const loadStatus = useCallback(async () => {
    if (!canReadStatus) return undefined;
    return api.wireguardStatus();
  }, [api, canReadStatus]);

  const configResource = useResource(loadConfig, onSessionLost);
  const statusResource = useResource(loadStatus, onSessionLost);
  useVisiblePoll(statusResource.refresh, STATUS_POLL_MS, canReadStatus);

  const statusByIfname = useMemo(() => {
    const map = new Map<string, WireGuardStatusInterface>();
    for (const item of statusResource.data?.items ?? []) {
      map.set(item.ifname, item);
    }
    return map;
  }, [statusResource.data]);

  function reloadAll() {
    if (canReadConfig) void configResource.reload();
    if (canReadStatus) void statusResource.reload();
  }

  function handleSaved(message: string) {
    setNotice(message);
    onSaved();
    reloadAll();
  }

  async function confirmDelete() {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError('');
    try {
      if (deleteTarget.kind === 'interface') {
        const { iface } = deleteTarget;
        await api.deleteWireguardInterface(iface.value.id, iface.version);
        const removedKeys = new Set((iface.value.peers ?? []).map((p) => p.publicKey));
        if (removedKeys.size > 0) {
          setClientPrivateKeys((prev) => Object.fromEntries(Object.entries(prev).filter(([k]) => !removedKeys.has(k))));
        }
        setDeleteTarget(null);
        handleSaved(t('wireguard.notice.interfaceDeleted', { name: iface.value.name }));
      } else {
        const { iface, peer } = deleteTarget;
        const remaining = (iface.value.peers ?? [])
          .filter((p) => p.id !== peer.id)
          .map(peerToWrite);
        await api.saveWireguardInterface(interfaceToWrite(iface.value, remaining), iface);
        setClientPrivateKeys((prev) => {
          if (!(peer.publicKey in prev)) return prev;
          const next = { ...prev };
          delete next[peer.publicKey];
          return next;
        });
        setDeleteTarget(null);
        handleSaved(t('wireguard.notice.peerRemoved', { name: peer.name, ifname: iface.value.ifname }));
      }
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        setDeleteStale(true);
        void configResource.reload();
      }
      setDeleteError(deleteFailure(error, deleteTarget.kind === 'interface' ? t('wireguard.what.interface') : t('wireguard.what.peer')));
    } finally {
      setDeleting(false);
    }
  }

  const loadedInterfaces = configResource.data?.interfaces ?? [];
  const loadedZones = configResource.data?.zones ?? [];
  const loadedSegments = configResource.data?.segments ?? [];

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('wireguard.title')}</Title>
          <Text size="sm" c="dimmed">
            {t('wireguard.intro')}
          </Text>
        </div>
        <Group gap="xs">
          <Button
            size="sm"
            variant="default"
            loading={(configResource.loading && configResource.data !== undefined) || (statusResource.loading && statusResource.data !== undefined)}
            onClick={reloadAll}
          >
            {t('common.refresh')}
          </Button>
          {canWrite && canReadConfig && (
            <Button size="sm" onClick={() => setIfaceEditor('new')}>
              {t('wireguard.addInterface')}
            </Button>
          )}
        </Group>
      </Group>

      {notice && (
        <Alert color="green" role="status" withCloseButton onClose={() => setNotice('')}>
          {notice}
        </Alert>
      )}

      {canReadStatus && statusResource.error && (
        <Alert color="orange" role="alert" title={t('wireguard.statusUnavailable.title')}>
          {statusResource.error}
        </Alert>
      )}

      {canReadConfig ? (
        <Loaded resource={configResource} what={t('wireguard.what.interfaces')}>
          {(loaded) => {
            if (!loaded) return null;
            const { interfaces, zones, segments } = loaded;
            const zonesById = new Map(zones.map((z) => [z.id, z.name]));
            const segmentsById = new Map(segments.map((s) => [s.id, s.name]));
            const sorted = [...interfaces].sort((a, b) =>
              a.value.ifname.localeCompare(b.value.ifname, undefined, { numeric: true })
              || a.value.name.localeCompare(b.value.name, undefined, { sensitivity: 'base' }));

            if (sorted.length === 0) {
              return (
                <Alert role="status" title={t('wireguard.empty.title')}>
                  {canWrite
                    ? t('wireguard.empty.canWrite')
                    : t('wireguard.empty.readOnly')}
                </Alert>
              );
            }

            return (
              <Stack gap="md">
                {sorted.map((saved) => {
                  const wg = saved.value;
                  const peers = wg.peers ?? [];
                  const addresses = wg.addresses ?? [];
                  const allowListen = wg.allowListenPort ?? true;
                  const live = statusByIfname.get(wg.ifname);
                  const livePeersByKey = new Map<string, WireGuardStatusPeer>();
                  for (const lp of live?.peers ?? []) livePeersByKey.set(lp.publicKey, lp);
                  const onlineCount = peers.filter((p) => p.enabled && livePeersByKey.get(p.publicKey)?.online).length;
                  const listenScope = !allowListen
                    ? t('wireguard.listen.firewallDisabled')
                    : wg.allowListenSegments && wg.allowListenSegments.length > 0
                      ? t('wireguard.listen.allowedOn', { segments: wg.allowListenSegments.map((id) => segmentsById.get(id) ?? id).join(', ') })
                      : t('wireguard.listen.uplinks');

                  return (
                    <Card key={wg.id} withBorder padding="md">
                      <Stack gap="md">
                        <Group justify="space-between" align="flex-start" wrap="wrap">
                          <Stack gap={4}>
                            <Group gap="xs" wrap="wrap">
                              <Title order={3} size="h4">{wg.name}</Title>
                              <Badge variant="outline" ff="monospace">{wg.ifname}</Badge>
                              <Badge color={wg.enabled ? 'green' : 'gray'} variant="light">
                                {wg.enabled ? t('common.enabled') : t('common.disabled')}
                              </Badge>
                              {wg.privateKeyRef.unresolved && (
                                <Badge color="red" variant="filled">{t('wireguard.keyUnresolved')}</Badge>
                              )}
                              {canReadStatus && wg.enabled && (
                                <Badge color={onlineCount > 0 ? 'teal' : 'gray'} variant="light">
                                  {t('wireguard.peersOnline', { online: onlineCount, total: peers.filter((p) => p.enabled).length })}
                                </Badge>
                              )}
                            </Group>
                            {wg.description && <Text size="sm" c="dimmed">{wg.description}</Text>}
                            <Group gap="md" wrap="wrap">
                              <Text size="xs" c="dimmed">
                                {t('wireguard.card.zone')} <Text span fw={500} c="var(--mantine-color-text)">{wg.zone ? (zonesById.get(wg.zone) ?? wg.zone) : t('wireguard.card.unassigned')}</Text>
                              </Text>
                              <Text size="xs" c="dimmed">
                                {t('wireguard.card.port')} <Text span ff="monospace" c="var(--mantine-color-text)">{t('wireguard.udpPort', { port: wg.listenPort })}</Text> ({listenScope})
                              </Text>
                              <Text size="xs" c="dimmed">
                                {t('wireguard.card.mtu')} <Text span className="tabular" c="var(--mantine-color-text)">{wg.mtu ?? 1420}</Text>
                              </Text>
                              <Text size="xs" c="dimmed">
                                {t('wireguard.card.addresses')} <Text span ff="monospace" c="var(--mantine-color-text)">{addresses.join(', ') || t('common.none')}</Text>
                              </Text>
                            </Group>
                            {wg.publicKey && (
                              <Group gap="xs" align="center">
                                <Text size="xs" c="dimmed">{t('wireguard.publicKeyLabel')}</Text>
                                <Code fz="xs">{wg.publicKey}</Code>
                              </Group>
                            )}
                          </Stack>

                          {canWrite && (
                            <Group gap="xs" wrap="nowrap">
                              <Button
                                size="compact-xs"
                                variant="default"
                                aria-label={t('wireguard.addPeerTo.aria', { name: wg.name })}
                                onClick={() => setPeerEditor({ iface: saved })}
                              >
                                {t('wireguard.addPeer')}
                              </Button>
                              <Button
                                size="compact-xs"
                                variant="default"
                                aria-label={t('wireguard.editInterface.aria', { name: wg.name })}
                                onClick={() => setIfaceEditor(saved)}
                              >
                                {t('common.edit')}
                              </Button>
                              <Button
                                size="compact-xs"
                                variant="subtle"
                                color="red"
                                aria-label={t('wireguard.deleteInterface.aria', { name: wg.name })}
                                onClick={() => {
                                  setDeleteError('');
                                  setDeleteStale(false);
                                  setDeleteTarget({ kind: 'interface', iface: saved });
                                }}
                              >
                                {t('common.delete')}
                              </Button>
                            </Group>
                          )}
                        </Group>

                        {peers.length === 0 ? (
                          <Text size="sm" c="dimmed">{t('wireguard.noPeers')}</Text>
                        ) : (
                          <ScrollArea>
                            <Table className="data-table" striped highlightOnHover>
                              <Table.Thead>
                                <Table.Tr>
                                  <Table.Th>{t('wireguard.col.peer')}</Table.Th>
                                  <Table.Th>{t('wireguard.col.publicKey')}</Table.Th>
                                  <Table.Th>{t('wireguard.col.allowedIps')}</Table.Th>
                                  <Table.Th>{t('wireguard.col.endpoint')}</Table.Th>
                                  <Table.Th>{t('wireguard.col.psk')}</Table.Th>
                                  {canReadStatus && <Table.Th>{t('wireguard.col.liveStatus')}</Table.Th>}
                                  {(canWrite || canControl) && <Table.Th>{t('wireguard.col.actions')}</Table.Th>}
                                </Table.Tr>
                              </Table.Thead>
                              <Table.Tbody>
                                {peers.map((peer) => {
                                  const livePeer = livePeersByKey.get(peer.publicKey);
                                  const endpoint = livePeer?.endpoint || peer.endpoint;
                                  const peerAllowedIps = peer.allowedIps ?? [];
                                  const peerRouteAllowed = peer.routeAllowedIps ?? true;
                                  return (
                                    <Table.Tr key={peer.id}>
                                      <Table.Td data-label={t('wireguard.col.peer')}>
                                        <Group gap={6} wrap="nowrap">
                                          <Text size="sm" fw={500}>{peer.name}</Text>
                                          {!peer.enabled && (
                                            <Badge size="xs" color="gray" variant="light">{t('common.disabled')}</Badge>
                                          )}
                                        </Group>
                                        {peer.description && <Text size="xs" c="dimmed">{peer.description}</Text>}
                                      </Table.Td>
                                      <Table.Td data-label={t('wireguard.col.publicKey')}>
                                        <Text size="xs" ff="monospace" title={peer.publicKey}>
                                          {shortKey(peer.publicKey)}
                                        </Text>
                                      </Table.Td>
                                      <Table.Td data-label={t('wireguard.col.allowedIps')}>
                                        <Text size="xs" ff="monospace">{peerAllowedIps.join(', ') || t('common.none')}</Text>
                                        {!peerRouteAllowed && (
                                          <Text size="xs" c="dimmed">{t('wireguard.manualRoutes')}</Text>
                                        )}
                                      </Table.Td>
                                      <Table.Td data-label={t('wireguard.col.endpoint')}>
                                        {endpoint ? (
                                          <Text size="xs" ff="monospace">{endpoint}</Text>
                                        ) : (
                                          <Text size="xs" c="dimmed">{t('wireguard.dynamic')}</Text>
                                        )}
                                      </Table.Td>
                                      <Table.Td data-label={t('wireguard.col.psk')}>
                                        {peer.presharedKeyRef?.unresolved ? (
                                          <Badge size="xs" color="red" variant="filled">{t('wireguard.psk.unresolved')}</Badge>
                                        ) : peer.presharedKeyRef?.isSet ? (
                                          <Badge size="xs" color="blue" variant="light">{t('wireguard.psk.set')}</Badge>
                                        ) : (
                                          <Text size="xs" c="dimmed">{t('common.none')}</Text>
                                        )}
                                      </Table.Td>
                                      {canReadStatus && (
                                        <Table.Td data-label={t('wireguard.col.liveStatus')}>
                                          {livePeer && livePeer.applied !== false ? (
                                            <Stack gap={2}>
                                              <Group gap={6} wrap="nowrap">
                                                <Badge size="xs" color={livePeer.online ? 'green' : 'gray'} variant="light">
                                                  {livePeer.online ? t('wireguard.live.online') : t('wireguard.live.idle')}
                                                </Badge>
                                                {statusResource.error && (
                                                  <Badge size="xs" color="orange" variant="outline">{t('wireguard.live.stale')}</Badge>
                                                )}
                                                <Transfer peer={livePeer} />
                                              </Group>
                                              <Text size="xs" c="dimmed">
                                                {livePeer.latestHandshakeAt
                                                  ? t('wireguard.live.handshake', { time: formatTimestamp(livePeer.latestHandshakeAt, timeZone) })
                                                  : t('wireguard.live.noHandshake')}
                                              </Text>
                                            </Stack>
                                          ) : !wg.enabled || !peer.enabled ? (
                                            <Badge size="xs" color="gray" variant="light">{t('common.disabled')}</Badge>
                                          ) : !statusResource.data ? (
                                            <Text size="xs" c="dimmed">
                                              {statusResource.error ? t('wireguard.live.unavailable') : t('wireguard.live.loading')}
                                            </Text>
                                          ) : (
                                            <Group gap={6} wrap="nowrap">
                                              <Text size="xs" c="dimmed">{t('wireguard.live.notApplied')}</Text>
                                              {statusResource.error && (
                                                <Badge size="xs" color="orange" variant="outline">{t('wireguard.live.stale')}</Badge>
                                              )}
                                            </Group>
                                          )}
                                        </Table.Td>
                                      )}
                                      {(canWrite || canControl) && (
                                        <Table.Td data-label={t('wireguard.col.actions')}>
                                          <Group gap="xs" wrap="nowrap">
                                            {canControl && (
                                              <Button
                                                size="compact-xs"
                                                variant="default"
                                                aria-label={t('wireguard.export.aria', { name: peer.name })}
                                                onClick={() => setExportTarget({ iface: wg, peer })}
                                              >
                                                {t('wireguard.export.button')}
                                              </Button>
                                            )}
                                            {canWrite && (
                                              <>
                                                <Button
                                                  size="compact-xs"
                                                  variant="default"
                                                  aria-label={t('wireguard.editPeer.aria', { name: peer.name })}
                                                  onClick={() => setPeerEditor({ iface: saved, peer })}
                                                >
                                                  {t('common.edit')}
                                                </Button>
                                                <Button
                                                  size="compact-xs"
                                                  variant="subtle"
                                                  color="red"
                                                  aria-label={t('wireguard.deletePeer.aria', { name: peer.name })}
                                                  onClick={() => {
                                                    setDeleteError('');
                                                    setDeleteStale(false);
                                                    setDeleteTarget({ kind: 'peer', iface: saved, peer });
                                                  }}
                                                >
                                                  {t('common.delete')}
                                                </Button>
                                              </>
                                            )}
                                          </Group>
                                        </Table.Td>
                                      )}
                                    </Table.Tr>
                                  );
                                })}
                              </Table.Tbody>
                            </Table>
                          </ScrollArea>
                        )}
                      </Stack>
                    </Card>
                  );
                })}
              </Stack>
            );
          }}
        </Loaded>
      ) : (
        <Loaded resource={statusResource} what={t('wireguard.what.status')}>
          {(status) => {
            const items = (status?.items ?? []).filter((item) => item.active !== false);
            if (items.length === 0) {
              return <Alert role="status" title={t('wireguard.noActive.title')}>{t('wireguard.noActive.body')}</Alert>;
            }
            return (
              <Stack gap="md">
                {items.map((wg) => {
                  const activePeers = wg.peers.filter((p) => p.applied !== false);
                  return (
                    <Card key={wg.ifname} withBorder padding="md">
                      <Stack gap="sm">
                        <Group gap="xs">
                          <Title order={3} size="h4" ff="monospace">{wg.ifname}</Title>
                          <Text size="xs" c="dimmed">{t('wireguard.udpPort', { port: wg.listenPort })}</Text>
                          <Badge size="xs" color="teal" variant="light">
                            {t('wireguard.onlineOf', { online: activePeers.filter((p) => p.online).length, total: activePeers.length })}
                          </Badge>
                        </Group>
                        {activePeers.length === 0 ? (
                          <Text size="xs" c="dimmed">{t('wireguard.noActivePeers')}</Text>
                        ) : (
                          <ScrollArea>
                            <Table className="data-table" striped highlightOnHover>
                              <Table.Thead>
                                <Table.Tr>
                                  <Table.Th>{t('wireguard.col.peer')}</Table.Th>
                                  <Table.Th>{t('wireguard.col.endpoint')}</Table.Th>
                                  <Table.Th>{t('wireguard.col.liveStatus')}</Table.Th>
                                </Table.Tr>
                              </Table.Thead>
                              <Table.Tbody>
                                {activePeers.map((peer) => (
                                  <Table.Tr key={peer.publicKey}>
                                    <Table.Td data-label={t('wireguard.col.peer')}>
                                      <Text size="sm" fw={500}>{peer.name || shortKey(peer.publicKey)}</Text>
                                    </Table.Td>
                                    <Table.Td data-label={t('wireguard.col.endpoint')}>
                                      {peer.endpoint ? (
                                        <Text size="xs" ff="monospace">{peer.endpoint}</Text>
                                      ) : (
                                        <Text size="xs" c="dimmed">{t('wireguard.dynamic')}</Text>
                                      )}
                                    </Table.Td>
                                    <Table.Td data-label={t('wireguard.col.liveStatus')}>
                                      <Stack gap={2}>
                                        <Group gap={6} wrap="nowrap">
                                          <Badge size="xs" color={peer.online ? 'green' : 'gray'} variant="light">
                                            {peer.online ? t('wireguard.live.online') : t('wireguard.live.idle')}
                                          </Badge>
                                          <Transfer peer={peer} />
                                        </Group>
                                        <Text size="xs" c="dimmed">
                                          {peer.latestHandshakeAt
                                            ? t('wireguard.live.handshake', { time: formatTimestamp(peer.latestHandshakeAt, timeZone) })
                                            : t('wireguard.live.noHandshake')}
                                        </Text>
                                      </Stack>
                                    </Table.Td>
                                  </Table.Tr>
                                ))}
                              </Table.Tbody>
                            </Table>
                          </ScrollArea>
                        )}
                      </Stack>
                    </Card>
                  );
                })}
              </Stack>
            );
          }}
        </Loaded>
      )}

      {ifaceEditor !== undefined && (
        <WireGuardInterfaceEditor
          api={api}
          existing={ifaceEditor === 'new' ? undefined : ifaceEditor}
          defaultIfname={nextIfname(loadedInterfaces)}
          defaultListenPort={nextListenPort(loadedInterfaces)}
          zones={loadedZones}
          segments={loadedSegments}
          canControl={canControl}
          onClose={() => setIfaceEditor(undefined)}
          onSaved={(saved) => {
            setIfaceEditor(undefined);
            handleSaved(t('wireguard.notice.interfaceSaved', { name: saved.value.name, ifname: saved.value.ifname }));
          }}
          onConflict={() => void configResource.reload()}
          onSessionLost={onSessionLost}
        />
      )}

      {peerEditor && (
        <PeerEditor
          api={api}
          iface={peerEditor.iface}
          existing={peerEditor.peer}
          canControl={canControl}
          onClose={() => setPeerEditor(null)}
          onSaved={(saved, peerName, generatedClientPrivateKey, peerPublicKey) => {
            if (generatedClientPrivateKey && peerPublicKey) {
              setClientPrivateKeys((prev) => ({ ...prev, [peerPublicKey]: generatedClientPrivateKey }));
            }
            setPeerEditor(null);
            handleSaved(t('wireguard.notice.peerSaved', { name: peerName, ifname: saved.value.ifname }));
          }}
          onConflict={() => void configResource.reload()}
          onSessionLost={onSessionLost}
        />
      )}

      {exportTarget && (
        <PeerExportModal
          api={api}
          iface={exportTarget.iface}
          peer={exportTarget.peer}
          initialClientPrivateKey={clientPrivateKeys[exportTarget.peer.publicKey] ?? ''}
          onClose={() => setExportTarget(null)}
          onSessionLost={onSessionLost}
        />
      )}

      <Modal
        opened={deleteTarget !== null}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        title={deleteTarget?.kind === 'peer' ? t('wireguard.delete.peerTitle') : t('wireguard.delete.interfaceTitle')}
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: deleting }}
      >
        <Stack>
          {deleteError && (
            <SaveAlert title={deleteTarget?.kind === 'peer' ? t('wireguard.delete.peerFailed') : t('wireguard.delete.interfaceFailed')}>
              {deleteError}
            </SaveAlert>
          )}
          {deleteTarget?.kind === 'interface' && (
            <Text size="sm">
              {t('wireguard.delete.interface.lead')}<strong>{deleteTarget.iface.value.name}</strong>
              {t('wireguard.delete.interface.tail', { ifname: deleteTarget.iface.value.ifname })}
            </Text>
          )}
          {deleteTarget?.kind === 'peer' && (
            <Text size="sm">
              {t('wireguard.delete.peer.lead')}<strong>{deleteTarget.peer.name}</strong>{t('wireguard.delete.peer.middle')}<strong>{deleteTarget.iface.value.ifname}</strong>{t('wireguard.delete.peer.tail')}
            </Text>
          )}
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={deleting} onClick={() => setDeleteTarget(null)}>
              {deleteStale ? t('common.close') : t('common.cancel')}
            </Button>
            <Button color="red" loading={deleting} disabled={deleteStale} onClick={() => void confirmDelete()}>{t('common.delete')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}

interface WireGuardInterfaceEditorProps {
  api: ApiClient;
  existing?: SavedObject<WireGuardInterface>;
  defaultIfname: string;
  defaultListenPort: number;
  zones: Zone[];
  segments: Segment[];
  canControl: boolean;
  onClose(): void;
  onSaved(saved: SavedObject<WireGuardInterface>): void;
  onConflict(): void;
  onSessionLost(): void;
}

function WireGuardInterfaceEditor({
  api,
  existing,
  defaultIfname,
  defaultListenPort,
  zones,
  segments,
  canControl,
  onClose,
  onSaved,
  onConflict,
  onSessionLost,
}: WireGuardInterfaceEditorProps) {
  const sortedZones = [...zones].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const sortedSegments = [...segments].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));

  const [name, setName] = useState(existing?.value.name ?? '');
  const [description, setDescription] = useState(existing?.value.description ?? '');
  const [ifname, setIfname] = useState(existing?.value.ifname ?? defaultIfname);
  const [zone, setZone] = useState<string | null>(existing ? (existing.value.zone ?? null) : (sortedZones[0]?.id ?? null));
  const [enabled, setEnabled] = useState(existing?.value.enabled ?? true);
  const [listenPort, setListenPort] = useState<number | string>(existing?.value.listenPort ?? defaultListenPort);
  const [allowListenPort, setAllowListenPort] = useState(existing?.value.allowListenPort ?? true);
  const [allowListenSegments, setAllowListenSegments] = useState<string[]>(existing?.value.allowListenSegments ?? []);
  const [mtu, setMtu] = useState<number | string>(existing?.value.mtu ?? 1420);
  const [addressesText, setAddressesText] = useState((existing?.value.addresses ?? []).join('\n'));
  const [privateKey, setPrivateKey] = useState('');
  const [derivedPublicKey, setDerivedPublicKey] = useState(existing?.value.publicKey ?? '');
  const [generatingKey, setGeneratingKey] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  // A refused field comes into view, focused, once per refusal.
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)');
    invalid?.scrollIntoView?.({ block: 'nearest' });
    invalid?.focus?.();
  }, [errorFocusTick]);

  const zoneData = sortedZones.map((z) => ({ value: z.id, label: z.name }));
  if (zone && !zoneData.some((item) => item.value === zone)) {
    zoneData.unshift({ value: zone, label: t('wireguard.zone.missing', { zone }) });
  }
  const segmentData = sortedSegments.map((s) => ({ value: s.id, label: s.name }));

  async function generateKey() {
    setGeneratingKey(true);
    setFailure('');
    try {
      const pair = await api.generateWireguardKeypair(false);
      setPrivateKey(pair.privateKey);
      setDerivedPublicKey(pair.publicKey);
    } catch (error) {
      reportError(error, onSessionLost, setFailure);
    } finally {
      setGeneratingKey(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;

    const trimmedName = name.trim();
    const trimmedIfname = ifname.trim();
    const addresses = parseList(addressesText);
    const portNum = Number(listenPort);
    const mtuNum = mtu === '' ? undefined : Number(mtu);
    const trimmedKey = privateKey.trim();

    const local = new Map<string, string>();
    if (!trimmedName) local.set('name', t('wireguard.iface.error.name'));
    if (!wgIfnamePattern.test(trimmedIfname)) local.set('ifname', t('wireguard.iface.error.ifname'));
    if (enabled && !zone) local.set('zone', t('wireguard.iface.error.zone'));
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      local.set('listenPort', t('wireguard.iface.error.listenPort'));
    }
    if (mtuNum !== undefined && (!Number.isInteger(mtuNum) || mtuNum < 1280 || mtuNum > 1500)) {
      local.set('mtu', t('wireguard.iface.error.mtu'));
    }
    if (enabled && addresses.length === 0) {
      local.set('addresses', t('wireguard.iface.error.addressesRequired'));
    } else if (addresses.some((addr) => !addr.includes('/'))) {
      local.set('addresses', t('wireguard.iface.error.addressesCidr'));
    }
    if (!existing && !trimmedKey) {
      local.set('privateKeyRef', t('wireguard.iface.error.privateKey'));
    }

    if (local.size > 0) {
      setFailure('');
      setErrors(local);
      setErrorFocusTick((n) => n + 1);
      return;
    }

    const payload: WireGuardInterfaceWrite = {
      name: trimmedName,
      ...(description.trim() ? { description: description.trim() } : {}),
      ifname: trimmedIfname,
      enabled,
      ...(zone ? { zone } : {}),
      listenPort: portNum,
      allowListenPort,
      ...(allowListenSegments.length > 0 ? { allowListenSegments } : {}),
      ...(mtuNum !== undefined ? { mtu: mtuNum } : {}),
      ...(addresses.length > 0 ? { addresses } : {}),
      privateKeyRef: buildSecretWrite(trimmedKey, existing?.value.privateKeyRef, 'wg_key'),
      ...(existing && (existing.value.peers ?? []).length > 0
        ? { peers: (existing.value.peers ?? []).map(peerToWrite) }
        : {}),
    };

    submitting.current = true;
    setBusy(true);
    setFailure('');
    setErrors(new Map());
    try {
      const saved = await api.saveWireguardInterface(payload, existing);
      onSaved(saved);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        setStale(true);
        onConflict();
      }
      const fields = fieldErrors(error, ifaceFieldPattern);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('wireguard.what.interface')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Drawer
      opened
      onClose={() => { if (!busy && !generatingKey) onClose(); }}
      closeOnClickOutside={!(busy || generatingKey)}
      closeOnEscape={!(busy || generatingKey)}
      position="right"
      size="lg"
      title={existing ? t('wireguard.iface.editTitle', { ifname: existing.value.ifname }) : t('wireguard.iface.addTitle')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy || generatingKey }}
    >
      <form ref={formRef} onSubmit={(event) => void submit(event)} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} title={t('wireguard.iface.saveFailed')}>{failure}</SaveAlert>}
          <Fieldset disabled={busy || generatingKey || stale} variant="unstyled">
            <Stack gap="sm">
              <Group grow align="flex-start">
                <TextInput
                  data-autofocus
                  label={t('common.name')}
                  placeholder={t('wireguard.iface.namePlaceholder')}
                  value={name}
                  onChange={(event) => setName(event.currentTarget.value)}
                  error={errors.get('name')}
                  required
                />
                <TextInput
                  label={t('wireguard.iface.ifname')}
                  placeholder={ifnamePlaceholder}
                  value={ifname}
                  onChange={(event) => setIfname(event.currentTarget.value)}
                  error={errors.get('ifname')}
                  required
                />
              </Group>
              <TextInput
                label={t('common.description')}
                placeholder={t('wireguard.iface.descriptionPlaceholder')}
                value={description}
                onChange={(event) => setDescription(event.currentTarget.value)}
                error={errors.get('description')}
              />
              <Group grow align="flex-start">
                <Select
                  label={t('wireguard.iface.zone')}
                  data={zoneData}
                  value={zone}
                  onChange={setZone}
                  error={errors.get('zone')}
                  clearable={!enabled}
                  required={enabled}
                />
                <NumberInput
                  label={t('wireguard.iface.listenPort')}
                  min={1}
                  max={65535}
                  allowDecimal={false}
                  value={listenPort}
                  onChange={setListenPort}
                  error={errors.get('listenPort')}
                  required
                />
                <NumberInput
                  label={t('wireguard.iface.mtu')}
                  min={1280}
                  max={1500}
                  allowDecimal={false}
                  value={mtu}
                  onChange={setMtu}
                  error={errors.get('mtu')}
                />
              </Group>
              <Textarea
                label={t('wireguard.iface.addresses')}
                description={t('wireguard.iface.addressesHelp')}
                autosize
                minRows={2}
                value={addressesText}
                onChange={(event) => setAddressesText(event.currentTarget.value)}
                error={errors.get('addresses')}
                required={enabled}
              />
              <Stack gap="xs">
                <PasswordInput
                    label={existing && !existing.value.privateKeyRef.unresolved ? t('wireguard.iface.privateKeyKeep') : t('wireguard.iface.privateKey')}
                    placeholder={existing?.value.privateKeyRef.unresolved ? t('wireguard.keyUnresolved') : existing ? t('wireguard.iface.privateKeyStored') : t('wireguard.iface.privateKeyPlaceholder')}
                    value={privateKey}
                    onChange={(event) => {
                      const next = event.currentTarget.value;
                      setPrivateKey(next);
                      setDerivedPublicKey(next.trim() === '' ? (existing?.value.publicKey ?? '') : '');
                    }}
                    error={errors.get('privateKeyRef')}
                    required={!existing}
                    // The button sits beside the input box itself, so an error below it does not misalign it; on a phone it goes under the error.
                    className="field-actions"
                    inputContainer={(input) => (
                      <Group gap="xs" wrap="nowrap" align="center" className="field-actions-row">
                        <div className="grow" style={{ minWidth: 0 }}>{input}</div>
                        {canControl && (
                          <Button variant="light" className="no-shrink" loading={generatingKey} onClick={() => void generateKey()}>
                            {t('wireguard.iface.generateKeypair')}
                          </Button>
                        )}
                      </Group>
                    )}
                  />
                {derivedPublicKey && (
                  <Text size="xs" c="dimmed">
                    {t('wireguard.publicKeyLabel')} <Code fz="xs">{derivedPublicKey}</Code>
                  </Text>
                )}
              </Stack>
              <Switch
                label={t('wireguard.iface.allowListen')}
                checked={allowListenPort}
                onChange={(event) => setAllowListenPort(event.currentTarget.checked)}
              />
              {allowListenPort && (
                <MultiSelect
                  label={t('wireguard.iface.allowSegments')}
                  description={t('wireguard.iface.allowSegmentsHelp')}
                  data={segmentData}
                  value={allowListenSegments}
                  onChange={setAllowListenSegments}
                  error={errors.get('allowListenSegments')}
                  clearable
                />
              )}
              <Switch
                label={t('common.enabled')}
                checked={enabled}
                onChange={(event) => setEnabled(event.currentTarget.checked)}
              />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy || generatingKey} onClick={onClose}>
              {stale ? t('common.close') : t('common.cancel')}
            </Button>
            <Button type="submit" loading={busy} disabled={generatingKey || stale}>
              {existing ? t('wireguard.iface.save') : t('wireguard.addInterface')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

interface PeerEditorProps {
  api: ApiClient;
  iface: SavedObject<WireGuardInterface>;
  existing?: WireGuardPeer;
  canControl: boolean;
  onClose(): void;
  onSaved(
    saved: SavedObject<WireGuardInterface>,
    peerName: string,
    generatedClientPrivateKey?: string,
    peerPublicKey?: string,
  ): void;
  onConflict(): void;
  onSessionLost(): void;
}

function PeerEditor({
  api,
  iface,
  existing,
  canControl,
  onClose,
  onSaved,
  onConflict,
  onSessionLost,
}: PeerEditorProps) {
  const [name, setName] = useState(existing?.name ?? '');
  const [description, setDescription] = useState(existing?.description ?? '');
  const [publicKey, setPublicKey] = useState(existing?.publicKey ?? '');
  const [generatedPrivateKey, setGeneratedPrivateKey] = useState('');
  const [allowedIpsText, setAllowedIpsText] = useState((existing?.allowedIps ?? []).join('\n'));
  const [endpoint, setEndpoint] = useState(existing?.endpoint ?? '');
  const [keepalive, setKeepalive] = useState<number | string>(existing?.persistentKeepalive ?? '');
  const [routeAllowedIps, setRouteAllowedIps] = useState(existing?.routeAllowedIps ?? true);
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const hasExistingPsk = Boolean(existing?.presharedKeyRef?.secret);
  const [pskMode, setPskMode] = useState<'keep' | 'set' | 'clear'>(hasExistingPsk ? 'keep' : 'clear');
  const [pskValue, setPskValue] = useState('');
  const [generating, setGenerating] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  // A refused field comes into view, focused, once per refusal.
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)');
    invalid?.scrollIntoView?.({ block: 'nearest' });
    invalid?.focus?.();
  }, [errorFocusTick]);

  async function generateClientKeys() {
    setGenerating(true);
    setFailure('');
    try {
      const pair = await api.generateWireguardKeypair(true);
      setPublicKey(pair.publicKey);
      setGeneratedPrivateKey(pair.privateKey);
      if (pair.presharedKey) {
        setPskMode('set');
        setPskValue(pair.presharedKey);
      }
    } catch (error) {
      reportError(error, onSessionLost, setFailure);
    } finally {
      setGenerating(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;

    const trimmedName = name.trim();
    const trimmedPub = publicKey.trim();
    const allowedIps = parseList(allowedIpsText);
    const trimmedEndpoint = endpoint.trim();
    const keepaliveNum = keepalive === '' ? undefined : Number(keepalive);
    const trimmedPsk = pskValue.trim();

    const local = new Map<string, string>();
    if (!trimmedName) local.set('name', t('wireguard.peer.error.name'));
    if (!trimmedPub) local.set('publicKey', t('wireguard.peer.error.publicKey'));
    if (enabled && allowedIps.length === 0) {
      local.set('allowedIps', t('wireguard.peer.error.allowedIpsRequired'));
    } else if (allowedIps.some((cidr) => !cidr.includes('/'))) {
      local.set('allowedIps', t('wireguard.peer.error.allowedIpsCidr'));
    }
    if (keepaliveNum !== undefined && (!Number.isInteger(keepaliveNum) || keepaliveNum < 0 || keepaliveNum > 65535)) {
      local.set('persistentKeepalive', t('wireguard.peer.error.keepalive'));
    }
    if (pskMode === 'set' && !trimmedPsk) {
      local.set('presharedKeyRef', t('wireguard.peer.error.psk'));
    }

    if (local.size > 0) {
      setFailure('');
      setErrors(local);
      setErrorFocusTick((n) => n + 1);
      return;
    }

    const peerWrite: WireGuardPeerWrite = {
      ...(existing ? { id: existing.id } : {}),
      name: trimmedName,
      ...(description.trim() ? { description: description.trim() } : {}),
      enabled,
      publicKey: trimmedPub,
      ...(pskMode === 'keep' && hasExistingPsk
        ? { presharedKeyRef: {} }
        : pskMode === 'set'
          ? { presharedKeyRef: buildSecretWrite(trimmedPsk, existing?.presharedKeyRef, 'wg_psk') }
          : {}),
      ...(allowedIps.length > 0 ? { allowedIps } : {}),
      ...(trimmedEndpoint ? { endpoint: trimmedEndpoint } : {}),
      ...(keepaliveNum !== undefined && keepaliveNum > 0 ? { persistentKeepalive: keepaliveNum } : {}),
      routeAllowedIps,
    };

    const existingPeers = iface.value.peers ?? [];
    const nextPeers = existing
      ? existingPeers.map((p) => (p.id === existing.id ? peerWrite : peerToWrite(p)))
      : [...existingPeers.map(peerToWrite), peerWrite];

    submitting.current = true;
    setBusy(true);
    setFailure('');
    setErrors(new Map());
    try {
      const saved = await api.saveWireguardInterface(interfaceToWrite(iface.value, nextPeers), iface);
      onSaved(saved, trimmedName, generatedPrivateKey || undefined, trimmedPub);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        setStale(true);
        onConflict();
      }
      // Only this peer's errors belong on its fields: another peer's go to the failure text.
      const index = existing ? existingPeers.findIndex((p) => p.id === existing.id) : existingPeers.length;
      const fields = fieldErrors(error, new RegExp(`^/?peers/${index}/(name|description|publicKey|presharedKeyRef|allowedIps|endpoint|persistentKeepalive)(?:/|$)`));
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('wireguard.what.peer')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Drawer
      opened
      onClose={() => { if (!busy && !generating) onClose(); }}
      closeOnClickOutside={!(busy || generating)}
      closeOnEscape={!(busy || generating)}
      position="right"
      size="lg"
      title={existing ? t('wireguard.peer.editTitle', { ifname: iface.value.ifname }) : t('wireguard.peer.addTitle', { ifname: iface.value.ifname })}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy || generating }}
    >
      <form ref={formRef} onSubmit={(event) => void submit(event)} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} title={t('wireguard.peer.saveFailed')}>{failure}</SaveAlert>}
          <Fieldset disabled={busy || generating || stale} variant="unstyled">
            <Stack gap="sm">
              <Group grow align="flex-start">
                <TextInput
                  data-autofocus
                  label={t('wireguard.peer.name')}
                  placeholder={t('wireguard.peer.namePlaceholder')}
                  value={name}
                  onChange={(event) => setName(event.currentTarget.value)}
                  error={errors.get('name')}
                  required
                />
                <TextInput
                  label={t('common.description')}
                  placeholder={t('wireguard.peer.descriptionPlaceholder')}
                  value={description}
                  onChange={(event) => setDescription(event.currentTarget.value)}
                  error={errors.get('description')}
                />
              </Group>
              <TextInput
                  label={t('wireguard.peer.publicKey')}
                  placeholder={t('wireguard.peer.publicKeyPlaceholder')}
                  value={publicKey}
                  onChange={(event) => {
                    setPublicKey(event.currentTarget.value);
                    setGeneratedPrivateKey('');
                  }}
                  error={errors.get('publicKey')}
                  required
                  // The button sits beside the input box itself; on a phone it goes under the box's error.
                  className="field-actions"
                  inputContainer={(input) => (
                    <Group gap="xs" wrap="nowrap" align="center" className="field-actions-row">
                      <div className="grow" style={{ minWidth: 0 }}>{input}</div>
                      {canControl && (
                        <Button variant="light" className="no-shrink" loading={generating} onClick={() => void generateClientKeys()}>
                          {t('wireguard.peer.generateClientKeys')}
                        </Button>
                      )}
                    </Group>
                  )}
                />
              {generatedPrivateKey && (
                <Alert color="blue" role="status" title={t('wireguard.peer.browserKey.title')}>
                  {t(stale || failure === t('api.saveLost.text') ? 'wireguard.peer.browserKey.lost' : 'wireguard.peer.browserKey.body')}
                </Alert>
              )}
              <Textarea
                label={t('wireguard.peer.allowedIps')}
                description={t('wireguard.peer.allowedIpsHelp')}
                autosize
                minRows={2}
                value={allowedIpsText}
                onChange={(event) => setAllowedIpsText(event.currentTarget.value)}
                error={errors.get('allowedIps')}
                required={enabled}
              />
              <Group grow align="flex-start">
                <TextInput
                  label={t('wireguard.peer.endpoint')}
                  placeholder={peerEndpointPlaceholder}
                  value={endpoint}
                  onChange={(event) => setEndpoint(event.currentTarget.value)}
                  error={errors.get('endpoint')}
                />
                <NumberInput
                  label={t('wireguard.peer.keepalive')}
                  placeholder="25"
                  min={0}
                  max={65535}
                  allowDecimal={false}
                  value={keepalive}
                  onChange={setKeepalive}
                  error={errors.get('persistentKeepalive')}
                />
              </Group>
              <Select
                label={t('wireguard.peer.psk')}
                data={[
                  ...(hasExistingPsk
                    ? [{ value: 'keep', label: existing?.presharedKeyRef?.unresolved ? t('wireguard.peer.psk.keepUnresolved') : t('wireguard.peer.psk.keep') }]
                    : []),
                  { value: 'set', label: hasExistingPsk ? t('wireguard.peer.psk.replace') : t('wireguard.peer.psk.set') },
                  { value: 'clear', label: t('wireguard.peer.psk.none') },
                ]}
                value={pskMode}
                onChange={(value) => setPskMode((value as 'keep' | 'set' | 'clear') || 'clear')}
              />
              {pskMode === 'set' && (
                <PasswordInput
                  label={t('wireguard.peer.pskValue')}
                  placeholder={t('wireguard.peer.pskPlaceholder')}
                  value={pskValue}
                  onChange={(event) => setPskValue(event.currentTarget.value)}
                  error={errors.get('presharedKeyRef')}
                  required
                />
              )}
              <Switch
                label={t('wireguard.peer.routeAllowedIps')}
                checked={routeAllowedIps}
                onChange={(event) => setRouteAllowedIps(event.currentTarget.checked)}
              />
              <Switch
                label={t('common.enabled')}
                checked={enabled}
                onChange={(event) => setEnabled(event.currentTarget.checked)}
              />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy || generating} onClick={onClose}>
              {stale ? t('common.close') : t('common.cancel')}
            </Button>
            <Button type="submit" loading={busy} disabled={generating || stale}>
              {existing ? t('wireguard.peer.save') : t('wireguard.addPeer')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

interface PeerExportModalProps {
  api: ApiClient;
  iface: WireGuardInterface;
  peer: WireGuardPeer;
  initialClientPrivateKey: string;
  onClose(): void;
  onSessionLost(): void;
}

function PeerExportModal({
  api,
  iface,
  peer,
  initialClientPrivateKey,
  onClose,
  onSessionLost,
}: PeerExportModalProps) {
  const hasPsk = Boolean(peer.presharedKeyRef?.secret);
  const pskUnresolved = Boolean(peer.presharedKeyRef?.unresolved);
  const [endpoint, setEndpoint] = useState('');
  const [dnsText, setDnsText] = useState('');
  const [includePsk, setIncludePsk] = useState(Boolean(peer.presharedKeyRef?.isSet && !pskUnresolved));
  const [clientPrivateKey, setClientPrivateKey] = useState(initialClientPrivateKey);
  const [generated, setGenerated] = useState<{ text: string; filename: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');
  const [copyError, setCopyError] = useState('');
  const requestSeq = useRef(0);

  function invalidateGenerated() {
    requestSeq.current += 1;
    setGenerated(null);
    setCopied(false);
  }

  const finalConfig = useMemo(() => {
    if (!generated) return '';
    const trimmedKey = clientPrivateKey.trim();
    return trimmedKey ? generated.text.replace('<PRIVATE_KEY>', () => trimmedKey) : generated.text;
  }, [generated, clientPrivateKey]);

  const missingForQr = useMemo(() => {
    if (!finalConfig) return [];
    const missing: Array<'privateKey' | 'endpoint'> = [];
    if (finalConfig.includes('<PRIVATE_KEY>')) missing.push('privateKey');
    if (finalConfig.includes('<ENDPOINT>')) missing.push('endpoint');
    return missing;
  }, [finalConfig]);

  const qrSvg = useMemo(() => {
    if (!finalConfig || missingForQr.length > 0) return null;
    try {
      return qrSvgPath(encodeQr(finalConfig), 4);
    } catch {
      return null;
    }
  }, [finalConfig, missingForQr]);

  async function generateConfig() {
    const seq = ++requestSeq.current;
    setGenerated(null);
    setLoading(true);
    setError('');
    setCopyError('');
    setCopied(false);
    try {
      const dns = parseList(dnsText);
      const res = await api.wireguardPeerConfig(iface.id, peer.id, {
        ...(endpoint.trim() ? { endpoint: endpoint.trim() } : {}),
        ...(dns.length > 0 ? { dns } : {}),
        ...(includePsk ? { includePsk: true } : {}),
      });
      if (seq === requestSeq.current) {
        setGenerated(res);
      }
    } catch (err) {
      if (seq === requestSeq.current) {
        reportError(err, onSessionLost, setError);
      }
    } finally {
      if (seq === requestSeq.current) {
        setLoading(false);
      }
    }
  }

  function handleDownload() {
    if (!generated || !finalConfig) return;
    triggerDownload(new Blob([finalConfig], { type: 'text/plain;charset=utf-8' }), generated.filename);
  }

  async function handleCopy() {
    if (!finalConfig) return;
    if (!navigator.clipboard) {
      setCopyError(t('wireguard.export.clipboardUnavailable'));
      return;
    }
    try {
      await navigator.clipboard.writeText(finalConfig);
      setCopyError('');
      setCopied(true);
    } catch {
      setCopyError(t('wireguard.export.copyFailed'));
    }
  }

  return (
    <Modal
      opened
      onClose={onClose}
      title={t('wireguard.export.title', { peer: peer.name, ifname: iface.ifname })}
      size="lg"
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close') }}
    >
      <Stack gap="sm">
        {error && <Alert color="red" role="alert" title={t('wireguard.export.failed')}>{error}</Alert>}
        {copyError && <Alert color="red" role="alert">{copyError}</Alert>}
        <Group grow align="flex-start">
          <TextInput
            label={t('wireguard.export.endpoint')}
            placeholder={applianceEndpointPlaceholder(iface.listenPort)}
            value={endpoint}
            onChange={(event) => {
              setEndpoint(event.currentTarget.value);
              invalidateGenerated();
            }}
          />
          <TextInput
            label={t('wireguard.export.dns')}
            placeholder="10.200.0.1, 1.1.1.1"
            value={dnsText}
            onChange={(event) => {
              setDnsText(event.currentTarget.value);
              invalidateGenerated();
            }}
          />
        </Group>
        <PasswordInput
          label={t('wireguard.export.privateKey')}
          description={t('wireguard.export.privateKeyHelp')}
          placeholder={t('wireguard.export.privateKeyPlaceholder')}
          value={clientPrivateKey}
          onChange={(event) => {
            setClientPrivateKey(event.currentTarget.value);
            setCopied(false);
          }}
        />
        {hasPsk && (
          <Checkbox
            label={pskUnresolved
              ? t('wireguard.export.includePskUnresolved')
              : t('wireguard.export.includePsk')}
            disabled={pskUnresolved}
            checked={includePsk}
            onChange={(event) => {
              setIncludePsk(event.currentTarget.checked);
              invalidateGenerated();
            }}
          />
        )}
        <Group justify="flex-end">
          <Button loading={loading} onClick={() => void generateConfig()}>
            {generated ? t('wireguard.export.regenerate') : t('wireguard.export.generate')}
          </Button>
        </Group>

        {finalConfig && (
          <Stack gap="sm">
            <Code block fz="xs">{finalConfig}</Code>
            {missingForQr.length > 0 ? (
              <Text size="xs" c="dimmed">
                {t('wireguard.export.missingHint', {
                  missing: missingForQr.length > 1 ? t('wireguard.export.missing.both') : t(`wireguard.export.missing.${missingForQr[0]}`),
                })}
              </Text>
            ) : qrSvg ? (
              <Group justify="center">
                <svg
                  role="img"
                  aria-label={t('wireguard.export.qrAria', { name: peer.name })}
                  width={220}
                  height={220}
                  viewBox={`0 0 ${qrSvg.viewBoxSize} ${qrSvg.viewBoxSize}`}
                  shapeRendering="crispEdges"
                >
                  <rect width={qrSvg.viewBoxSize} height={qrSvg.viewBoxSize} fill="#ffffff" />
                  <path d={qrSvg.path} fill="#000000" />
                </svg>
              </Group>
            ) : (
              <Text size="xs" c="dimmed">
                {t('wireguard.export.tooLarge')}
              </Text>
            )}
            <Group justify="space-between">
              <Group gap="xs">
                <Button size="sm" onClick={handleDownload}>
                  {missingForQr.length > 0 ? t('wireguard.export.downloadTemplate') : t('wireguard.export.download')}
                </Button>
                <Button size="sm" variant="default" onClick={() => void handleCopy()}>
                  {copied ? t('wireguard.export.copied') : missingForQr.length > 0 ? t('wireguard.export.copyTemplate') : t('wireguard.export.copy')}
                </Button>
              </Group>
              <Button size="sm" variant="default" onClick={onClose}>{t('common.done')}</Button>
            </Group>
          </Stack>
        )}
      </Stack>
    </Modal>
  );
}
