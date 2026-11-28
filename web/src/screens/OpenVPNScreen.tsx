import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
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
} from '@mantine/core';
import { useCallback, useMemo, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { triggerDownload } from '../download';
import { bytes, plural } from '../format';
import type {
  OpenVPNCipher,
  OpenVPNClientOverride,
  OpenVPNInstance,
  OpenVPNInstanceWrite,
  OpenVPNProtocol,
  OpenVPNRole,
  OpenVPNStatusItem,
  PKICA,
  PKICertificate,
  SavedObject,
  SecretView,
  SecretWrite,
  Segment,
  Session,
  TlsCryptKey,
  Zone,
} from '../types';
import { formatTimestamp, useTimeZone } from '../timezone';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface OpenVPNScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

interface LoadedOpenVPNConfig {
  instances: Array<SavedObject<OpenVPNInstance>>;
  zones: Zone[];
  segments: Segment[];
  cas: PKICA[];
  certificates: PKICertificate[];
  tlsCryptKeys: TlsCryptKey[];
}

const STATUS_POLL_MS = 15_000;
const ifnamePattern = /^ovpn([0-9]|[1-9][0-9])$/;
const fieldPattern =
  /^\/?(name|description|role|ifname|zone|protocol|port|dco|caId|certId|tlsCryptKeyId|dataCiphers|allowListenPort|allowListenSegments|tunnelNetwork4|tunnelNetwork6|pushRoutes|pushDns|redirectGateway|clientOverrides\/\d+\/(?:commonName|staticIp4|remoteSubnets)|clientOverrides|remoteHost|uplinkNat|pullRoutes|username|passwordRef)(?:\/|$)/;
const ciphers: OpenVPNCipher[] = ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'];
const defaultCiphers: OpenVPNCipher[] = ['AES-256-GCM', 'CHACHA20-POLY1305'];

function parseList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function byName<T extends { name: string }>(items: T[]): T[] {
  return [...items].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
}

function nextIfname(instances: Array<SavedObject<OpenVPNInstance>>): string {
  const used = new Set(instances.map((item) => item.value.ifname));
  for (let i = 0; i <= 99; i++) {
    if (!used.has(`ovpn${i}`)) return `ovpn${i}`;
  }
  return 'ovpn0';
}

function newSecretName(): string {
  const random = new Uint8Array(6);
  globalThis.crypto.getRandomValues(random);
  return `openvpn_${Array.from(random, (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

function buildSecretWrite(typed: string, existing: SecretView | undefined): SecretWrite | Record<string, never> {
  if (typed === '') return {};
  return { secret: existing?.secret || newSecretName(), set: typed, expectedVersion: existing?.version || '0' };
}

function stateBadge(item: OpenVPNStatusItem | undefined, loaded: boolean, loading: boolean): { color: string; label: string } {
  if (!loaded) return loading ? { color: 'gray', label: 'Loading…' } : { color: 'orange', label: 'Status unavailable' };
  if (!item?.applied) return { color: 'yellow', label: 'Not applied' };
  // A client is activating until it connects: its connection state says why it has not yet.
  // Without a state the daemon did not answer: it is restarting after a failure, not connecting.
  const connecting = item.role === 'client' && item.activeState === 'activating' && Boolean(item.state);
  if (item.activeState !== 'active' && !connecting) return { color: item.activeState === 'failed' ? 'red' : 'gray', label: `Service ${item.activeState}` };
  if (item.role === 'client') {
    return item.state === 'CONNECTED' ? { color: 'green', label: 'Connected' } : { color: 'blue', label: item.state ? item.state.toLowerCase().replaceAll('_', ' ') : 'Connecting' };
  }
  return { color: 'green', label: `${plural(item.clients.length, 'client')} connected` };
}

function ClientsTable({
  item,
  canControl,
  busy,
  onDisconnect,
}: {
  item: OpenVPNStatusItem;
  canControl: boolean;
  busy: string | null;
  onDisconnect(cid: string, commonName: string): void;
}) {
  const timeZone = useTimeZone();
  if (item.clients.length === 0) {
    return <Text size="xs" c="dimmed">No clients connected.</Text>;
  }
  return (
    <ScrollArea>
      <Table className="data-table" striped withTableBorder fz="xs">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Common name</Table.Th>
            <Table.Th>Real address</Table.Th>
            <Table.Th>Tunnel address</Table.Th>
            <Table.Th>Received / sent</Table.Th>
            <Table.Th>Since</Table.Th>
            {canControl && <Table.Th aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {item.clients.map((client) => (
            <Table.Tr key={client.cid}>
              <Table.Td data-label="Common name">{client.commonName}</Table.Td>
              <Table.Td data-label="Real address" ff="monospace">{client.realAddress}</Table.Td>
              <Table.Td data-label="Tunnel address" ff="monospace">{[client.virtualAddress, client.virtualAddress6].filter(Boolean).join(', ') || '—'}</Table.Td>
              <Table.Td data-label="Received / sent" className="tabular">{bytes(client.bytesReceived)} / {bytes(client.bytesSent)}</Table.Td>
              <Table.Td data-label="Since" className="tabular">{client.connectedSince > 0 ? formatTimestamp(client.connectedSince * 1000, timeZone) : '—'}</Table.Td>
              {canControl && (
                <Table.Td data-label="Actions">
                  <Button
                    size="compact-xs"
                    variant="light"
                    color="red"
                    disabled={busy !== null}
                    loading={busy === `${item.id}:${client.cid}`}
                    aria-label={`Disconnect ${client.commonName}`}
                    onClick={() => onDisconnect(client.cid, client.commonName)}
                  >
                    Disconnect
                  </Button>
                </Table.Td>
              )}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </ScrollArea>
  );
}

export function OpenVPNScreen({ api, session, onSaved, onSessionLost }: OpenVPNScreenProps) {
  const canReadConfig = session.capabilities.includes('configuration.read');
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('vpn.read');
  const canControl = session.capabilities.includes('vpn.control');
  const canExportKeys = session.capabilities.includes('certificates.manage');

  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const disconnecting = useRef(false);
  const [editor, setEditor] = useState<SavedObject<OpenVPNInstance> | 'new' | undefined>(undefined);
  const [profileFor, setProfileFor] = useState<ProfileTarget | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SavedObject<OpenVPNInstance> | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [deleteStale, setDeleteStale] = useState(false);

  const loadConfig = useCallback(async (): Promise<LoadedOpenVPNConfig | undefined> => {
    if (!canReadConfig) return undefined;
    const [instances, zones, segments, cas, certificates, tlsCryptKeys] = await Promise.all([
      api.openvpnInstances(),
      api.zones(),
      api.segments(),
      api.pkiCAs(),
      api.pkiCertificates(),
      api.pkiTlsCryptKeys(),
    ]);
    return {
      instances: instances.items,
      zones: zones.items.map((item) => item.value),
      segments: segments.items.map((item) => item.value),
      cas: cas.items.map((item) => item.value),
      certificates: certificates.items.map((item) => item.value),
      tlsCryptKeys: tlsCryptKeys.items.map((item) => item.value),
    };
  }, [api, canReadConfig]);
  const loadStatus = useCallback(async () => (canReadStatus ? api.openvpnStatus() : undefined), [api, canReadStatus]);

  const configResource = useResource(loadConfig, onSessionLost);
  const statusResource = useResource(loadStatus, onSessionLost);
  useVisiblePoll(statusResource.refresh, STATUS_POLL_MS, canReadStatus);

  const statusById = useMemo(
    () => new Map((statusResource.data?.items ?? []).map((item) => [item.id, item])),
    [statusResource.data],
  );

  function reloadAll() {
    if (canReadConfig) void configResource.reload();
    if (canReadStatus) void statusResource.reload();
  }

  function handleSaved(message: string) {
    setNotice(message);
    setActionError('');
    onSaved();
    reloadAll();
  }

  async function disconnect(id: string, cid: string, commonName: string) {
    if (disconnecting.current) return;
    disconnecting.current = true;
    setBusy(`${id}:${cid}`);
    setActionError('');
    try {
      await api.disconnectOpenvpnClient(id, cid);
      setNotice(`Disconnected OpenVPN client "${commonName}".`);
      void statusResource.reload();
    } catch (error) {
      reportError(error, onSessionLost, setActionError);
    } finally {
      disconnecting.current = false;
      setBusy(null);
    }
  }

  async function confirmDelete() {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError('');
    try {
      await api.deleteOpenvpnInstance(deleteTarget.value.id, deleteTarget.version);
      const name = deleteTarget.value.name;
      setDeleteTarget(null);
      setDeleteStale(false);
      handleSaved(`Deleted OpenVPN instance "${name}".`);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        setDeleteStale(true);
        void configResource.reload();
      }
      setDeleteError(saveFailure(error, new Map(), 'OpenVPN instance'));
    } finally {
      setDeleting(false);
    }
  }

  const loaded = configResource.data;

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>OpenVPN</Title>
          <Text size="sm" c="dimmed">
            Run OpenVPN servers for remote users and sites, and connect to other OpenVPN servers as a client.
          </Text>
        </div>
        <Group gap="xs">
          <Button
            size="sm"
            variant="default"
            loading={(configResource.loading && loaded !== undefined) || (statusResource.loading && statusResource.data !== undefined)}
            onClick={reloadAll}
          >
            Refresh
          </Button>
          {canWrite && canReadConfig && (
            <Button size="sm" disabled={loaded === undefined || configResource.loading} onClick={() => setEditor('new')}>
              Add instance
            </Button>
          )}
        </Group>
      </Group>

      {notice && (
        <Alert color="green" role="status" withCloseButton onClose={() => setNotice('')}>
          {notice}
        </Alert>
      )}
      {actionError && (
        <Alert color="red" role="alert" title="OpenVPN action failed" withCloseButton onClose={() => setActionError('')}>
          {actionError}
        </Alert>
      )}
      {canReadStatus && statusResource.error && (
        <Alert color="orange" role="alert" title="Live OpenVPN status unavailable">
          {statusResource.error}
        </Alert>
      )}

      {canReadConfig ? (
        <Loaded resource={configResource} what="OpenVPN instances">
          {(config) => {
            if (!config) return null;
            const zonesById = new Map(config.zones.map((z) => [z.id, z.name]));
            const casById = new Map(config.cas.map((c) => [c.id, c.name]));
            const certsById = new Map(config.certificates.map((c) => [c.id, c]));
            const keysById = new Map(config.tlsCryptKeys.map((k) => [k.id, k]));
            const sorted = [...config.instances].sort((a, b) =>
              a.value.name.localeCompare(b.value.name, undefined, { sensitivity: 'base' }) || a.value.id.localeCompare(b.value.id));
            if (sorted.length === 0) {
              return (
                <Alert role="status" title="No OpenVPN instances configured">
                  {canWrite
                    ? 'Add a server for remote users or sites, or a client that connects to another OpenVPN server.'
                    : 'No OpenVPN instances are currently configured.'}
                </Alert>
              );
            }
            return (
              <Stack gap="md">
                {sorted.map((saved) => {
                  const o = saved.value;
                  const live = statusById.get(o.id);
                  const state = stateBadge(live, statusResource.data !== undefined, statusResource.loading);
                  const unresolved = Boolean(o.passwordRef?.unresolved
                    || (o.certId && certsById.get(o.certId)?.keyRef?.unresolved)
                    || (o.tlsCryptKeyId && keysById.get(o.tlsCryptKeyId)?.keyRef?.unresolved));
                  const dco = live?.dcoEnabled ?? (o.dco ?? true);
                  return (
                    <Card key={o.id} withBorder padding="md">
                      <Stack gap="sm">
                        <Group justify="space-between" align="flex-start" wrap="wrap">
                          <Stack gap={4}>
                            <Group gap="xs" wrap="wrap">
                              <Text fw={600} size="md">{o.name}</Text>
                              <Badge size="xs" variant="light" color={o.role === 'server' ? 'teal' : 'blue'}>
                                {o.role === 'server' ? 'Server' : 'Client'}
                              </Badge>
                              <Badge size="xs" variant="light" color={o.enabled ? 'green' : 'gray'}>
                                {o.enabled ? 'Enabled' : 'Disabled'}
                              </Badge>
                              <Badge size="xs" variant="outline" ff="monospace">{o.ifname}</Badge>
                              <Badge size="xs" variant="light" color={dco ? 'grape' : 'gray'}>{dco ? 'DCO' : 'No DCO'}</Badge>
                              {canReadStatus && o.enabled && <Badge size="xs" variant="light" color={state.color}>{state.label}</Badge>}
                              {unresolved && <Badge size="xs" variant="light" color="orange">Unresolved secret</Badge>}
                            </Group>
                            {o.description && <Text size="xs" c="dimmed">{o.description}</Text>}
                          </Stack>
                          <Group gap="xs" wrap="wrap">
                            {canControl && o.role === 'server' && (
                              <Button size="xs" variant="light" aria-label={`Client profile for ${o.name}`} onClick={() => setProfileFor(o)}>
                                Client profile
                              </Button>
                            )}
                            {canWrite && (
                              <>
                                <Button size="xs" variant="default" aria-label={`Edit OpenVPN instance ${o.name}`} onClick={() => setEditor(saved)}>
                                  Edit
                                </Button>
                                <Button
                                  size="xs"
                                  variant="light"
                                  color="red"
                                  aria-label={`Delete OpenVPN instance ${o.name}`}
                                  onClick={() => {
                                    setDeleteError('');
                                    setDeleteStale(false);
                                    setDeleteTarget(saved);
                                  }}
                                >
                                  Delete
                                </Button>
                              </>
                            )}
                          </Group>
                        </Group>
                        <Group gap="md" wrap="wrap">
                          <Text size="xs" c="dimmed">
                            Zone: <Text span c="var(--mantine-color-text)">{o.zone ? (zonesById.get(o.zone) ?? o.zone) : 'None'}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {o.role === 'server' ? 'Listens on' : 'Server'}:{' '}
                            <Text span ff="monospace" c="var(--mantine-color-text)">
                              {o.role === 'server' ? '' : `${o.remoteHost} `}{o.protocol.toUpperCase()} {o.port}
                            </Text>
                          </Text>
                          {o.role === 'server' && (
                            <Text size="xs" c="dimmed">
                              Tunnel: <Text span ff="monospace" c="var(--mantine-color-text)">{[o.tunnelNetwork4, o.tunnelNetwork6].filter(Boolean).join(', ')}</Text>
                            </Text>
                          )}
                          <Text size="xs" c="dimmed">
                            CA: <Text span c="var(--mantine-color-text)">{casById.get(o.caId) ?? o.caId}</Text>
                          </Text>
                          {o.role === 'client' && o.uplinkNat && <Badge size="xs" variant="light">Uplink with NAT</Badge>}
                          {live?.state && o.role === 'client' && live.localAddress && (
                            <Text size="xs" c="dimmed">
                              Address: <Text span ff="monospace" c="var(--mantine-color-text)">{live.localAddress}</Text>
                            </Text>
                          )}
                        </Group>
                        {canReadStatus && o.role === 'server' && live?.applied && live.activeState === 'active' && (
                          <ClientsTable item={live} canControl={canControl} busy={busy} onDisconnect={(cid, cn) => void disconnect(o.id, cid, cn)} />
                        )}
                      </Stack>
                    </Card>
                  );
                })}
              </Stack>
            );
          }}
        </Loaded>
      ) : canReadStatus ? (
        <Loaded resource={statusResource} what="OpenVPN status">
          {(status) => {
            if (!status) return null;
            if (status.items.length === 0) {
              return <Alert role="status" title="No OpenVPN instances">No OpenVPN instances are configured.</Alert>;
            }
            return (
              <Stack gap="md">
                {status.items.map((item) => {
                  const state = stateBadge(item, true, false);
                  return (
                    <Card key={item.id} withBorder padding="md">
                      <Stack gap="sm">
                        <Group justify="space-between" wrap="wrap">
                          <Group gap="xs">
                            <Text fw={600}>{item.name}</Text>
                            <Badge size="xs" variant="light" color={item.role === 'server' ? 'teal' : 'blue'}>
                              {item.role === 'server' ? 'Server' : 'Client'}
                            </Badge>
                            <Badge size="xs" variant="outline" ff="monospace">{item.ifname}</Badge>
                            <Badge size="xs" variant="light" color={state.color}>{state.label}</Badge>
                          </Group>
                          {canControl && item.role === 'server' && (
                            <Button size="xs" variant="light" aria-label={`Client profile for ${item.name}`} onClick={() => setProfileFor({ id: item.id, name: item.name, ifname: item.ifname })}>
                              Client profile
                            </Button>
                          )}
                        </Group>
                        {item.role === 'server' && item.applied && item.activeState === 'active' && (
                          <ClientsTable item={item} canControl={canControl} busy={busy} onDisconnect={(cid, cn) => void disconnect(item.id, cid, cn)} />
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
        <Alert color="orange" role="alert" title="Access restricted">
          Your account does not have permission to view OpenVPN configuration or status.
        </Alert>
      )}

      {editor !== undefined && loaded && (
        <OpenVPNModal
          api={api}
          existing={editor === 'new' ? undefined : editor}
          config={loaded}
          onClose={() => setEditor(undefined)}
          onSaved={(saved) => {
            setEditor(undefined);
            handleSaved(`Saved OpenVPN instance "${saved.value.name}".`);
          }}
          onConflict={() => void configResource.reload()}
          onSessionLost={onSessionLost}
        />
      )}

      {profileFor && (
        <ProfileModal
          api={api}
          instance={profileFor}
          certificates={(loaded?.certificates ?? []).filter((c) => profileFor.caId !== undefined && c.caId === profileFor.caId && c.id !== profileFor.certId)}
          canExportKeys={canExportKeys}
          onClose={() => setProfileFor(null)}
          onSessionLost={onSessionLost}
        />
      )}

      <Modal
        opened={deleteTarget !== null}
        onClose={() => { if (!deleting) { setDeleteTarget(null); setDeleteStale(false); } }}
        title="Delete OpenVPN instance"
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': 'Close', disabled: deleting }}
      >
        <Stack>
          {deleteError && <Alert color="red" role="alert" title="Could not delete OpenVPN instance">{deleteError}</Alert>}
          <Text size="sm">
            Delete OpenVPN instance <strong>{deleteTarget?.value.name}</strong>? Its interface ({deleteTarget?.value.ifname}) goes away on apply.
          </Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={deleting} onClick={() => { setDeleteTarget(null); setDeleteStale(false); }}>
              {deleteStale ? 'Close' : 'Cancel'}
            </Button>
            <Button color="red" loading={deleting} disabled={deleteStale} onClick={() => void confirmDelete()}>
              Delete
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}

interface OverrideDraft {
  key: number;
  commonName: string;
  staticIp4: string;
  remoteSubnets: string;
}

interface OpenVPNModalProps {
  api: ApiClient;
  existing?: SavedObject<OpenVPNInstance>;
  config: LoadedOpenVPNConfig;
  onClose(): void;
  onSaved(saved: SavedObject<OpenVPNInstance>): void;
  onConflict(): void;
  onSessionLost(): void;
}

function OpenVPNModal({ api, existing, config, onClose, onSaved, onConflict, onSessionLost }: OpenVPNModalProps) {
  const initial = existing?.value;
  const zones = byName(config.zones);
  const cas = byName(config.cas);

  const [name, setName] = useState(initial?.name ?? '');
  const [description, setDescription] = useState(initial?.description ?? '');
  const [role, setRole] = useState<OpenVPNRole>(initial?.role ?? 'server');
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  const [ifname, setIfname] = useState(initial?.ifname ?? nextIfname(config.instances));
  const [zone, setZone] = useState(initial?.zone ?? zones[0]?.id ?? '');
  const [protocol, setProtocol] = useState<OpenVPNProtocol>(initial?.protocol ?? 'udp');
  const [port, setPort] = useState<number | string>(initial?.port ?? 1194);
  const [dco, setDco] = useState(initial?.dco ?? true);
  const [caId, setCaId] = useState(initial?.caId ?? cas[0]?.id ?? '');
  const [certId, setCertId] = useState(initial?.certId ?? '');
  const [tlsCryptKeyId, setTlsCryptKeyId] = useState(initial?.tlsCryptKeyId ?? '');
  const [dataCiphers, setDataCiphers] = useState<string[]>(initial?.dataCiphers ?? defaultCiphers);
  const [allowListenPort, setAllowListenPort] = useState(initial?.allowListenPort ?? true);
  const [allowListenSegments, setAllowListenSegments] = useState<string[]>(initial?.allowListenSegments ?? []);
  const [tunnelNetwork4, setTunnelNetwork4] = useState(initial?.tunnelNetwork4 ?? '10.8.0.0/24');
  const [tunnelNetwork6, setTunnelNetwork6] = useState(initial?.tunnelNetwork6 ?? '');
  const [pushRoutes, setPushRoutes] = useState((initial?.pushRoutes ?? []).join('\n'));
  const [pushDns, setPushDns] = useState((initial?.pushDns ?? []).join('\n'));
  const [redirectGateway, setRedirectGateway] = useState(initial?.redirectGateway ?? false);
  const [overrides, setOverrides] = useState<OverrideDraft[]>(() =>
    (initial?.clientOverrides ?? []).map((c, key) => ({
      key,
      commonName: c.commonName,
      staticIp4: c.staticIp4 ?? '',
      remoteSubnets: (c.remoteSubnets ?? []).join(', '),
    })),
  );
  const [remoteHost, setRemoteHost] = useState(initial?.remoteHost ?? '');
  const [uplinkNat, setUplinkNat] = useState(initial?.uplinkNat ?? false);
  const [pullRoutes, setPullRoutes] = useState(initial?.pullRoutes ?? false);
  const [username, setUsername] = useState(initial?.username ?? '');
  const [password, setPassword] = useState('');

  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const submitting = useRef(false);
  const nextKey = useRef(overrides.length);

  const server = role === 'server';
  const withMissing = (data: Array<{ value: string; label: string }>, value: string, what: string) =>
    value && !data.some((d) => d.value === value) ? [{ value, label: `${value} (missing ${what})` }, ...data] : data;
  const zoneData = withMissing(zones.map((z) => ({ value: z.id, label: z.name })), zone, 'zone');
  const caData = withMissing(cas.map((c) => ({ value: c.id, label: `${c.name} (${c.subject})` })), caId, 'CA');
  const certData = withMissing(
    byName(config.certificates.filter((c) => !caId || !c.caId || c.caId === caId)).map((c) => ({ value: c.id, label: `${c.name} (${c.subject})` })),
    certId,
    'certificate',
  );
  const keyData = withMissing(byName(config.tlsCryptKeys).map((k) => ({ value: k.id, label: k.name })), tlsCryptKeyId, 'key');
  const segmentData = byName(config.segments).map((s) => ({ value: s.id, label: s.name }));

  function updateOverride(key: number, change: Partial<OverrideDraft>) {
    setOverrides((prev) => prev.map((o) => (o.key === key ? { ...o, ...change } : o)));
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current || stale) return;
    const next = new Map<string, string>();
    const parsedPort = port === '' ? NaN : Number(port);
    const canKeepPassword = Boolean(initial?.passwordRef?.isSet || (!enabled && initial?.passwordRef?.unresolved));
    if (!name.trim()) next.set('name', 'Enter an instance name.');
    if (!ifnamePattern.test(ifname.trim())) next.set('ifname', 'Interface name must be ovpn0 through ovpn99.');
    if (enabled && !zone) next.set('zone', 'Select a firewall zone for an enabled instance.');
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) next.set('port', 'Port must be between 1 and 65535.');
    if (!caId) next.set('caId', 'Select the CA that signs peer certificates.');
    if (dataCiphers.length === 0) next.set('dataCiphers', 'Select at least one data cipher.');
    if (server) {
      if (!certId) next.set('certId', 'Select the certificate the server presents.');
      if (!tunnelNetwork4.trim()) next.set('tunnelNetwork4', 'Enter the IPv4 network clients get addresses from.');
      if (overrides.some((o) => !o.commonName.trim())) next.set('clientOverrides', 'Every client override needs a common name.');
    } else {
      if (!remoteHost.trim()) next.set('remoteHost', 'Enter the server address or host name.');
      if (username.trim() && password === '' && !canKeepPassword) next.set('passwordRef', 'Enter the password.');
      if (!username.trim() && password !== '') next.set('username', 'Enter the user name the password belongs to.');
      if (!certId && !username.trim()) next.set('certId', 'Select a certificate, or enter a user name and password.');
    }
    if (next.size > 0) {
      setFailure('');
      setErrors(next);
      return;
    }
    const routes = parseList(pushRoutes);
    const dns = parseList(pushDns);
    const clientOverrides: OpenVPNClientOverride[] = overrides.map((o) => {
      const subnets = parseList(o.remoteSubnets);
      return {
        commonName: o.commonName.trim(),
        ...(o.staticIp4.trim() ? { staticIp4: o.staticIp4.trim() } : {}),
        ...(subnets.length > 0 ? { remoteSubnets: subnets } : {}),
      };
    });
    const payload: OpenVPNInstanceWrite = {
      name: name.trim(),
      ...(description.trim() ? { description: description.trim() } : {}),
      enabled,
      role,
      ifname: ifname.trim(),
      ...(zone ? { zone } : {}),
      protocol,
      port: parsedPort,
      dco,
      caId,
      ...(certId ? { certId } : {}),
      ...(tlsCryptKeyId ? { tlsCryptKeyId } : {}),
      dataCiphers: dataCiphers as OpenVPNCipher[],
      ...(server
        ? {
            allowListenPort,
            ...(allowListenPort && allowListenSegments.length > 0 ? { allowListenSegments } : {}),
            tunnelNetwork4: tunnelNetwork4.trim(),
            ...(tunnelNetwork6.trim() ? { tunnelNetwork6: tunnelNetwork6.trim() } : {}),
            ...(routes.length > 0 ? { pushRoutes: routes } : {}),
            ...(dns.length > 0 ? { pushDns: dns } : {}),
            ...(redirectGateway ? { redirectGateway } : {}),
            ...(clientOverrides.length > 0 ? { clientOverrides } : {}),
          }
        : {
            remoteHost: remoteHost.trim(),
            ...(uplinkNat ? { uplinkNat } : {}),
            ...(pullRoutes ? { pullRoutes } : {}),
            ...(username.trim() ? { username: username.trim(), passwordRef: buildSecretWrite(password, initial?.passwordRef) } : {}),
          }),
    };
    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      onSaved(await api.saveOpenvpnInstance(payload, existing));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        setStale(true);
        onConflict();
      }
      const fields = fieldErrors(error, fieldPattern);
      setErrors(fields);
      setFailure(saveFailure(error, fields, 'OpenVPN instance'));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={existing ? 'Edit OpenVPN instance' : 'Add OpenVPN instance'}
      size="lg"
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': 'Close', disabled: busy }}
    >
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title="OpenVPN instance was not saved">{failure}</Alert>}
          <Fieldset variant="unstyled" disabled={busy || stale}>
            <Stack>
              <TextInput label="Name" required value={name} error={errors.get('name')} onChange={(e) => setName(e.currentTarget.value)} />
              <Textarea
                label="Description"
                autosize
                minRows={1}
                maxRows={3}
                value={description}
                error={errors.get('description')}
                onChange={(e) => setDescription(e.currentTarget.value)}
              />
              <Group grow align="flex-start">
                <Select
                  label="Role"
                  required
                  allowDeselect={false}
                  data={[{ value: 'server', label: 'Server' }, { value: 'client', label: 'Client' }]}
                  value={role}
                  error={errors.get('role')}
                  onChange={(v) => { if (v === 'server' || v === 'client') setRole(v); }}
                />
                <Select
                  label="Firewall zone"
                  required={enabled}
                  clearable={!enabled}
                  data={zoneData}
                  value={zone || null}
                  error={errors.get('zone')}
                  onChange={(v) => setZone(v ?? '')}
                />
              </Group>
              <Group grow align="flex-start">
                <TextInput
                  label="Interface"
                  description="ovpn0 through ovpn99."
                  required
                  value={ifname}
                  error={errors.get('ifname')}
                  onChange={(e) => setIfname(e.currentTarget.value)}
                />
                <Select
                  label="Protocol"
                  allowDeselect={false}
                  data={[{ value: 'udp', label: 'UDP' }, { value: 'tcp', label: 'TCP' }]}
                  value={protocol}
                  error={errors.get('protocol')}
                  onChange={(v) => { if (v === 'udp' || v === 'tcp') setProtocol(v); }}
                />
                <NumberInput
                  label={server ? 'Listen port' : 'Server port'}
                  required
                  min={1}
                  max={65535}
                  allowDecimal={false}
                  value={port}
                  error={errors.get('port')}
                  onChange={setPort}
                />
              </Group>
              {!server && (
                <TextInput
                  label="Server address"
                  description="The address or host name of the OpenVPN server."
                  required
                  value={remoteHost}
                  error={errors.get('remoteHost')}
                  onChange={(e) => setRemoteHost(e.currentTarget.value)}
                />
              )}
              <Select
                label="Certificate authority"
                description={server ? 'Client certificates must be signed by this CA.' : "The server's certificate must be signed by this CA."}
                required
                data={caData}
                value={caId || null}
                error={errors.get('caId')}
                onChange={(v) => {
                  setCaId(v ?? '');
                  const selected = config.certificates.find((c) => c.id === certId);
                  if (selected?.caId && selected.caId !== v) setCertId('');
                }}
              />
              <Group grow align="flex-start">
                <Select
                  label={server ? 'Server certificate' : 'Client certificate'}
                  required={server}
                  clearable={!server}
                  data={certData}
                  value={certId || null}
                  error={errors.get('certId')}
                  onChange={(v) => setCertId(v ?? '')}
                />
                <Select
                  label="tls-crypt key"
                  clearable
                  data={keyData}
                  value={tlsCryptKeyId || null}
                  error={errors.get('tlsCryptKeyId')}
                  onChange={(v) => setTlsCryptKeyId(v ?? '')}
                />
              </Group>
              {!server && (
                <Group grow align="flex-start">
                  <TextInput label="User name" value={username} error={errors.get('username')} onChange={(e) => setUsername(e.currentTarget.value)} />
                  <PasswordInput
                    label="Password"
                    placeholder={initial?.passwordRef?.isSet ? 'Leave empty to keep the stored password' : ''}
                    description={initial?.passwordRef?.unresolved ? 'Restored without its secret: enter the password.' : undefined}
                    value={password}
                    error={errors.get('passwordRef')}
                    onChange={(e) => setPassword(e.currentTarget.value)}
                  />
                </Group>
              )}
              {server ? (
                <>
                  <Group grow align="flex-start">
                    <TextInput
                      label="IPv4 tunnel network"
                      required
                      placeholder="10.8.0.0/24"
                      value={tunnelNetwork4}
                      error={errors.get('tunnelNetwork4')}
                      onChange={(e) => setTunnelNetwork4(e.currentTarget.value)}
                    />
                    <TextInput
                      label="IPv6 tunnel network"
                      placeholder="fd00:8::/64"
                      value={tunnelNetwork6}
                      error={errors.get('tunnelNetwork6')}
                      onChange={(e) => setTunnelNetwork6(e.currentTarget.value)}
                    />
                  </Group>
                  <Group grow align="flex-start">
                    <Textarea
                      label="Routes pushed to clients"
                      description="One prefix per line."
                      autosize
                      minRows={2}
                      value={pushRoutes}
                      error={errors.get('pushRoutes')}
                      onChange={(e) => setPushRoutes(e.currentTarget.value)}
                    />
                    <Textarea
                      label="DNS servers pushed to clients"
                      description="One address per line."
                      autosize
                      minRows={2}
                      value={pushDns}
                      error={errors.get('pushDns')}
                      onChange={(e) => setPushDns(e.currentTarget.value)}
                    />
                  </Group>
                  <Switch
                    label="Send all client traffic through the tunnel"
                    checked={redirectGateway}
                    onChange={(e) => setRedirectGateway(e.currentTarget.checked)}
                  />
                  <Switch
                    label="Open the listen port in the firewall"
                    checked={allowListenPort}
                    onChange={(e) => setAllowListenPort(e.currentTarget.checked)}
                  />
                  {allowListenPort && (
                    <MultiSelect
                      label="Accept clients on"
                      description="Leave empty to accept them on every uplink."
                      data={segmentData}
                      value={allowListenSegments}
                      error={errors.get('allowListenSegments')}
                      onChange={setAllowListenSegments}
                    />
                  )}
                  <Fieldset legend="Client overrides">
                    <Stack gap="xs">
                      <Text size="xs" c="dimmed">
                        By client certificate common name: a fixed tunnel address, and the networks behind that client.
                      </Text>
                      {errors.get('clientOverrides') && <Text size="xs" c="red">{errors.get('clientOverrides')}</Text>}
                      {overrides.map((o, i) => (
                        <Group key={o.key} align="flex-end" wrap="nowrap">
                          <TextInput
                            label={i === 0 ? 'Common name' : undefined}
                            aria-label={`Common name ${i + 1}`}
                            style={{ flex: 1 }}
                            value={o.commonName}
                            error={errors.get(`clientOverrides/${i}/commonName`)}
                            onChange={(e) => updateOverride(o.key, { commonName: e.currentTarget.value })}
                          />
                          <TextInput
                            label={i === 0 ? 'Tunnel address' : undefined}
                            aria-label={`Tunnel address ${i + 1}`}
                            style={{ flex: 1 }}
                            value={o.staticIp4}
                            error={errors.get(`clientOverrides/${i}/staticIp4`)}
                            onChange={(e) => updateOverride(o.key, { staticIp4: e.currentTarget.value })}
                          />
                          <TextInput
                            label={i === 0 ? 'Networks behind it' : undefined}
                            aria-label={`Networks behind it ${i + 1}`}
                            style={{ flex: 1 }}
                            value={o.remoteSubnets}
                            error={errors.get(`clientOverrides/${i}/remoteSubnets`)}
                            onChange={(e) => updateOverride(o.key, { remoteSubnets: e.currentTarget.value })}
                          />
                          <Button
                            variant="subtle"
                            color="red"
                            aria-label={`Remove override ${o.commonName || i + 1}`}
                            onClick={() => setOverrides((prev) => prev.filter((x) => x.key !== o.key))}
                          >
                            Remove
                          </Button>
                        </Group>
                      ))}
                      <Group>
                        <Button
                          size="xs"
                          variant="default"
                          onClick={() => {
                            nextKey.current += 1;
                            setOverrides((prev) => [...prev, { key: nextKey.current, commonName: '', staticIp4: '', remoteSubnets: '' }]);
                          }}
                        >
                          Add override
                        </Button>
                      </Group>
                    </Stack>
                  </Fieldset>
                </>
              ) : (
                <>
                  <Switch
                    label="Use as an uplink, masquerading traffic that leaves through it"
                    checked={uplinkNat}
                    onChange={(e) => setUplinkNat(e.currentTarget.checked)}
                  />
                  <Switch
                    label="Accept routes the server pushes"
                    checked={pullRoutes}
                    onChange={(e) => setPullRoutes(e.currentTarget.checked)}
                  />
                </>
              )}
              <MultiSelect
                label="Data ciphers"
                required
                data={ciphers}
                value={dataCiphers}
                error={errors.get('dataCiphers')}
                onChange={setDataCiphers}
              />
              <Switch label="Kernel data-channel offload (DCO)" checked={dco} onChange={(e) => setDco(e.currentTarget.checked)} />
              <Switch label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.currentTarget.checked)} />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={busy} onClick={onClose}>{stale ? 'Close' : 'Cancel'}</Button>
            <Button type="submit" loading={busy} disabled={stale}>Save</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

// ProfileTarget is the server a profile is for: from the saved instance, or from status alone.
interface ProfileTarget {
  id: string;
  name: string;
  ifname: string;
  caId?: string;
  certId?: string;
  tlsCryptKeyId?: string;
}

interface ProfileModalProps {
  api: ApiClient;
  instance: ProfileTarget;
  certificates: PKICertificate[];
  canExportKeys: boolean;
  onClose(): void;
  onSessionLost(): void;
}

function ProfileModal({ api, instance, certificates, canExportKeys, onClose, onSessionLost }: ProfileModalProps) {
  const [remoteHost, setRemoteHost] = useState('');
  const [certId, setCertId] = useState('');
  const [includeKey, setIncludeKey] = useState(false);
  const [profile, setProfile] = useState<{ text: string; filename: string } | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  // A changed input or a newer request makes an older answer stale: it is never shown or downloaded.
  const requestSeq = useRef(0);

  function changed() {
    requestSeq.current += 1;
    setProfile(null);
    setCopied(false);
  }

  async function generate(event: FormEvent) {
    event.preventDefault();
    if (loading) return;
    if (!remoteHost.trim()) {
      setError('Enter the address or host name clients reach the server at.');
      return;
    }
    const seq = ++requestSeq.current;
    setLoading(true);
    setError('');
    setProfile(null);
    try {
      const result = await api.openvpnClientProfile(instance.id, {
        remoteHost: remoteHost.trim(),
        ...(certId ? { certId } : {}),
        ...(certId && includeKey ? { includePrivateKey: true } : {}),
      });
      if (seq === requestSeq.current) setProfile(result);
    } catch (err) {
      if (seq === requestSeq.current) reportError(err, onSessionLost, setError);
    } finally {
      setLoading(false);
    }
  }

  async function copy() {
    if (!profile) return;
    try {
      await navigator.clipboard.writeText(profile.text);
      setCopied(true);
    } catch {
      setError('Could not copy the profile to the clipboard.');
    }
  }

  const certOptions = byName(certificates).map((c) => ({ value: c.id, label: `${c.name} (${c.subject})` }));
  return (
    <Modal
      opened
      onClose={() => { if (!loading) onClose(); }}
      title={`Client profile — ${instance.name} (${instance.ifname})`}
      size="lg"
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': 'Close', disabled: loading }}
    >
      <form onSubmit={generate} noValidate>
        <Stack>
          {error && <Alert color="red" role="alert">{error}</Alert>}
          <Fieldset variant="unstyled" disabled={loading}>
            <Stack>
              <TextInput
                label="Server address"
                description="The address or host name clients connect to."
                required
                value={remoteHost}
                onChange={(e) => { setRemoteHost(e.currentTarget.value); changed(); }}
              />
              {certOptions.length > 0 && (
                <Select
                  label="Client certificate"
                  description="Optional: a certificate from the server's CA to put in the profile."
                  clearable
                  data={certOptions}
                  value={certId || null}
                  onChange={(v) => { setCertId(v ?? ''); if (!v) setIncludeKey(false); changed(); }}
                />
              )}
              {canExportKeys && certOptions.length > 0 && (
                <Checkbox
                  label="Include the certificate's private key"
                  disabled={!certId}
                  checked={includeKey}
                  onChange={(e) => { setIncludeKey(e.currentTarget.checked); changed(); }}
                />
              )}
            </Stack>
          </Fieldset>
          {/* Opened from status alone, the instance's settings are unknown: it may have a tls-crypt key. */}
          {(instance.tlsCryptKeyId || instance.caId === undefined || includeKey) && (
            <Text size="xs" c="dimmed">
              The profile {instance.tlsCryptKeyId || includeKey ? 'holds' : 'may hold'}{' '}
              {[(instance.tlsCryptKeyId || instance.caId === undefined) && "the server's tls-crypt key", includeKey && 'the private key'].filter(Boolean).join(' and ')}; share it only with the client.
            </Text>
          )}
          <Group justify="flex-end">
            <Button variant="default" disabled={loading} onClick={onClose}>Close</Button>
            <Button type="submit" loading={loading}>Generate</Button>
          </Group>
          {profile && (
            <>
              <Textarea label="Profile" readOnly autosize minRows={6} maxRows={14} ff="monospace" value={profile.text} />
              <Group justify="flex-end">
                <Button variant="default" onClick={() => void copy()}>{copied ? 'Copied' : 'Copy'}</Button>
                <Button
                  variant="default"
                  onClick={() => triggerDownload(new Blob([profile.text], { type: 'text/plain;charset=utf-8' }), profile.filename)}
                >
                  Download
                </Button>
              </Group>
            </>
          )}
        </Stack>
      </form>
    </Modal>
  );
}
