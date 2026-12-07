import {
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Checkbox,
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
} from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { triggerDownload } from '../download';
import { bytes } from '../format';
import { t } from '../i18n';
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
import { certificateAuthority } from '../x509';
import { CertificateSelect } from './CertificateSelect';
import { OpenVPNImportModal } from './OpenVPNImportModal';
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
  managementZones: string[];
}

const STATUS_POLL_MS = 15_000;
const ifnamePattern = /^ovpn([0-9]|[1-9][0-9])$/;
const fieldPattern =
  /^\/?(name|description|role|ifname|zone|protocol|port|dco|caId|certId|tlsCryptKeyId|dataCiphers|allowListenPort|allowListenSegments|tunnelNetwork4|tunnelNetwork6|pushRoutes|pushDns|redirectGateway|clientOverrides\/\d+\/(?:commonName|staticIp4|remoteSubnets)|clientOverrides|remoteHost|serverName|uplinkNat|pullRoutes|username|passwordRef)(?:\/|$)/;
const ciphers: OpenVPNCipher[] = ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'];
const defaultCiphers: OpenVPNCipher[] = ['AES-256-GCM', 'CHACHA20-POLY1305'];
const protocols: OpenVPNProtocol[] = ['udp', 'tcp'];
// An address, written the same in any language.
const ipv6Example = 'fd00:8::/64';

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
  if (!loaded) return loading ? { color: 'gray', label: t('common.loading') } : { color: 'orange', label: t('openvpn.state.unavailable') };
  if (!item?.applied) return { color: 'yellow', label: t('openvpn.state.notApplied') };
  // A client is activating until it connects: its connection state says why it has not yet.
  // Without a state the daemon did not answer: it is restarting after a failure, not connecting.
  const connecting = item.role === 'client' && item.activeState === 'activating' && Boolean(item.state);
  if (item.activeState !== 'active' && !connecting) return { color: item.activeState === 'failed' ? 'red' : 'gray', label: t('openvpn.state.service', { state: item.activeState }) };
  if (item.role === 'client') {
    return item.state === 'CONNECTED' ? { color: 'green', label: t('openvpn.state.connected') } : { color: 'blue', label: item.state ? item.state.toLowerCase().replaceAll('_', ' ') : t('openvpn.state.connecting') };
  }
  return { color: 'green', label: t('openvpn.state.clients', { count: item.clients.length }) };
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
    return <Text size="xs" c="dimmed">{t('openvpn.clients.none')}</Text>;
  }
  return (
    <ScrollArea>
      <Table className="data-table" striped withTableBorder fz="xs">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t('openvpn.clients.commonName')}</Table.Th>
            <Table.Th>{t('openvpn.clients.realAddress')}</Table.Th>
            <Table.Th>{t('openvpn.clients.tunnelAddress')}</Table.Th>
            <Table.Th>{t('openvpn.clients.traffic')}</Table.Th>
            <Table.Th>{t('openvpn.clients.since')}</Table.Th>
            {canControl && <Table.Th aria-label={t('common.actions')} />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {item.clients.map((client) => (
            <Table.Tr key={client.cid}>
              <Table.Td data-label={t('openvpn.clients.commonName')}>{client.commonName}</Table.Td>
              <Table.Td data-label={t('openvpn.clients.realAddress')} ff="monospace">{client.realAddress}</Table.Td>
              <Table.Td data-label={t('openvpn.clients.tunnelAddress')} ff="monospace">{[client.virtualAddress, client.virtualAddress6].filter(Boolean).join(', ') || '—'}</Table.Td>
              <Table.Td data-label={t('openvpn.clients.traffic')} className="tabular">{bytes(client.bytesReceived)} / {bytes(client.bytesSent)}</Table.Td>
              <Table.Td data-label={t('openvpn.clients.since')} className="tabular">{client.connectedSince > 0 ? formatTimestamp(client.connectedSince * 1000, timeZone) : '—'}</Table.Td>
              {canControl && (
                <Table.Td data-label={t('common.actions')}>
                  <Button
                    size="compact-xs"
                    variant="subtle"
                    color="red"
                    disabled={busy !== null}
                    loading={busy === `${item.id}:${client.cid}`}
                    aria-label={t('openvpn.clients.disconnectLabel', { name: client.commonName })}
                    onClick={() => onDisconnect(client.cid, client.commonName)}
                  >
                    {t('openvpn.clients.disconnect')}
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
  const [importing, setImporting] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<SavedObject<OpenVPNInstance> | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [deleteStale, setDeleteStale] = useState(false);

  const loadConfig = useCallback(async (): Promise<LoadedOpenVPNConfig | undefined> => {
    if (!canReadConfig) return undefined;
    const [instances, zones, segments, cas, certificates, tlsCryptKeys, management] = await Promise.all([
      api.openvpnInstances(),
      api.zones(),
      api.segments(),
      api.pkiCAs(),
      api.pkiCertificates(),
      api.pkiTlsCryptKeys(),
      api.management(),
    ]);
    return {
      instances: instances.items,
      zones: zones.items.map((item) => item.value),
      segments: segments.items.map((item) => item.value),
      cas: cas.items.map((item) => item.value),
      certificates: certificates.items.map((item) => item.value),
      tlsCryptKeys: tlsCryptKeys.items.map((item) => item.value),
      managementZones: management?.value.zones ?? [],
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
      setNotice(t('openvpn.notice.disconnected', { name: commonName }));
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
      handleSaved(t('openvpn.notice.deleted', { name }));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        setDeleteStale(true);
        void configResource.reload();
      }
      setDeleteError(saveFailure(error, new Map(), t('openvpn.instance')));
    } finally {
      setDeleting(false);
    }
  }

  const loaded = configResource.data;

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('page.vpn.openvpn')}</Title>
          <Text size="sm" c="dimmed">
            {t('openvpn.intro')}
          </Text>
        </div>
        <Group gap="xs">
          <Button
            size="sm"
            variant="default"
            loading={(configResource.loading && loaded !== undefined) || (statusResource.loading && statusResource.data !== undefined)}
            onClick={reloadAll}
          >
            {t('common.refresh')}
          </Button>
          {canWrite && canReadConfig && canExportKeys && (
            <Button size="sm" variant="default" disabled={loaded === undefined || configResource.loading} onClick={() => setImporting(true)}>
              {t('openvpn.import.open')}
            </Button>
          )}
          {canWrite && canReadConfig && (
            <Button size="sm" disabled={loaded === undefined || configResource.loading} onClick={() => setEditor('new')}>
              {t('openvpn.add')}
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
        <Alert color="red" role="alert" title={t('openvpn.actionFailed')} withCloseButton onClose={() => setActionError('')}>
          {actionError}
        </Alert>
      )}
      {canReadStatus && statusResource.error && (
        <Alert color="orange" role="alert" title={t('openvpn.statusUnavailable')}>
          {statusResource.error}
        </Alert>
      )}

      {canReadConfig ? (
        <Loaded resource={configResource} what={t('openvpn.loaded.instances')}>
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
                <Alert role="status" title={t('openvpn.empty.title')}>
                  {canWrite
                    ? t('openvpn.empty.canWrite')
                    : t('openvpn.empty.readOnly')}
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
                                {o.role === 'server' ? t('openvpn.role.server') : t('openvpn.role.client')}
                              </Badge>
                              <Badge size="xs" variant="light" color={o.enabled ? 'green' : 'gray'}>
                                {o.enabled ? t('common.enabled') : t('common.disabled')}
                              </Badge>
                              <Badge size="xs" variant="outline" ff="monospace">{o.ifname}</Badge>
                              <Badge size="xs" variant="light" color={dco ? 'grape' : 'gray'}>{dco ? t('openvpn.dco.on') : t('openvpn.dco.off')}</Badge>
                              {canReadStatus && o.enabled && <Badge size="xs" variant="light" color={state.color}>{state.label}</Badge>}
                              {unresolved && <Badge size="xs" variant="light" color="orange">{t('openvpn.unresolved')}</Badge>}
                            </Group>
                            {o.description && <Text size="xs" c="dimmed">{o.description}</Text>}
                          </Stack>
                          <Group gap="xs" wrap="wrap">
                            {canControl && o.role === 'server' && (
                              <Button size="compact-xs" variant="default" aria-label={t('openvpn.profile.open', { name: o.name })} onClick={() => setProfileFor(o)}>
                                {t('openvpn.profile.button')}
                              </Button>
                            )}
                            {canWrite && (
                              <>
                                <Button size="compact-xs" variant="default" aria-label={t('openvpn.editLabel', { name: o.name })} onClick={() => setEditor(saved)}>
                                  {t('common.edit')}
                                </Button>
                                <Button
                                  size="compact-xs"
                                  variant="subtle"
                                  color="red"
                                  aria-label={t('openvpn.deleteLabel', { name: o.name })}
                                  onClick={() => {
                                    setDeleteError('');
                                    setDeleteStale(false);
                                    setDeleteTarget(saved);
                                  }}
                                >
                                  {t('common.delete')}
                                </Button>
                              </>
                            )}
                          </Group>
                        </Group>
                        <Group gap="md" wrap="wrap">
                          <Text size="xs" c="dimmed">
                            {t('openvpn.card.zone')} <Text span c="var(--mantine-color-text)">{o.zone ? (zonesById.get(o.zone) ?? o.zone) : t('openvpn.card.noZone')}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {o.role === 'server' ? t('openvpn.card.listensOn') : t('openvpn.card.server')}{' '}
                            <Text span ff="monospace" c="var(--mantine-color-text)">
                              {o.role === 'server' ? '' : `${o.remoteHost} `}{o.protocol.toUpperCase()} {o.port}
                            </Text>
                          </Text>
                          {o.role === 'server' && (
                            <Text size="xs" c="dimmed">
                              {t('openvpn.card.tunnel')} <Text span ff="monospace" c="var(--mantine-color-text)">{[o.tunnelNetwork4, o.tunnelNetwork6].filter(Boolean).join(', ')}</Text>
                            </Text>
                          )}
                          <Text size="xs" c="dimmed">
                            {t('openvpn.card.ca')} <Text span c="var(--mantine-color-text)">{casById.get(o.caId) ?? o.caId}</Text>
                          </Text>
                          {o.role === 'client' && o.uplinkNat && <Badge size="xs" variant="light">{t('openvpn.card.uplinkNat')}</Badge>}
                          {live?.state && o.role === 'client' && live.localAddress && (
                            <Text size="xs" c="dimmed">
                              {t('openvpn.card.address')} <Text span ff="monospace" c="var(--mantine-color-text)">{live.localAddress}</Text>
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
        <Loaded resource={statusResource} what={t('openvpn.loaded.status')}>
          {(status) => {
            if (!status) return null;
            if (status.items.length === 0) {
              return <Alert role="status" title={t('openvpn.statusOnly.emptyTitle')}>{t('openvpn.statusOnly.empty')}</Alert>;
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
                              {item.role === 'server' ? t('openvpn.role.server') : t('openvpn.role.client')}
                            </Badge>
                            <Badge size="xs" variant="outline" ff="monospace">{item.ifname}</Badge>
                            <Badge size="xs" variant="light" color={state.color}>{state.label}</Badge>
                          </Group>
                          {canControl && item.role === 'server' && (
                            <Button size="compact-xs" variant="default" aria-label={t('openvpn.profile.open', { name: item.name })} onClick={() => setProfileFor({ id: item.id, name: item.name, ifname: item.ifname })}>
                              {t('openvpn.profile.button')}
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
        <Alert color="orange" role="alert" title={t('openvpn.restricted.title')}>
          {t('openvpn.restricted.body')}
        </Alert>
      )}

      {editor !== undefined && loaded && (
        <OpenVPNEditor
          api={api}
          existing={editor === 'new' ? undefined : editor}
          config={loaded}
          canManageCertificates={canExportKeys}
          onClose={() => setEditor(undefined)}
          onSaved={(saved) => {
            setEditor(undefined);
            handleSaved(t('openvpn.notice.saved', { name: saved.value.name }));
          }}
          onConflict={() => void configResource.reload()}
          onSessionLost={onSessionLost}
        />
      )}

      {importing && loaded && (
        <OpenVPNImportModal
          api={api}
          zones={byName(loaded.zones)}
          onClose={() => setImporting(false)}
          onImported={(saved) => {
            setImporting(false);
            handleSaved(t('openvpn.notice.imported', { name: saved.value.name }));
          }}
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
        title={t('openvpn.delete.title')}
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: deleting }}
      >
        <Stack>
          {deleteError && <Alert color="red" role="alert" title={t('openvpn.delete.failed')}>{deleteError}</Alert>}
          <Text size="sm">
            {t('openvpn.delete.confirm')}<strong>{deleteTarget?.value.name}</strong>{t('openvpn.delete.confirmAfter', { ifname: deleteTarget?.value.ifname ?? '' })}
          </Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={deleting} onClick={() => { setDeleteTarget(null); setDeleteStale(false); }}>
              {deleteStale ? t('common.close') : t('common.cancel')}
            </Button>
            <Button color="red" loading={deleting} disabled={deleteStale} onClick={() => void confirmDelete()}>
              {t('common.delete')}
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

interface OpenVPNEditorProps {
  api: ApiClient;
  existing?: SavedObject<OpenVPNInstance>;
  config: LoadedOpenVPNConfig;
  canManageCertificates: boolean;
  onClose(): void;
  onSaved(saved: SavedObject<OpenVPNInstance>): void;
  onConflict(): void;
  onSessionLost(): void;
}

function OpenVPNEditor({ api, existing, config, canManageCertificates, onClose, onSaved, onConflict, onSessionLost }: OpenVPNEditorProps) {
  const initial = existing?.value;
  const zones = byName(config.zones);
  // A self-signed certificate added as a trust anchor is no CA: OpenVPN never verifies against one.
  const cas = byName(config.cas).filter((c) => certificateAuthority(c.certPem));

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
  const [serverName, setServerName] = useState(initial?.serverName ?? '');
  const [uplinkNat, setUplinkNat] = useState(initial?.uplinkNat ?? false);
  const [pullRoutes, setPullRoutes] = useState(initial?.pullRoutes ?? false);
  const [username, setUsername] = useState(initial?.username ?? '');
  const [password, setPassword] = useState('');

  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const submitting = useRef(false);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  // A refused field comes into view, focused, once per refusal.
  useEffect(() => {
    if (errorFocusTick === 0) return;
    // A list's error that names no row has no field to focus: it is brought into view instead.
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)');
    (invalid ?? formRef.current?.querySelector<HTMLElement>('.error-text[role="alert"]'))?.scrollIntoView?.({ block: 'nearest' });
    invalid?.focus?.();
  }, [errorFocusTick]);
  const nextKey = useRef(overrides.length);

  const server = role === 'server';
  // missing is the key of the label a saved value shows when what it names is gone.
  const withMissing = (data: Array<{ value: string; label: string }>, value: string, missing: `openvpn.missing.${'key' | 'zone'}`) =>
    value && !data.some((d) => d.value === value) ? [{ value, label: t(missing, { value }) }, ...data] : data;
  // An enabled client with uplink NAT is not offered a management zone, unless it is the one chosen, which the save
  // then refuses.
  const offered = zones.filter((z) => server || !enabled || !uplinkNat || !config.managementZones.includes(z.id) || z.id === zone);
  const zoneData = withMissing(offered.map((z) => ({ value: z.id, label: z.name })), zone, 'openvpn.missing.zone');
  const certificates = byName(config.certificates.filter((c) => !caId || !c.caId || c.caId === caId));
  // A server takes a tls-crypt-v2 server key, a client a client key, either a static key. The chosen key stays listed
  // even when it does not fit, so a role change shows the save's refusal rather than dropping it.
  const fitsRole = (k: TlsCryptKey) => !k.kind || k.kind === 'static' || k.kind === (server ? 'v2-server' : 'v2-client');
  const keyData = withMissing(byName(config.tlsCryptKeys.filter((k) => k.id === tlsCryptKeyId || fitsRole(k)))
    .map((k) => ({ value: k.id, label: fitsRole(k) ? k.name : t('openvpn.key.wrongRole', { name: k.name }) })), tlsCryptKeyId, 'openvpn.missing.key');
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
    if (!name.trim()) next.set('name', t('openvpn.error.name'));
    if (!ifnamePattern.test(ifname.trim())) next.set('ifname', t('openvpn.error.ifname'));
    if (enabled && !zone) next.set('zone', t('openvpn.error.zone'));
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) next.set('port', t('openvpn.error.port'));
    if (!caId) next.set('caId', t('openvpn.error.ca'));
    if (dataCiphers.length === 0) next.set('dataCiphers', t('openvpn.error.dataCiphers'));
    if (server) {
      if (!certId) next.set('certId', t('openvpn.error.serverCert'));
      if (!tunnelNetwork4.trim()) next.set('tunnelNetwork4', t('openvpn.error.tunnelNetwork4'));
      overrides.forEach((o, i) => { if (!o.commonName.trim()) next.set(`clientOverrides/${i}/commonName`, t('openvpn.error.overrideCommonName')); });
    } else {
      if (!remoteHost.trim()) next.set('remoteHost', t('openvpn.error.remoteHost'));
      if (!serverName.trim()) next.set('serverName', t('openvpn.error.serverName'));
      if (username.trim() && password === '' && !canKeepPassword) next.set('passwordRef', t('openvpn.error.password'));
      if (!username.trim() && password !== '') next.set('username', t('openvpn.error.username'));
      if (!certId && !username.trim()) next.set('certId', t('openvpn.error.clientCredentials'));
    }
    if (next.size > 0) {
      setFailure('');
      setErrors(next);
      setErrorFocusTick((n) => n + 1);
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
            serverName: serverName.trim(),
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
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('openvpn.instance')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Drawer
      opened
      onClose={() => { if (!busy) onClose(); }}
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      position="right"
      size="lg"
      title={existing ? t('openvpn.editor.editTitle') : t('openvpn.editor.addTitle')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert ref={failureRef} color="red" role="alert" title={t('openvpn.editor.notSaved')}>{failure}</Alert>}
          <Fieldset variant="unstyled" disabled={busy || stale}>
            <Stack>
              <TextInput data-autofocus label={t('common.name')} required value={name} error={errors.get('name')} onChange={(e) => setName(e.currentTarget.value)} />
              <Textarea
                label={t('common.description')}
                autosize
                minRows={1}
                maxRows={3}
                value={description}
                error={errors.get('description')}
                onChange={(e) => setDescription(e.currentTarget.value)}
              />
              <Group grow align="flex-start">
                <Select
                  label={t('openvpn.field.role')}
                  required
                  allowDeselect={false}
                  data={[{ value: 'server', label: t('openvpn.role.server') }, { value: 'client', label: t('openvpn.role.client') }]}
                  value={role}
                  error={errors.get('role')}
                  onChange={(v) => { if (v === 'server' || v === 'client') setRole(v); }}
                />
                <Select
                  label={t('openvpn.field.zone')}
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
                  label={t('openvpn.field.ifname')}
                  description={t('openvpn.field.ifnameDescription')}
                  required
                  value={ifname}
                  error={errors.get('ifname')}
                  onChange={(e) => setIfname(e.currentTarget.value)}
                />
                <Select
                  label={t('openvpn.field.protocol')}
                  allowDeselect={false}
                  data={protocols.map((p) => ({ value: p, label: p.toUpperCase() }))}
                  value={protocol}
                  error={errors.get('protocol')}
                  onChange={(v) => { if (v === 'udp' || v === 'tcp') setProtocol(v); }}
                />
                <NumberInput
                  label={server ? t('openvpn.field.listenPort') : t('openvpn.field.serverPort')}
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
                <>
                  <TextInput
                    label={t('openvpn.field.serverAddress')}
                    description={t('openvpn.field.serverAddressDescription')}
                    required
                    value={remoteHost}
                    error={errors.get('remoteHost')}
                    onChange={(e) => setRemoteHost(e.currentTarget.value)}
                  />
                  <TextInput
                    label={t('openvpn.field.serverName')}
                    description={t('openvpn.field.serverNameDescription')}
                    required
                    value={serverName}
                    error={errors.get('serverName')}
                    onChange={(e) => setServerName(e.currentTarget.value)}
                  />
                </>
              )}
              <CertificateSelect
                label={t('openvpn.field.ca')}
                description={server ? t('openvpn.field.caServer') : t('openvpn.field.caClient')}
                required
                allowDeselect={false}
                needsKey={false}
                manageLink={false}
                canManage={canManageCertificates}
                certificates={cas}
                value={caId}
                error={errors.get('caId')}
                onChange={(v) => {
                  setCaId(v);
                  const selected = config.certificates.find((c) => c.id === certId);
                  if (selected?.caId && selected.caId !== v) setCertId('');
                }}
              />
              <Group grow align="flex-start">
                <CertificateSelect
                  label={server ? t('openvpn.field.serverCert') : t('openvpn.field.clientCert')}
                  required={server}
                  clearable={!server}
                  allowDeselect={!server}
                  canManage={canManageCertificates}
                  certificates={certificates}
                  value={certId}
                  error={errors.get('certId')}
                  onChange={setCertId}
                />
                <Stack gap={4}>
                  <Select
                    label={t('openvpn.field.tlsCryptKey')}
                    description={t(server ? 'openvpn.field.tlsCryptKeyServerDescription' : 'openvpn.field.tlsCryptKeyClientDescription')}
                    clearable
                    data={keyData}
                    value={tlsCryptKeyId || null}
                    error={errors.get('tlsCryptKeyId')}
                    onChange={(v) => setTlsCryptKeyId(v ?? '')}
                  />
                  <Text size="xs">
                    <Anchor href="/system/certificates?tab=tls-crypt" target="_blank" rel="noopener noreferrer" size="xs">
                      {t(canManageCertificates ? 'openvpn.key.manage' : 'openvpn.key.view')}
                    </Anchor>
                  </Text>
                </Stack>
              </Group>
              {!server && (
                <Group grow align="flex-start">
                  <TextInput label={t('openvpn.field.username')} value={username} error={errors.get('username')} onChange={(e) => setUsername(e.currentTarget.value)} />
                  <PasswordInput
                    label={t('common.password')}
                    placeholder={initial?.passwordRef?.isSet ? t('openvpn.field.passwordKeep') : ''}
                    description={initial?.passwordRef?.unresolved ? t('openvpn.field.passwordUnresolved') : undefined}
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
                      label={t('openvpn.field.tunnelNetwork4')}
                      required
                      placeholder="10.8.0.0/24"
                      value={tunnelNetwork4}
                      error={errors.get('tunnelNetwork4')}
                      onChange={(e) => setTunnelNetwork4(e.currentTarget.value)}
                    />
                    <TextInput
                      label={t('openvpn.field.tunnelNetwork6')}
                      placeholder={ipv6Example}
                      value={tunnelNetwork6}
                      error={errors.get('tunnelNetwork6')}
                      onChange={(e) => setTunnelNetwork6(e.currentTarget.value)}
                    />
                  </Group>
                  <Group grow align="flex-start">
                    <Textarea
                      label={t('openvpn.field.pushRoutes')}
                      description={t('openvpn.field.pushRoutesDescription')}
                      autosize
                      minRows={2}
                      value={pushRoutes}
                      error={errors.get('pushRoutes')}
                      onChange={(e) => setPushRoutes(e.currentTarget.value)}
                    />
                    <Textarea
                      label={t('openvpn.field.pushDns')}
                      description={t('openvpn.field.pushDnsDescription')}
                      autosize
                      minRows={2}
                      value={pushDns}
                      error={errors.get('pushDns')}
                      onChange={(e) => setPushDns(e.currentTarget.value)}
                    />
                  </Group>
                  <Switch
                    label={t('openvpn.field.redirectGateway')}
                    checked={redirectGateway}
                    onChange={(e) => setRedirectGateway(e.currentTarget.checked)}
                  />
                  <Switch
                    label={t('openvpn.field.allowListenPort')}
                    checked={allowListenPort}
                    onChange={(e) => setAllowListenPort(e.currentTarget.checked)}
                  />
                  {allowListenPort && (
                    <MultiSelect
                      label={t('openvpn.field.allowListenSegments')}
                      description={t('openvpn.field.allowListenSegmentsDescription')}
                      data={segmentData}
                      value={allowListenSegments}
                      error={errors.get('allowListenSegments')}
                      onChange={setAllowListenSegments}
                    />
                  )}
                  <Fieldset legend={t('openvpn.overrides.title')}>
                    <Stack gap="xs">
                      <Text size="xs" c="dimmed">
                        {t('openvpn.overrides.description')}
                      </Text>
                      {errors.get('clientOverrides') && <Text size="xs" className="error-text" role="alert">{errors.get('clientOverrides')}</Text>}
                      {overrides.map((o, i) => (
                        <Group key={o.key} className="field-row" align="flex-start" wrap="nowrap">
                          <TextInput
                            label={t('openvpn.clients.commonName')}
                            aria-label={t('openvpn.overrides.commonNameRow', { row: i + 1 })}
                            value={o.commonName}
                            error={errors.get(`clientOverrides/${i}/commonName`)}
                            onChange={(e) => updateOverride(o.key, { commonName: e.currentTarget.value })}
                          />
                          <TextInput
                            label={t('openvpn.clients.tunnelAddress')}
                            aria-label={t('openvpn.overrides.tunnelAddressRow', { row: i + 1 })}
                            value={o.staticIp4}
                            error={errors.get(`clientOverrides/${i}/staticIp4`)}
                            onChange={(e) => updateOverride(o.key, { staticIp4: e.currentTarget.value })}
                          />
                          <TextInput
                            label={t('openvpn.overrides.networks')}
                            aria-label={t('openvpn.overrides.networksRow', { row: i + 1 })}
                            value={o.remoteSubnets}
                            error={errors.get(`clientOverrides/${i}/remoteSubnets`)}
                            onChange={(e) => updateOverride(o.key, { remoteSubnets: e.currentTarget.value })}
                            // The button sits beside the input box itself, so a label or an error does not misalign it.
                            inputContainer={(input) => (
                              <Group gap="xs" wrap="nowrap" align="center">
                                <div className="grow" style={{ minWidth: 0 }}>{input}</div>
                                <Button
                                  size="compact-xs"
                                  variant="subtle"
                                  color="red"
                                  className="no-shrink"
                                  aria-label={t('openvpn.overrides.removeLabel', { name: o.commonName || i + 1 })}
                                  onClick={() => {
                                    setOverrides((prev) => prev.filter((x) => x.key !== o.key));
                                    // Row errors go by position, so they no longer fit the rows once one is removed.
                                    setErrors((prev) => new Map([...prev].filter(([field]) => !field.startsWith('clientOverrides/'))));
                                  }}
                                >
                                  {t('common.remove')}
                                </Button>
                              </Group>
                            )}
                          />
                        </Group>
                      ))}
                      <Group>
                        <Button
                          size="compact-xs"
                          variant="light"
                          onClick={() => {
                            nextKey.current += 1;
                            setOverrides((prev) => [...prev, { key: nextKey.current, commonName: '', staticIp4: '', remoteSubnets: '' }]);
                          }}
                        >
                          {t('openvpn.overrides.add')}
                        </Button>
                      </Group>
                    </Stack>
                  </Fieldset>
                </>
              ) : (
                <>
                  <Switch
                    label={t('openvpn.field.uplinkNat')}
                    checked={uplinkNat}
                    onChange={(e) => setUplinkNat(e.currentTarget.checked)}
                  />
                  <Switch
                    label={t('openvpn.field.pullRoutes')}
                    checked={pullRoutes}
                    onChange={(e) => setPullRoutes(e.currentTarget.checked)}
                  />
                </>
              )}
              <MultiSelect
                label={t('openvpn.field.dataCiphers')}
                required
                data={ciphers}
                value={dataCiphers}
                error={errors.get('dataCiphers')}
                onChange={setDataCiphers}
              />
              <Switch label={t('openvpn.field.dco')} checked={dco} onChange={(e) => setDco(e.currentTarget.checked)} />
              <Switch label={t('common.enabled')} checked={enabled} onChange={(e) => setEnabled(e.currentTarget.checked)} />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{stale ? t('common.close') : t('common.cancel')}</Button>
            <Button type="submit" loading={busy} disabled={stale}>{t('common.save')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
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
      setError(t('openvpn.profile.remoteHostRequired'));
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
      setError(t('openvpn.profile.copyFailed'));
    }
  }

  const certOptions = byName(certificates).map((c) => ({ value: c.id, label: `${c.name} (${c.subject})` }));
  return (
    <Modal
      opened
      onClose={() => { if (!loading) onClose(); }}
      title={t('openvpn.profile.title', { name: instance.name, ifname: instance.ifname })}
      size="lg"
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: loading }}
    >
      <form onSubmit={generate} noValidate>
        <Stack>
          {error && <Alert color="red" role="alert">{error}</Alert>}
          <Fieldset variant="unstyled" disabled={loading}>
            <Stack>
              <TextInput
                label={t('openvpn.field.serverAddress')}
                description={t('openvpn.profile.remoteHostDescription')}
                required
                value={remoteHost}
                onChange={(e) => { setRemoteHost(e.currentTarget.value); changed(); }}
              />
              {certOptions.length > 0 && (
                <Select
                  label={t('openvpn.field.clientCert')}
                  description={t('openvpn.profile.certDescription')}
                  clearable
                  data={certOptions}
                  value={certId || null}
                  onChange={(v) => { setCertId(v ?? ''); if (!v) setIncludeKey(false); changed(); }}
                />
              )}
              {canExportKeys && certOptions.length > 0 && (
                <Checkbox
                  label={t('openvpn.profile.includeKey')}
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
              {t(!(instance.tlsCryptKeyId || includeKey) ? 'openvpn.profile.secrets.mayHold.tlsCrypt' : `openvpn.profile.secrets.holds.${
                !includeKey ? 'tlsCrypt' : instance.tlsCryptKeyId || instance.caId === undefined ? 'both' : 'privateKey'}`)}
            </Text>
          )}
          <Group justify="flex-end">
            <Button variant="default" disabled={loading} onClick={onClose}>{t('common.close')}</Button>
            <Button type="submit" loading={loading}>{t('openvpn.profile.generate')}</Button>
          </Group>
          {profile && (
            <>
              <Textarea label={t('openvpn.profile.label')} readOnly autosize minRows={6} maxRows={14} ff="monospace" value={profile.text} />
              <Group justify="flex-end">
                <Button variant="default" onClick={() => void copy()}>{copied ? t('common.copied') : t('common.copy')}</Button>
                <Button
                  variant="default"
                  onClick={() => triggerDownload(new Blob([profile.text], { type: 'text/plain;charset=utf-8' }), profile.filename)}
                >
                  {t('common.download')}
                </Button>
              </Group>
            </>
          )}
        </Stack>
      </form>
    </Modal>
  );
}
