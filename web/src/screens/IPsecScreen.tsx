import {
  Alert,
  Badge,
  Button,
  Card,
  Drawer,
  Fieldset,
  Group,
  Modal,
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
import { bytes, duration } from '../format';
import { t } from '../i18n';
import type {
  IPsecConnection,
  IPsecConnectionWrite,
  IPsecEapUser,
  IPsecEapUserWrite,
  IPsecIkeSAStatus,
  IPsecLocalAuthType,
  IPsecMode,
  IPsecRemoteAuthType,
  IPsecStartAction,
  IPsecStatusItem,
  PKICA,
  PKICertificate,
  SavedObject,
  SecretView,
  SecretWrite,
  Segment,
  Session,
  Zone,
} from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { CertificateSelect } from './CertificateSelect';
import { Loaded } from './Loaded';

interface IPsecScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

interface LoadedIPsecConfig {
  connections: Array<SavedObject<IPsecConnection>>;
  zones: Zone[];
  segments: Segment[];
  cas: PKICA[];
  certificates: PKICertificate[];
}

const STATUS_POLL_MS = 15_000;
const ipsecIfnamePattern = /^ipsec([0-9]|[1-9][0-9])$/;
const connFieldPattern =
  /^\/?(name|description|mode|ifname|xfrmIfId|zone|tunnelAddresses|localSegment|localAddress|remoteAddress|proposals|espProposals|localSubnets|remoteSubnets|virtualPool|dpdDelaySeconds|startAction|auth\/localType|auth\/remoteType|auth\/localId|auth\/remoteId|auth\/pskRef|auth\/localCertId|auth\/caId|auth\/eapUsers|auth)(?:\/|$)/;
// An EAP user's refusal goes to its row's input, as the form's own checks do (passwordRef to the password).
const eapRowPattern = /^\/?auth\/eapUsers\/(\d+)\/(username|password)/;
const connField = (path: string) => {
  const row = eapRowPattern.exec(path);
  return row ? `auth/eapUsers/${row[1]}/${row[2]}` : connFieldPattern.exec(path)?.[1] ?? '';
};

// strongSwan's address that matches any peer, typed as is in any language.
const anyAddress = '%any';

const modeColors: Record<IPsecMode, string> = {
  'route-based': 'blue',
  'policy-based': 'violet',
  'road-warrior': 'teal',
};

const startActions: IPsecStartAction[] = ['trap', 'start', 'none'];

function parseList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function nextIfname(connections: Array<SavedObject<IPsecConnection>>): string {
  const used = new Set(connections.map((item) => item.value.ifname).filter(Boolean));
  for (let i = 0; i <= 99; i++) {
    const candidate = `ipsec${i}`;
    if (!used.has(candidate)) return candidate;
  }
  return 'ipsec0';
}

function nextXfrmIfId(connections: Array<SavedObject<IPsecConnection>>): number {
  const used = new Set(
    connections
      .map((item) => item.value.xfrmIfId)
      .filter((id): id is number => id !== undefined && id > 0),
  );
  for (let id = 1; id <= 65535; id++) {
    if (!used.has(id)) return id;
  }
  return 1;
}

function newSecretName(prefix: string): string {
  const random = new Uint8Array(6);
  globalThis.crypto.getRandomValues(random);
  const suffix = Array.from(random, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${suffix}`;
}

function buildSecretWrite(
  typed: string,
  existing: SecretView | undefined,
  prefix: string,
): SecretWrite | Record<string, never> {
  if (typed !== '') {
    return {
      secret: existing?.secret || newSecretName(prefix),
      set: typed,
      expectedVersion: existing?.version || '0',
    };
  }
  return {};
}

function saStateColor(state: string): string {
  const upper = state.toUpperCase();
  if (upper === 'ESTABLISHED' || upper === 'INSTALLED') return 'green';
  if (upper === 'CONNECTING' || upper === 'REKEYING' || upper === 'INSTALLING') return 'blue';
  if (upper === 'DELETING' || upper === 'DESTROYING') return 'orange';
  return 'gray';
}

function hasUnresolvedSecrets(conn: IPsecConnection, certsById: Map<string, PKICertificate>): boolean {
  if (conn.auth.pskRef?.unresolved) return true;
  if (conn.auth.localCertId && certsById.get(conn.auth.localCertId)?.keyRef?.unresolved) return true;
  return (conn.auth.eapUsers ?? []).some((u) => u.passwordRef?.unresolved);
}

function formatDurationSec(seconds: number | undefined): string {
  if (seconds === undefined || seconds < 0) return '—';
  if (seconds < 60) return t('ipsec.card.seconds', { seconds: Math.round(seconds) });
  return duration(seconds);
}

function IPsecSATable({ ikeSAs }: { ikeSAs: IPsecIkeSAStatus[] }) {
  if (ikeSAs.length === 0) {
    return (
      <Text size="xs" c="dimmed">
        {t('ipsec.sa.none')}
      </Text>
    );
  }

  return (
    <ScrollArea>
      <Table className="data-table" striped highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{t('ipsec.sa.ike')}</Table.Th>
            <Table.Th>{t('ipsec.sa.endpoints')}</Table.Th>
            <Table.Th>{t('ipsec.sa.established')}</Table.Th>
            <Table.Th>{t('ipsec.sa.children')}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {ikeSAs.map((ike) => {
            const children = ike.childSAs ?? [];
            return (
              <Table.Tr key={ike.uniqueId}>
                <Table.Td data-label={t('ipsec.sa.ike')}>
                  <Group gap="xs" wrap="nowrap">
                    <Text size="xs" ff="monospace">#{ike.uniqueId}</Text>
                    <Badge size="xs" color={saStateColor(ike.state)} variant="light">
                      {ike.state}
                    </Badge>
                  </Group>
                </Table.Td>
                <Table.Td data-label={t('ipsec.sa.endpoints')}>
                  <Text size="xs" ff="monospace">
                    {ike.localHost || '—'} ↔ {ike.remoteHost || '—'}
                  </Text>
                </Table.Td>
                <Table.Td data-label={t('ipsec.sa.established')}>
                  <Text size="xs" className="tabular">
                    {formatDurationSec(ike.establishedSec)}
                  </Text>
                </Table.Td>
                <Table.Td data-label={t('ipsec.sa.children')}>
                  {children.length === 0 ? (
                    <Text size="xs" c="dimmed">{t('ipsec.sa.noChildren')}</Text>
                  ) : (
                    <Stack gap={4}>
                      {children.map((child, idx) => (
                        <Group key={`${child.name}-${idx}`} gap="xs" wrap="wrap">
                          <Text size="xs" fw={600}>{child.name}</Text>
                          <Badge size="xs" color={saStateColor(child.state)} variant="light">
                            {child.state}
                          </Badge>
                          <Text size="xs" ff="monospace" c="dimmed">
                            {(child.localTs ?? []).join(', ') || '—'} ↔ {(child.remoteTs ?? []).join(', ') || '—'}
                          </Text>
                          <Text size="xs" className="tabular">
                            {t('ipsec.sa.traffic', { rx: bytes(child.bytesIn), tx: bytes(child.bytesOut) })}
                          </Text>
                          {child.rekeySec !== undefined && (
                            <Text size="xs" c="dimmed" className="tabular">
                              {t('ipsec.sa.rekey', { time: formatDurationSec(child.rekeySec) })}
                            </Text>
                          )}
                        </Group>
                      ))}
                    </Stack>
                  )}
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>
    </ScrollArea>
  );
}

export function IPsecScreen({ api, session, onSaved, onSessionLost }: IPsecScreenProps) {
  const canReadConfig = session.capabilities.includes('configuration.read');
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('vpn.read');
  const canControl = session.capabilities.includes('vpn.control');
  const canManageCertificates = session.capabilities.includes('certificates.manage');

  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [editor, setEditor] = useState<SavedObject<IPsecConnection> | 'new' | undefined>(undefined);
  const [deleteTarget, setDeleteTarget] = useState<SavedObject<IPsecConnection> | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [deleteStale, setDeleteStale] = useState(false);

  const loadConfig = useCallback(async (): Promise<LoadedIPsecConfig | undefined> => {
    if (!canReadConfig) return undefined;
    const [ipsecRes, zonesRes, segmentsRes, casRes, certsRes] = await Promise.all([
      api.ipsecConnections(),
      api.zones(),
      api.segments(),
      api.pkiCAs(),
      api.pkiCertificates(),
    ]);
    return {
      connections: ipsecRes.items,
      zones: zonesRes.items.map((item) => item.value),
      segments: segmentsRes.items.map((item) => item.value),
      cas: casRes.items.map((item) => item.value),
      certificates: certsRes.items.map((item) => item.value),
    };
  }, [api, canReadConfig]);

  const loadStatus = useCallback(async () => {
    if (!canReadStatus) return undefined;
    return api.ipsecStatus();
  }, [api, canReadStatus]);

  const configResource = useResource(loadConfig, onSessionLost);
  const statusResource = useResource(loadStatus, onSessionLost);
  useVisiblePoll(statusResource.refresh, STATUS_POLL_MS, canReadStatus);

  const statusById = useMemo(() => {
    const map = new Map<string, IPsecStatusItem>();
    for (const item of statusResource.data?.items ?? []) {
      map.set(item.id, item);
    }
    return map;
  }, [statusResource.data]);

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

  async function runControl(connId: string, connName: string, action: 'initiate' | 'terminate') {
    if (actionBusy !== null) return;
    setActionBusy(`${action}:${connId}`);
    setActionError('');
    try {
      if (action === 'initiate') {
        await api.initiateIpsec(connId);
        setNotice(t('ipsec.notice.initiated', { name: connName }));
      } else {
        await api.terminateIpsec(connId);
        setNotice(t('ipsec.notice.terminated', { name: connName }));
      }
      if (canReadStatus) void statusResource.reload();
    } catch (error) {
      reportError(error, onSessionLost, setActionError);
    } finally {
      setActionBusy(null);
    }
  }

  async function confirmDelete() {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError('');
    try {
      await api.deleteIpsecConnection(deleteTarget.value.id, deleteTarget.version);
      const deletedName = deleteTarget.value.name;
      setDeleteTarget(null);
      setDeleteStale(false);
      handleSaved(t('ipsec.notice.deleted', { name: deletedName }));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        setDeleteStale(true);
        void configResource.reload();
      }
      setDeleteError(saveFailure(error, new Map(), t('ipsec.what.connection')));
    } finally {
      setDeleting(false);
    }
  }

  const loadedConnections = configResource.data?.connections ?? [];
  const loadedZones = configResource.data?.zones ?? [];
  const loadedSegments = configResource.data?.segments ?? [];
  const loadedCAs = configResource.data?.cas ?? [];
  const loadedCerts = configResource.data?.certificates ?? [];

  const serviceActive = statusResource.data?.serviceActive ?? false;

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Group gap="xs" align="center">
            <Title order={2}>{t('page.vpn.ipsec')}</Title>
            {canReadStatus && (
              statusResource.data === undefined ? (
                statusResource.loading ? (
                  <Badge size="sm" variant="light" color="gray">{t('common.loading')}</Badge>
                ) : (
                  <Badge size="sm" variant="light" color="orange">{t('ipsec.status.unavailable')}</Badge>
                )
              ) : (
                <>
                  <Badge size="sm" variant="light" color={serviceActive ? 'green' : 'gray'}>
                    {serviceActive ? t('ipsec.service.active') : t('ipsec.service.stopped')}
                  </Badge>
                  {statusResource.error && (
                    <Badge size="sm" variant="light" color="orange">{t('ipsec.status.stale')}</Badge>
                  )}
                </>
              )
            )}
          </Group>
          <Text size="sm" c="dimmed">
            {t('ipsec.description')}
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
            <Button size="sm" disabled={configResource.data === undefined || configResource.loading} onClick={() => setEditor('new')}>
              {t('ipsec.add')}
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
        <Alert color="red" role="alert" title={t('ipsec.control.failed')} withCloseButton onClose={() => setActionError('')}>
          {actionError}
        </Alert>
      )}

      {canReadStatus && statusResource.error && (
        <Alert color="orange" role="alert" title={t('ipsec.status.liveUnavailable')}>
          {statusResource.error}
        </Alert>
      )}

      {canReadConfig ? (
        <Loaded resource={configResource} what={t('ipsec.what.connections')}>
          {(loaded) => {
            if (!loaded) return null;
            const { connections, zones, segments, cas, certificates } = loaded;
            const zonesById = new Map(zones.map((z) => [z.id, z.name]));
            const segmentsById = new Map(segments.map((s) => [s.id, s.name]));
            const casById = new Map(cas.map((c) => [c.id, c.name]));
            const certsById = new Map(certificates.map((c) => [c.id, c]));
            const sorted = [...connections].sort((a, b) =>
              a.value.name.localeCompare(b.value.name, undefined, { sensitivity: 'base' })
              || a.value.id.localeCompare(b.value.id));

            if (sorted.length === 0) {
              return (
                <Alert role="status" title={t('ipsec.empty.title')}>
                  {canWrite
                    ? t('ipsec.empty.canWrite')
                    : t('ipsec.empty.readOnly')}
                </Alert>
              );
            }

            return (
              <Stack gap="md">
                {sorted.map((saved) => {
                  const conn = saved.value;
                  const live = statusById.get(conn.id);
                  const ikeSAs = live?.ikeSAs ?? [];
                  const establishedCount = ikeSAs.filter((sa) => sa.state.toUpperCase() === 'ESTABLISHED').length;
                  const applied = live !== undefined && live.applied !== false;
                  const unresolved = hasUnresolvedSecrets(conn, certsById);
                  const canControlConn = canControl && conn.enabled && (!canReadStatus || (serviceActive && applied));
                  const localAuthDesc = conn.auth.localType === 'cert'
                    ? t('ipsec.auth.cert', { name: conn.auth.localCertId ? (certsById.get(conn.auth.localCertId)?.name ?? conn.auth.localCertId) : t('ipsec.auth.unset') })
                    : 'PSK';
                  const remoteAuthDesc = conn.auth.remoteType === 'cert'
                    ? t('ipsec.auth.certCa', { name: conn.auth.caId ? (casById.get(conn.auth.caId) ?? conn.auth.caId) : t('ipsec.auth.unset') })
                    : conn.auth.remoteType === 'eap-mschapv2'
                      ? t('ipsec.auth.eapUsers', { count: (conn.auth.eapUsers ?? []).length })
                      : 'PSK';
                  const localSegName = conn.localSegment ? (segmentsById.get(conn.localSegment) ?? conn.localSegment) : '';
                  const localEndpoint = localSegName && conn.localAddress
                    ? `${localSegName} (${conn.localAddress})`
                    : localSegName || conn.localAddress || t('ipsec.card.any');

                  return (
                    <Card key={conn.id} withBorder padding="md">
                      <Stack gap="sm">
                        <Group justify="space-between" align="flex-start" wrap="wrap">
                          <Stack gap={4}>
                            <Group gap="xs" wrap="wrap">
                              <Text fw={600} size="md">{conn.name}</Text>
                              <Badge size="xs" color={modeColors[conn.mode]} variant="light">
                                {t(`ipsec.mode.${conn.mode}`)}
                              </Badge>
                              <Badge size="xs" color={conn.enabled ? 'green' : 'gray'} variant="light">
                                {conn.enabled ? t('common.enabled') : t('common.disabled')}
                              </Badge>
                              {conn.ifname && (
                                <Badge size="xs" variant="outline" ff="monospace">
                                  {conn.ifname}{conn.xfrmIfId !== undefined ? ` ${t('ipsec.card.xfrmId', { id: conn.xfrmIfId })}` : ''}
                                </Badge>
                              )}
                              {canReadStatus && conn.enabled && (
                                statusResource.data === undefined ? (
                                  <Badge size="xs" color={statusResource.loading ? 'gray' : 'orange'} variant="light">
                                    {statusResource.loading ? t('common.loading') : t('ipsec.status.unavailable')}
                                  </Badge>
                                ) : !serviceActive ? (
                                  <Badge size="xs" color="gray" variant="light">{t('ipsec.status.serviceStopped')}</Badge>
                                ) : !applied ? (
                                  <Badge size="xs" color="yellow" variant="light">{t('ipsec.status.notApplied')}</Badge>
                                ) : establishedCount > 0 ? (
                                  <Badge size="xs" color="green" variant="light">
                                    {t('ipsec.status.established', { count: establishedCount })}
                                  </Badge>
                                ) : (
                                  <Badge size="xs" color="gray" variant="light">{t('ipsec.status.idle')}</Badge>
                                )
                              )}
                              {unresolved && (
                                <Badge size="xs" color="orange" variant="light">
                                  {t('ipsec.status.unresolvedSecret')}
                                </Badge>
                              )}
                            </Group>
                            {conn.description && (
                              <Text size="xs" c="dimmed">{conn.description}</Text>
                            )}
                          </Stack>

                          <Group gap="xs" wrap="wrap">
                            {canControl && conn.mode !== 'road-warrior' && (
                              <Button
                                size="compact-xs"
                                variant="default"
                                disabled={!canControlConn || actionBusy !== null}
                                loading={actionBusy === `initiate:${conn.id}`}
                                aria-label={t('ipsec.action.initiateNamed', { name: conn.name })}
                                onClick={() => void runControl(conn.id, conn.name, 'initiate')}
                              >
                                {t('ipsec.action.initiate')}
                              </Button>
                            )}
                            {canControl && (
                              <Button
                                size="compact-xs"
                                variant="default"
                                disabled={!canControlConn || actionBusy !== null}
                                loading={actionBusy === `terminate:${conn.id}`}
                                aria-label={t('ipsec.action.terminateNamed', { name: conn.name })}
                                onClick={() => void runControl(conn.id, conn.name, 'terminate')}
                              >
                                {t('ipsec.action.terminate')}
                              </Button>
                            )}
                            {canWrite && (
                              <>
                                <Button
                                  size="compact-xs"
                                  variant="default"
                                  aria-label={t('ipsec.action.editNamed', { name: conn.name })}
                                  onClick={() => setEditor(saved)}
                                >
                                  {t('common.edit')}
                                </Button>
                                <Button
                                  size="compact-xs"
                                  variant="subtle"
                                  color="red"
                                  aria-label={t('ipsec.action.deleteNamed', { name: conn.name })}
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
                            {t('ipsec.card.zone')} <Text span c="var(--mantine-color-text)">{conn.zone ? (zonesById.get(conn.zone) ?? conn.zone) : t('common.none')}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.local')} <Text span ff="monospace" c="var(--mantine-color-text)">{localEndpoint}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.remote')} <Text span ff="monospace" c="var(--mantine-color-text)">{conn.remoteAddress || anyAddress}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.auth')} <Text span c="var(--mantine-color-text)">{localAuthDesc} / {remoteAuthDesc}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.start')} <Text span c="var(--mantine-color-text)">{t(`ipsec.startAction.${conn.startAction ?? 'trap'}`)}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.dpd')} <Text span c="var(--mantine-color-text)">{t('ipsec.card.seconds', { seconds: conn.dpdDelaySeconds ?? 30 })}</Text>
                          </Text>
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.natT')} <Text span c="var(--mantine-color-text)">{(conn.natTraversal ?? true) ? t('common.state.on') : t('common.state.off')}</Text>
                          </Text>
                        </Group>

                        {(conn.mode === 'route-based' || conn.mode === 'road-warrior') && (conn.tunnelAddresses ?? []).length > 0 && (
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.tunnelAddresses')} <Text span ff="monospace" c="var(--mantine-color-text)">{(conn.tunnelAddresses ?? []).join(', ')}</Text>
                          </Text>
                        )}
                        {(conn.mode === 'policy-based' || ((conn.localSubnets ?? []).length > 0 || (conn.remoteSubnets ?? []).length > 0)) && (
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.subnets')} <Text span ff="monospace" c="var(--mantine-color-text)">
                              {(conn.localSubnets ?? []).join(', ') || '0.0.0.0/0, ::/0'} ↔ {conn.mode === 'road-warrior' ? t('ipsec.card.dynamic') : ((conn.remoteSubnets ?? []).join(', ') || '0.0.0.0/0, ::/0')}
                            </Text>
                          </Text>
                        )}
                        {conn.mode === 'road-warrior' && (
                          <Text size="xs" c="dimmed">
                            {t('ipsec.card.virtualPool')} <Text span ff="monospace" c="var(--mantine-color-text)">{(conn.virtualPool ?? []).join(', ') || '—'}</Text>
                          </Text>
                        )}

                        {canReadStatus && statusResource.data !== undefined && (
                          <IPsecSATable ikeSAs={ikeSAs} />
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
        <Loaded resource={statusResource} what={t('ipsec.what.status')}>
          {(status) => {
            if (!status) return null;
            if (status.items.length === 0) {
              return (
                <Alert role="status" title={t('ipsec.status.emptyTitle')}>
                  {status.serviceActive
                    ? t('ipsec.status.emptyActive')
                    : t('ipsec.status.emptyStopped')}
                </Alert>
              );
            }
            return (
              <Stack gap="md">
                {status.items.map((item) => {
                  const ikeSAs = item.ikeSAs ?? [];
                  const establishedCount = ikeSAs.filter((sa) => sa.state.toUpperCase() === 'ESTABLISHED').length;
                  return (
                    <Card key={item.id} withBorder padding="md">
                      <Stack gap="sm">
                        <Group justify="space-between" align="center" wrap="wrap">
                          <Group gap="xs">
                            <Text fw={600} size="md">{item.name || item.id}</Text>
                            {item.mode && (
                              <Badge size="xs" color={modeColors[item.mode]} variant="light">
                                {t(`ipsec.mode.${item.mode}`)}
                              </Badge>
                            )}
                            {item.applied === false ? (
                              <Badge size="xs" color="yellow" variant="light">{t('ipsec.status.notApplied')}</Badge>
                            ) : establishedCount > 0 ? (
                              <Badge size="xs" color="green" variant="light">
                                {t('ipsec.status.established', { count: establishedCount })}
                              </Badge>
                            ) : (
                              <Badge size="xs" color="gray" variant="light">{t('ipsec.status.idle')}</Badge>
                            )}
                          </Group>
                          {canControl && (
                            <Group gap="xs">
                              {item.mode !== 'road-warrior' && (
                                <Button
                                  size="compact-xs"
                                  variant="default"
                                  disabled={!status.serviceActive || item.applied === false || actionBusy !== null}
                                  loading={actionBusy === `initiate:${item.id}`}
                                  aria-label={t('ipsec.action.initiateNamed', { name: item.name || item.id })}
                                  onClick={() => void runControl(item.id, item.name || item.id, 'initiate')}
                                >
                                  {t('ipsec.action.initiate')}
                                </Button>
                              )}
                              <Button
                                size="compact-xs"
                                variant="default"
                                disabled={!status.serviceActive || item.applied === false || actionBusy !== null}
                                loading={actionBusy === `terminate:${item.id}`}
                                aria-label={t('ipsec.action.terminateNamed', { name: item.name || item.id })}
                                onClick={() => void runControl(item.id, item.name || item.id, 'terminate')}
                              >
                                {t('ipsec.action.terminate')}
                              </Button>
                            </Group>
                          )}
                        </Group>
                        <IPsecSATable ikeSAs={ikeSAs} />
                      </Stack>
                    </Card>
                  );
                })}
              </Stack>
            );
          }}
        </Loaded>
      ) : (
        <Alert color="orange" role="alert" title={t('ipsec.restricted.title')}>
          {t('ipsec.restricted.text')}
        </Alert>
      )}

      {editor !== undefined && (
        <IPsecEditor
          api={api}
          existing={editor === 'new' ? undefined : editor}
          allConnections={loadedConnections}
          zones={loadedZones}
          segments={loadedSegments}
          cas={loadedCAs}
          certificates={loadedCerts}
          canManageCertificates={canManageCertificates}
          onClose={() => setEditor(undefined)}
          onSaved={(saved) => {
            setEditor(undefined);
            handleSaved(t('ipsec.notice.saved', { name: saved.value.name }));
          }}
          onConflict={() => void configResource.reload()}
          onSessionLost={onSessionLost}
        />
      )}

      <Modal
        opened={deleteTarget !== null}
        onClose={() => { if (!deleting) { setDeleteTarget(null); setDeleteStale(false); } }}
        title={t('ipsec.delete.title')}
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: deleting }}
      >
        <Stack>
          {deleteError && <Alert color="red" role="alert" title={t('ipsec.delete.failed')}>{deleteError}</Alert>}
          <Text size="sm">
            {t('ipsec.delete.confirm')}<strong>{deleteTarget?.value.name}</strong>{t('ipsec.delete.confirmEnd')}
            {deleteTarget?.value.ifname ? ` ${t('ipsec.delete.interface', { ifname: deleteTarget.value.ifname })}` : ''}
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

interface EapUserDraft {
  key: string;
  username: string;
  password: string;
  existing?: IPsecEapUser;
}

interface IPsecEditorProps {
  api: ApiClient;
  existing?: SavedObject<IPsecConnection>;
  allConnections: Array<SavedObject<IPsecConnection>>;
  zones: Zone[];
  segments: Segment[];
  cas: PKICA[];
  certificates: PKICertificate[];
  canManageCertificates: boolean;
  onClose(): void;
  onSaved(saved: SavedObject<IPsecConnection>): void;
  onConflict(): void;
  onSessionLost(): void;
}

function IPsecEditor({
  api,
  existing,
  allConnections,
  zones,
  segments,
  cas,
  certificates,
  canManageCertificates,
  onClose,
  onSaved,
  onConflict,
  onSessionLost,
}: IPsecEditorProps) {
  const initial = existing?.value;
  const sortedZones = [...zones].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const sortedSegments = [...segments].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const sortedCAs = [...cas].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const sortedCerts = [...certificates].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));

  const [name, setName] = useState(initial?.name ?? '');
  const [description, setDescription] = useState(initial?.description ?? '');
  const [mode, setMode] = useState<IPsecMode>(initial?.mode ?? 'route-based');
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  const [ifname, setIfname] = useState(initial?.ifname ?? nextIfname(allConnections));
  const [xfrmIfId, setXfrmIfId] = useState<number | string>(initial?.xfrmIfId ?? nextXfrmIfId(allConnections));
  const [zone, setZone] = useState(initial?.zone ?? sortedZones[0]?.id ?? '');
  const [tunnelAddresses, setTunnelAddresses] = useState((initial?.tunnelAddresses ?? []).join('\n'));
  const [localSegment, setLocalSegment] = useState(initial?.localSegment ?? '');
  const [localAddress, setLocalAddress] = useState(initial?.localAddress ?? '');
  const [remoteAddress, setRemoteAddress] = useState(initial?.remoteAddress ?? '');
  const [localSubnets, setLocalSubnets] = useState((initial?.localSubnets ?? []).join('\n'));
  const [remoteSubnets, setRemoteSubnets] = useState((initial?.remoteSubnets ?? []).join('\n'));
  const [virtualPool, setVirtualPool] = useState((initial?.virtualPool ?? []).join('\n'));

  const [localType, setLocalType] = useState<IPsecLocalAuthType>(initial?.auth.localType ?? 'psk');
  const [remoteType, setRemoteType] = useState<IPsecRemoteAuthType>(initial?.auth.remoteType ?? 'psk');
  const [localId, setLocalId] = useState(initial?.auth.localId ?? '');
  const [remoteId, setRemoteId] = useState(initial?.auth.remoteId ?? '');
  const [psk, setPsk] = useState('');
  const [localCertId, setLocalCertId] = useState(initial?.auth.localCertId ?? sortedCerts[0]?.id ?? '');
  const [caId, setCaId] = useState(initial?.auth.caId ?? sortedCAs[0]?.id ?? '');
  const [eapUsers, setEapUsers] = useState<EapUserDraft[]>(() =>
    (initial?.auth.eapUsers ?? []).map((u, idx) => ({
      key: `existing-${idx}`,
      username: u.username,
      password: '',
      existing: u,
    })),
  );

  const [proposals, setProposals] = useState((initial?.proposals ?? []).join('\n'));
  const [espProposals, setEspProposals] = useState((initial?.espProposals ?? []).join('\n'));
  const [dpdDelaySeconds, setDpdDelaySeconds] = useState<number | string>(initial?.dpdDelaySeconds ?? 30);
  const [startAction, setStartAction] = useState<IPsecStartAction>(initial?.startAction ?? 'trap');
  const [natTraversal, setNatTraversal] = useState(initial?.natTraversal ?? true);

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
  const nextUserKey = useRef(1);

  const usesXfrm = mode === 'route-based' || mode === 'road-warrior';
  const usesPsk = localType === 'psk' || remoteType === 'psk';

  const zoneData = sortedZones.map((z) => ({ value: z.id, label: z.name }));
  if (zone && !zoneData.some((z) => z.value === zone)) {
    zoneData.unshift({ value: zone, label: t('ipsec.form.missingZone', { id: zone }) });
  }
  const segmentData = [
    { value: '', label: t('ipsec.form.segmentNone') },
    ...sortedSegments.map((s) => ({ value: s.id, label: s.name })),
  ];
  if (localSegment && !segmentData.some((s) => s.value === localSegment)) {
    segmentData.push({ value: localSegment, label: t('ipsec.form.missingSegment', { id: localSegment }) });
  }

  function handleModeChange(nextMode: IPsecMode) {
    setMode(nextMode);
    if (nextMode === 'road-warrior') {
      if (!remoteAddress.trim()) setRemoteAddress(anyAddress);
      setStartAction('none');
    } else {
      if (remoteAddress.trim() === anyAddress) setRemoteAddress('');
      if (startAction === 'none') setStartAction('trap');
      if (remoteType === 'eap-mschapv2') setRemoteType('psk');
    }
    if (nextMode !== 'policy-based') {
      if (!ifname.trim()) setIfname(nextIfname(allConnections));
      if (xfrmIfId === '') setXfrmIfId(nextXfrmIfId(allConnections));
    }
  }

  function addEapUser() {
    nextUserKey.current += 1;
    setEapUsers((prev) => [...prev, { key: `new-${nextUserKey.current}`, username: '', password: '' }]);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current || stale) return;

    const nextErrors = new Map<string, string>();
    const trimmedName = name.trim();
    const trimmedIfname = ifname.trim();
    const trimmedLocalId = localId.trim();
    const parsedXfrmId = xfrmIfId === '' ? NaN : Number(xfrmIfId);
    const parsedDpd = dpdDelaySeconds === '' ? 30 : Number(dpdDelaySeconds);

    if (!trimmedName) nextErrors.set('name', t('ipsec.error.name'));
    if (enabled && !zone) nextErrors.set('zone', t('ipsec.error.zone'));
    if (usesXfrm) {
      if (!ipsecIfnamePattern.test(trimmedIfname)) {
        nextErrors.set('ifname', t('ipsec.error.ifname'));
      }
      if (!Number.isInteger(parsedXfrmId) || parsedXfrmId < 1 || parsedXfrmId > 65535) {
        nextErrors.set('xfrmIfId', t('ipsec.error.xfrmIfId'));
      }
    }
    if (mode !== 'road-warrior' && !remoteAddress.trim()) {
      nextErrors.set('remoteAddress', t('ipsec.error.remoteAddress'));
    }
    if (mode === 'policy-based') {
      if (parseList(localSubnets).length === 0) {
        nextErrors.set('localSubnets', t('ipsec.error.localSubnets'));
      }
      if (parseList(remoteSubnets).length === 0) {
        nextErrors.set('remoteSubnets', t('ipsec.error.remoteSubnets'));
      }
    }
    if (mode === 'road-warrior' && parseList(virtualPool).length === 0) {
      nextErrors.set('virtualPool', t('ipsec.error.virtualPool'));
    }
    if (!trimmedLocalId) nextErrors.set('auth/localId', t('ipsec.error.localId'));
    const canKeepExistingPsk = Boolean(initial?.auth.pskRef?.isSet || (!enabled && initial?.auth.pskRef?.unresolved));
    if (usesPsk && psk === '' && !canKeepExistingPsk) {
      nextErrors.set('auth/pskRef', t('ipsec.error.psk'));
    }
    if (localType === 'cert' && !localCertId) {
      nextErrors.set('auth/localCertId', t('ipsec.error.localCert'));
    }
    if (remoteType === 'cert' && !caId) {
      nextErrors.set('auth/caId', t('ipsec.error.ca'));
    }
    if (remoteType === 'eap-mschapv2') {
      if (eapUsers.length === 0) {
        nextErrors.set('auth/eapUsers', t('ipsec.error.eapUsers'));
      } else {
        const seenUsers = new Set<string>();
        for (const [idx, u] of eapUsers.entries()) {
          const uname = u.username.trim();
          if (!uname) {
            nextErrors.set(`auth/eapUsers/${idx}/username`, t('ipsec.error.eapUsername'));
            break;
          }
          if (seenUsers.has(uname)) {
            nextErrors.set(`auth/eapUsers/${idx}/username`, t('ipsec.error.eapDuplicate', { name: uname }));
            break;
          }
          seenUsers.add(uname);
          const canKeepExisting =
            u.existing?.username === uname
            && Boolean(u.existing.passwordRef?.isSet || (!enabled && u.existing.passwordRef?.unresolved));
          if (u.password === '' && !canKeepExisting) {
            nextErrors.set(`auth/eapUsers/${idx}/password`, t('ipsec.error.eapPassword', { name: uname }));
            break;
          }
        }
      }
    }
    if (!Number.isInteger(parsedDpd) || parsedDpd < 0 || parsedDpd > 3600) {
      nextErrors.set('dpdDelaySeconds', t('ipsec.error.dpd'));
    }

    if (nextErrors.size > 0) {
      setFailure('');
      setErrors(nextErrors);
      setErrorFocusTick((n) => n + 1);
      return;
    }

    const parsedTunnelAddrs = parseList(tunnelAddresses);
    const parsedLocalSubnets = parseList(localSubnets);
    const parsedRemoteSubnets = parseList(remoteSubnets);
    const parsedVirtualPool = parseList(virtualPool);
    const parsedProposals = parseList(proposals);
    const parsedEspProposals = parseList(espProposals);

    const eapPayload: IPsecEapUserWrite[] = eapUsers.map((u) => {
      const uname = u.username.trim();
      const keptRef = u.existing?.username === uname ? u.existing.passwordRef : undefined;
      return {
        username: uname,
        passwordRef: buildSecretWrite(u.password, keptRef, 'ipsec_eap'),
      };
    });

    const payload: IPsecConnectionWrite = {
      name: trimmedName,
      ...(description.trim() ? { description: description.trim() } : {}),
      enabled,
      mode,
      ...(usesXfrm ? { ifname: trimmedIfname, xfrmIfId: parsedXfrmId } : {}),
      ...(zone ? { zone } : {}),
      ...(usesXfrm && parsedTunnelAddrs.length > 0 ? { tunnelAddresses: parsedTunnelAddrs } : {}),
      ...(localSegment ? { localSegment } : {}),
      ...(localAddress.trim() ? { localAddress: localAddress.trim() } : {}),
      remoteAddress: mode === 'road-warrior' ? (remoteAddress.trim() || anyAddress) : remoteAddress.trim(),
      ikeVersion: 2,
      ...(parsedProposals.length > 0 ? { proposals: parsedProposals } : {}),
      ...(parsedEspProposals.length > 0 ? { espProposals: parsedEspProposals } : {}),
      auth: {
        localType,
        remoteType,
        localId: trimmedLocalId,
        ...(remoteId.trim() ? { remoteId: remoteId.trim() } : {}),
        ...(usesPsk ? { pskRef: buildSecretWrite(psk, initial?.auth.pskRef, 'ipsec_psk') } : {}),
        ...(localType === 'cert' && localCertId ? { localCertId } : {}),
        ...(remoteType === 'cert' && caId ? { caId } : {}),
        ...(remoteType === 'eap-mschapv2' ? { eapUsers: eapPayload } : {}),
      },
      ...(mode === 'policy-based' || parsedLocalSubnets.length > 0 ? { localSubnets: parsedLocalSubnets } : {}),
      ...(mode === 'policy-based' || (mode === 'route-based' && parsedRemoteSubnets.length > 0)
        ? { remoteSubnets: parsedRemoteSubnets }
        : {}),
      ...(mode === 'road-warrior' ? { virtualPool: parsedVirtualPool } : {}),
      dpdDelaySeconds: parsedDpd,
      startAction: mode === 'road-warrior' ? 'none' : startAction,
      natTraversal,
    };

    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const saved = await api.saveIpsecConnection(payload, existing);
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
      const fields = fieldErrors(error, connField);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('ipsec.what.connection')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  const remoteAuthOptions = [
    { value: 'psk', label: t('ipsec.form.auth.psk') },
    { value: 'cert', label: t('ipsec.form.auth.certVerified') },
    ...(mode === 'road-warrior' || remoteType === 'eap-mschapv2'
      ? [{ value: 'eap-mschapv2', label: t('ipsec.form.auth.eap') }]
      : []),
  ];

  return (
    <Drawer
      opened
      onClose={() => { if (!busy) onClose(); }}
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      position="right"
      size="lg"
      title={existing ? t('ipsec.form.editTitle') : t('ipsec.form.addTitle')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert ref={failureRef} color="red" role="alert" title={t('ipsec.form.failed')}>{failure}</Alert>}
          <Fieldset variant="unstyled" disabled={busy || stale}>
            <Stack>
              <TextInput
                data-autofocus
                label={t('ipsec.form.name')}
                placeholder={t('ipsec.form.namePlaceholder')}
                required
                value={name}
                error={errors.get('name')}
                onChange={(e) => setName(e.currentTarget.value)}
              />
              <Textarea
                label={t('ipsec.form.description')}
                placeholder={t('ipsec.form.descriptionPlaceholder')}
                autosize
                minRows={1}
                maxRows={3}
                value={description}
                error={errors.get('description')}
                onChange={(e) => setDescription(e.currentTarget.value)}
              />

              <Group grow align="flex-start">
                <Select
                  label={t('ipsec.form.mode')}
                  required
                  allowDeselect={false}
                  data={[
                    { value: 'route-based', label: t('ipsec.form.mode.route-based') },
                    { value: 'policy-based', label: t('ipsec.form.mode.policy-based') },
                    { value: 'road-warrior', label: t('ipsec.form.mode.road-warrior') },
                  ]}
                  value={mode}
                  error={errors.get('mode')}
                  onChange={(val) => {
                    if (val === 'route-based' || val === 'policy-based' || val === 'road-warrior') {
                      handleModeChange(val);
                    }
                  }}
                />
                <Select
                  label={t('ipsec.form.zone')}
                  required={enabled}
                  searchable
                  clearable={!enabled}
                  data={zoneData}
                  value={zone || null}
                  error={errors.get('zone')}
                  onChange={(val) => setZone(val ?? '')}
                />
              </Group>

              {usesXfrm && (
                <Group grow align="flex-start">
                  <TextInput
                    label={t('ipsec.form.ifname')}
                    description={t('ipsec.form.ifnameHelp')}
                    placeholder={t('ipsec.form.ifnamePlaceholder')}
                    classNames={{ input: 'mono-input' }}
                    required
                    value={ifname}
                    error={errors.get('ifname')}
                    onChange={(e) => setIfname(e.currentTarget.value)}
                  />
                  <NumberInput
                    label={t('ipsec.form.xfrmIfId')}
                    description={t('ipsec.form.xfrmIfIdHelp')}
                    allowDecimal={false}
                    min={1}
                    max={65535}
                    required
                    value={xfrmIfId}
                    error={errors.get('xfrmIfId')}
                    onChange={setXfrmIfId}
                  />
                </Group>
              )}

              <Group grow align="flex-start">
                <Select
                  label={t('ipsec.form.localSegment')}
                  searchable
                  allowDeselect={false}
                  data={segmentData}
                  value={localSegment}
                  error={errors.get('localSegment')}
                  onChange={(val) => setLocalSegment(val ?? '')}
                />
                <TextInput
                  label={t('ipsec.form.localAddress')}
                  placeholder={t('ipsec.form.localAddressPlaceholder')}
                  classNames={{ input: 'mono-input' }}
                  value={localAddress}
                  error={errors.get('localAddress')}
                  onChange={(e) => setLocalAddress(e.currentTarget.value)}
                />
              </Group>

              <TextInput
                label={mode === 'road-warrior' ? t('ipsec.form.remoteAddressResponder') : t('ipsec.form.remoteAddress')}
                description={mode === 'road-warrior' ? t('ipsec.form.remoteAddressResponderHelp', { any: anyAddress }) : t('ipsec.form.remoteAddressHelp')}
                placeholder={mode === 'road-warrior' ? anyAddress : t('ipsec.form.remoteAddressPlaceholder')}
                classNames={{ input: 'mono-input' }}
                required={mode !== 'road-warrior'}
                value={remoteAddress}
                error={errors.get('remoteAddress')}
                onChange={(e) => setRemoteAddress(e.currentTarget.value)}
              />

              {usesXfrm && (
                <Textarea
                  label={t('ipsec.form.tunnelAddresses')}
                  description={t('ipsec.form.tunnelAddressesHelp')}
                  placeholder={t('ipsec.form.tunnelAddressesPlaceholder')}
                  classNames={{ input: 'mono-input' }}
                  autosize
                  minRows={2}
                  maxRows={4}
                  value={tunnelAddresses}
                  error={errors.get('tunnelAddresses')}
                  onChange={(e) => setTunnelAddresses(e.currentTarget.value)}
                />
              )}

              {(mode === 'policy-based' || mode === 'route-based') && (
                <Group grow align="flex-start">
                  <Textarea
                    label={mode === 'policy-based' ? t('ipsec.form.localSubnets') : t('ipsec.form.localSelectors')}
                    description={mode === 'policy-based' ? t('ipsec.form.localSubnetsHelp') : t('ipsec.form.selectorsHelp')}
                    placeholder={t('ipsec.form.localSubnetsPlaceholder')}
                    classNames={{ input: 'mono-input' }}
                    required={mode === 'policy-based'}
                    autosize
                    minRows={2}
                    maxRows={4}
                    value={localSubnets}
                    error={errors.get('localSubnets')}
                    onChange={(e) => setLocalSubnets(e.currentTarget.value)}
                  />
                  <Textarea
                    label={mode === 'policy-based' ? t('ipsec.form.remoteSubnets') : t('ipsec.form.remoteSelectors')}
                    description={mode === 'policy-based' ? t('ipsec.form.remoteSubnetsHelp') : t('ipsec.form.selectorsHelp')}
                    placeholder={t('ipsec.form.remoteSubnetsPlaceholder')}
                    classNames={{ input: 'mono-input' }}
                    required={mode === 'policy-based'}
                    autosize
                    minRows={2}
                    maxRows={4}
                    value={remoteSubnets}
                    error={errors.get('remoteSubnets')}
                    onChange={(e) => setRemoteSubnets(e.currentTarget.value)}
                  />
                </Group>
              )}

              {mode === 'road-warrior' && (
                <Group grow align="flex-start">
                  <Textarea
                    label={t('ipsec.form.virtualPool')}
                    description={t('ipsec.form.virtualPoolHelp')}
                    placeholder={t('ipsec.form.virtualPoolPlaceholder')}
                    classNames={{ input: 'mono-input' }}
                    required
                    autosize
                    minRows={2}
                    maxRows={4}
                    value={virtualPool}
                    error={errors.get('virtualPool')}
                    onChange={(e) => setVirtualPool(e.currentTarget.value)}
                  />
                  <Textarea
                    label={t('ipsec.form.localSelectors')}
                    description={t('ipsec.form.rwLocalSubnetsHelp')}
                    placeholder={t('ipsec.form.localSubnetsPlaceholder')}
                    classNames={{ input: 'mono-input' }}
                    autosize
                    minRows={2}
                    maxRows={4}
                    value={localSubnets}
                    error={errors.get('localSubnets')}
                    onChange={(e) => setLocalSubnets(e.currentTarget.value)}
                  />
                </Group>
              )}

              <Group grow align="flex-start">
                <Select
                  label={t('ipsec.form.localAuth')}
                  required
                  allowDeselect={false}
                  data={[
                    { value: 'psk', label: t('ipsec.form.auth.psk') },
                    { value: 'cert', label: t('ipsec.form.auth.cert') },
                  ]}
                  value={localType}
                  error={errors.get('auth/localType')}
                  onChange={(val) => {
                    if (val === 'psk' || val === 'cert') setLocalType(val);
                  }}
                />
                <Select
                  label={t('ipsec.form.remoteAuth')}
                  required
                  allowDeselect={false}
                  data={remoteAuthOptions}
                  value={remoteType}
                  error={errors.get('auth/remoteType')}
                  onChange={(val) => {
                    if (val === 'psk' || val === 'cert' || val === 'eap-mschapv2') setRemoteType(val);
                  }}
                />
              </Group>

              <Group grow align="flex-start">
                <TextInput
                  label={t('ipsec.form.localId')}
                  placeholder={t('ipsec.form.localIdPlaceholder')}
                  classNames={{ input: 'mono-input' }}
                  required
                  value={localId}
                  error={errors.get('auth/localId')}
                  onChange={(e) => setLocalId(e.currentTarget.value)}
                />
                <TextInput
                  label={t('ipsec.form.remoteId')}
                  placeholder={t('ipsec.form.remoteIdPlaceholder')}
                  classNames={{ input: 'mono-input' }}
                  value={remoteId}
                  error={errors.get('auth/remoteId')}
                  onChange={(e) => setRemoteId(e.currentTarget.value)}
                />
              </Group>

              {usesPsk && (
                <PasswordInput
                  label={t('ipsec.form.psk')}
                  description={
                    initial?.auth.pskRef?.unresolved
                      ? t('ipsec.form.pskUnresolved')
                      : initial?.auth.pskRef?.isSet
                        ? t('ipsec.form.pskStored')
                        : t('ipsec.form.pskHelp')
                  }
                  placeholder={initial?.auth.pskRef?.isSet ? t('ipsec.form.pskKeep') : t('ipsec.form.pskPlaceholder')}
                  required={!initial?.auth.pskRef?.isSet}
                  value={psk}
                  error={errors.get('auth/pskRef')}
                  onChange={(e) => setPsk(e.currentTarget.value)}
                />
              )}

              {localType === 'cert' && (
                <CertificateSelect
                  label={t('ipsec.form.localCert')}
                  description={t('ipsec.form.localCertHelp')}
                  required
                  allowDeselect={false}
                  canManage={canManageCertificates}
                  certificates={sortedCerts}
                  value={localCertId}
                  error={errors.get('auth/localCertId')}
                  onChange={setLocalCertId}
                />
              )}

              {remoteType === 'cert' && (
                <CertificateSelect
                  label={t('ipsec.form.ca')}
                  description={t('ipsec.form.caHelp')}
                  required
                  allowDeselect={false}
                  needsKey={false}
                  manageLink={localType !== 'cert'}
                  canManage={canManageCertificates}
                  certificates={sortedCAs}
                  value={caId}
                  error={errors.get('auth/caId')}
                  onChange={setCaId}
                />
              )}

              {remoteType === 'eap-mschapv2' && (
                <Stack gap="xs">
                  <Group justify="space-between" align="center">
                    <Text size="sm" fw={500}>{t('ipsec.form.eap.users')}</Text>
                    <Button size="compact-xs" variant="light" onClick={addEapUser}>
                      {t('ipsec.form.eap.add')}
                    </Button>
                  </Group>
                  {errors.get('auth/eapUsers') && (
                    <Text size="xs" className="error-text" role="alert">{errors.get('auth/eapUsers')}</Text>
                  )}
                  {eapUsers.map((user, idx) => (
                    <Group key={user.key} className="field-row" align="flex-start" wrap="nowrap">
                      <TextInput
                        label={t('ipsec.form.eap.username')}
                        labelProps={idx > 0 ? { className: 'field-row-repeat-label' } : undefined}
                        aria-label={t('ipsec.form.eap.usernameN', { n: idx + 1 })}
                        placeholder={t('ipsec.form.eap.usernamePlaceholder')}
                        style={{ flex: 1 }}
                        value={user.username}
                        error={errors.get(`auth/eapUsers/${idx}/username`)}
                        onChange={(e) => {
                          const value = e.currentTarget.value;
                          setEapUsers((prev) => prev.map((row) => (row.key === user.key ? { ...row, username: value } : row)));
                        }}
                      />
                      <PasswordInput
                        label={t('ipsec.form.eap.password')}
                        labelProps={idx > 0 ? { className: 'field-row-repeat-label' } : undefined}
                        aria-label={t('ipsec.form.eap.passwordN', { n: idx + 1 })}
                        placeholder={
                          user.existing?.username === user.username.trim() && user.existing?.passwordRef?.isSet
                            ? t('ipsec.form.eap.passwordKeep')
                            : t('ipsec.form.eap.password')
                        }
                        style={{ flex: 1 }}
                        value={user.password}
                        error={errors.get(`auth/eapUsers/${idx}/password`)}
                        onChange={(e) => {
                          const value = e.currentTarget.value;
                          setEapUsers((prev) => prev.map((row) => (row.key === user.key ? { ...row, password: value } : row)));
                        }}
                        // The button sits beside the input box itself, so a label or an error does not misalign it.
                        inputContainer={(input) => (
                          <Group gap="xs" wrap="nowrap" align="center">
                            <div className="grow" style={{ minWidth: 0 }}>{input}</div>
                            <Button
                              size="compact-xs"
                              variant="subtle"
                              color="red"
                              className="no-shrink"
                              aria-label={t('ipsec.form.eap.removeN', { n: idx + 1 })}
                              onClick={() => {
                                setEapUsers((prev) => prev.filter((row) => row.key !== user.key));
                                // Row errors go by position, so they no longer fit the rows once one is removed.
                                setErrors((prev) => new Map([...prev].filter(([field]) => !field.startsWith('auth/eapUsers/'))));
                              }}
                            >
                              {t('common.remove')}
                            </Button>
                          </Group>
                        )}
                      />
                    </Group>
                  ))}
                </Stack>
              )}

              <Group grow align="flex-start">
                <Textarea
                  label={t('ipsec.form.proposals')}
                  description={t('ipsec.form.proposalsHelp')}
                  placeholder={t('ipsec.form.proposalsPlaceholder')}
                  classNames={{ input: 'mono-input' }}
                  autosize
                  minRows={1}
                  maxRows={3}
                  value={proposals}
                  error={errors.get('proposals')}
                  onChange={(e) => setProposals(e.currentTarget.value)}
                />
                <Textarea
                  label={t('ipsec.form.espProposals')}
                  description={t('ipsec.form.espProposalsHelp')}
                  placeholder={t('ipsec.form.espProposalsPlaceholder')}
                  classNames={{ input: 'mono-input' }}
                  autosize
                  minRows={1}
                  maxRows={3}
                  value={espProposals}
                  error={errors.get('espProposals')}
                  onChange={(e) => setEspProposals(e.currentTarget.value)}
                />
              </Group>

              <Group grow align="flex-start">
                <NumberInput
                  label={t('ipsec.form.dpd')}
                  description={t('ipsec.form.dpdHelp')}
                  allowDecimal={false}
                  min={0}
                  max={3600}
                  value={dpdDelaySeconds}
                  error={errors.get('dpdDelaySeconds')}
                  onChange={setDpdDelaySeconds}
                />
                <Select
                  label={t('ipsec.form.startAction')}
                  allowDeselect={false}
                  disabled={mode === 'road-warrior'}
                  data={startActions.map((value) => ({ value, label: t(`ipsec.startAction.${value}`) }))}
                  value={mode === 'road-warrior' ? 'none' : startAction}
                  error={errors.get('startAction')}
                  onChange={(val) => {
                    if (val === 'trap' || val === 'start' || val === 'none') setStartAction(val);
                  }}
                />
              </Group>

              <Group gap="lg">
                <Switch
                  label={t('ipsec.form.natTraversal')}
                  checked={natTraversal}
                  onChange={(e) => setNatTraversal(e.currentTarget.checked)}
                />
                <Switch
                  label={t('ipsec.form.enabled')}
                  checked={enabled}
                  onChange={(e) => setEnabled(e.currentTarget.checked)}
                />
              </Group>
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>
              {stale ? t('common.close') : t('common.cancel')}
            </Button>
            <Button type="submit" loading={busy} disabled={stale}>
              {existing ? t('ipsec.form.save') : t('ipsec.add')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}
