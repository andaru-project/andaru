import {
  Alert,
  Badge,
  Button,
  Divider,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  PasswordInput,
  ScrollArea,
  SegmentedControl,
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
import { engineText, t } from '../i18n';
import { newSecretName } from '../secrets';
import { formatTimestamp, useTimeZone } from '../timezone';
import type {
  AcmeAccount,
  AcmeAccountWrite,
  AcmeDnsProvider,
  AcmeKeyAlgorithm,
  AcmeOrder,
  AcmeOrderWrite,
  AcmeStatusResponse,
  PKICertificate,
  SavedObject,
  SecretView,
  SecretWrite,
  Segment,
} from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface AcmePanelProps {
  api: ApiClient;
  certificates: PKICertificate[];
  canReadConfig: boolean;
  canReadCerts: boolean;
  canManageCerts: boolean;
  onSaved(): void;
  onSessionLost(): void;
}

interface LoadedAcme {
  accounts: Array<SavedObject<AcmeAccount>>;
  orders: Array<SavedObject<AcmeOrder>>;
  segments: Segment[];
  status?: AcmeStatusResponse;
}

type DeleteAcmeTarget =
  | { kind: 'account'; item: SavedObject<AcmeAccount> }
  | { kind: 'order'; item: SavedObject<AcmeOrder> };

const LETS_ENCRYPT_PROD = 'https://acme-v02.api.letsencrypt.org/directory';
const LETS_ENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';

const directoryPresets = [
  { value: LETS_ENCRYPT_PROD, label: t('acme.directory.production') },
  { value: LETS_ENCRYPT_STAGING, label: t('acme.directory.stagingTesting') },
  { value: 'custom', label: t('acme.directory.custom') },
];

// Algorithm names are not translated.
const p384 = 'ECDSA P-384';
const rsa2048 = 'RSA 2048';
const acmeAlgorithms: Array<{ value: AcmeKeyAlgorithm; label: string }> = [
  { value: 'ecdsa-p256', label: t('certificates.algorithm.recommended', { name: 'ECDSA P-256' }) },
  { value: 'ecdsa-p384', label: p384 },
  { value: 'rsa-2048', label: rsa2048 },
];

const dnsProviders: Array<{ value: AcmeDnsProvider; label: string }> = [
  { value: 'cloudflare', label: t('acme.provider.cloudflare') },
  { value: 'hetzner', label: t('acme.provider.hetzner') },
  { value: 'digitalocean', label: t('acme.provider.digitalocean') },
  { value: 'porkbun', label: t('acme.provider.porkbun') },
  { value: 'acme-dns', label: t('acme.provider.acmeDns') },
  { value: 'webhook', label: t('acme.provider.webhook') },
];

// Example values shown as placeholders are not prose.
const eab = 'EAB';
const directoryUrlExample = 'https://acme.example.com/directory';
const emailExample = 'admin@example.com';
const domainsExample = 'fw.example.com\n*.example.com';
const webhookUrlExample = 'https://dns-bridge.example.com/acme';
const authorizationExample = 'Bearer ...';

const acmeFieldPattern = /^\/?(name|directoryUrl|email|eabKeyId|eabHmacRef|accountId|domains|keyAlgorithm|renewBeforeDays|challenge)(?:\/|$)/;

function directoryLabel(url: string): string {
  if (url === LETS_ENCRYPT_PROD) return t('acme.directory.production');
  if (url === LETS_ENCRYPT_STAGING) return t('acme.directory.staging');
  return url;
}

function orderStateBadge(state?: string): { color: string; label: string } {
  switch (state) {
    case 'running':
      return { color: 'blue', label: t('acme.state.running') };
    case 'succeeded':
      return { color: 'green', label: t('acme.state.succeeded') };
    case 'failed':
      return { color: 'red', label: t('acme.state.failed') };
    default:
      return { color: 'gray', label: t('acme.state.idle') };
  }
}

function parseDomains(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,]+/)
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean),
    ),
  );
}

function secretWriteIfSet(
  typed: string,
  existing: SecretView | undefined,
  prefix: string,
): SecretWrite | undefined {
  if (typed.trim() !== '') {
    return {
      secret: existing?.secret || newSecretName(prefix),
      set: typed.trim(),
      expectedVersion: existing?.version || '0',
    };
  }
  return undefined;
}

export function AcmePanel({
  api,
  certificates,
  canReadConfig,
  canReadCerts,
  canManageCerts,
  onSaved,
  onSessionLost,
}: AcmePanelProps) {
  const timeZone = useTimeZone();
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [busyOrderId, setBusyOrderId] = useState<string | null>(null);

  const [accountModal, setAccountModal] = useState<{ mode: 'create' } | { mode: 'edit'; item: SavedObject<AcmeAccount> } | null>(null);
  const [orderModal, setOrderModal] = useState<{ mode: 'create' } | { mode: 'edit'; item: SavedObject<AcmeOrder> } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DeleteAcmeTarget | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const load = useCallback(async (): Promise<LoadedAcme> => {
    const [accountsRes, ordersRes, segmentsRes, statusRes] = await Promise.all([
      canReadConfig ? api.acmeAccounts() : undefined,
      canReadConfig ? api.acmeOrders() : undefined,
      canReadConfig ? api.segments() : undefined,
      canReadCerts ? api.acmeStatus() : undefined,
    ]);
    return {
      accounts: accountsRes?.items ?? [],
      orders: ordersRes?.items ?? [],
      segments: (segmentsRes?.items ?? []).map((item) => item.value),
      status: statusRes,
    };
  }, [api, canReadConfig, canReadCerts]);

  const resource = useResource(load, onSessionLost);
  const accounts = useMemo(() => resource.data?.accounts ?? [], [resource.data]);
  const orders = useMemo(() => resource.data?.orders ?? [], [resource.data]);
  const segments = useMemo(() => resource.data?.segments ?? [], [resource.data]);
  const status = resource.data?.status;

  const anyRunning = Boolean(status?.items.some((s) => s.state === 'running'));
  useVisiblePoll(resource.refresh, 3_000, canReadCerts && anyRunning);

  // Refresh the parent Certificates list when an in-flight ACME order completes successfully.
  const prevRunningRef = useRef<Set<string>>(new Set());
  useEffect(() => {
    const items = status?.items ?? [];
    const nextRunning = new Set<string>();
    let completed = false;
    for (const item of items) {
      if (item.state === 'running') {
        nextRunning.add(item.orderId);
      } else if (item.state === 'succeeded' && prevRunningRef.current.has(item.orderId)) {
        completed = true;
      }
    }
    prevRunningRef.current = nextRunning;
    if (completed) {
      onSaved();
    }
  }, [status, onSaved]);

  const accountsById = useMemo(() => new Map(accounts.map((a) => [a.value.id, a.value])), [accounts]);
  const certsById = useMemo(() => new Map(certificates.map((c) => [c.id, c])), [certificates]);
  const segmentsById = useMemo(() => new Map(segments.map((s) => [s.id, s.name])), [segments]);
  const orderStatusById = useMemo(
    () => new Map((status?.items ?? []).map((s) => [s.orderId, s])),
    [status],
  );
  const accountStatusById = useMemo(
    () => new Map((status?.accounts ?? []).map((s) => [s.accountId, s])),
    [status],
  );

  async function triggerOrder(id: string, staging: boolean) {
    setBusyOrderId(id);
    setActionError('');
    setNotice('');
    try {
      if (staging) {
        await api.testStagingAcmeOrder(id);
        setNotice(t('acme.stagingStarted'));
      } else {
        await api.renewAcmeOrder(id);
        setNotice(t('acme.renewTriggered'));
      }
      void resource.refresh();
    } catch (error) {
      reportError(error, onSessionLost, setActionError);
    } finally {
      setBusyOrderId(null);
    }
  }

  async function confirmDelete() {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError('');
    try {
      if (deleteTarget.kind === 'account') {
        await api.deleteAcmeAccount(deleteTarget.item.value.id, deleteTarget.item.version);
      } else {
        await api.deleteAcmeOrder(deleteTarget.item.value.id, deleteTarget.item.version);
      }
      const deletedName = deleteTarget.item.value.name;
      setDeleteTarget(null);
      setNotice(t('certificates.deleted', { name: deletedName }));
      onSaved();
      void resource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && error.status === 412) {
        void resource.reload();
      }
      setDeleteError(saveFailure(error, new Map(), t('acme.what.resource')));
    } finally {
      setDeleting(false);
    }
  }

  function handleSaved(message: string) {
    setNotice(message);
    setActionError('');
    onSaved();
    void resource.reload();
  }

  return (
    <Stack gap="lg">
      {notice && (
        <Alert color="green" role="status" withCloseButton onClose={() => setNotice('')}>
          {notice}
        </Alert>
      )}
      {actionError && (
        <Alert color="red" role="alert" title={t('acme.actionFailed')} withCloseButton onClose={() => setActionError('')}>
          {actionError}
        </Alert>
      )}

      <Loaded resource={resource} what={t('acme.what.configuration')}>
        {() => (
          <Stack gap="lg">
            {/* ACME Accounts */}
            <Stack gap="sm">
              <Group justify="space-between" align="flex-end" wrap="wrap">
                <div>
                  <Title order={3} size="h4">{t('acme.accounts.title')}</Title>
                  <Text size="sm" c="dimmed">
                    {t('acme.accounts.description')}
                  </Text>
                </div>
                {canManageCerts && (
                  <Button size="xs" onClick={() => setAccountModal({ mode: 'create' })}>
                    {t('acme.accounts.add')}
                  </Button>
                )}
              </Group>

              {accounts.length === 0 ? (
                <Alert role="status" title={t('acme.accounts.empty.title')}>
                  {t('acme.accounts.empty.text')}
                </Alert>
              ) : (
                <ScrollArea>
                  <Table className="data-table" striped highlightOnHover>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('certificates.column.name')}</Table.Th>
                        <Table.Th>{t('acme.column.directory')}</Table.Th>
                        <Table.Th>{t('acme.column.email')}</Table.Th>
                        <Table.Th>{t('acme.column.registration')}</Table.Th>
                        <Table.Th>{t('common.actions')}</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {accounts.map((saved) => {
                        const acc = saved.value;
                        const accSt = accountStatusById.get(acc.id);
                        return (
                          <Table.Tr key={acc.id}>
                            <Table.Td data-label={t('certificates.column.name')}>
                              <Group gap="xs">
                                <Text fw={600} size="sm">{acc.name}</Text>
                                {acc.eabKeyId && <Badge size="xs" variant="light">{eab}</Badge>}
                              </Group>
                            </Table.Td>
                            <Table.Td data-label={t('acme.column.directory')}>
                              <Text size="sm">{directoryLabel(acc.directoryUrl)}</Text>
                            </Table.Td>
                            <Table.Td data-label={t('acme.column.email')}>
                              <Text size="sm" ff="monospace">{acc.email}</Text>
                            </Table.Td>
                            <Table.Td data-label={t('acme.column.registration')}>
                              <Badge size="sm" color={accSt?.status === 'valid' ? 'green' : 'gray'} variant="light">
                                {accSt?.status === 'valid' ? t('acme.registration.registered') : t('acme.registration.pending')}
                              </Badge>
                            </Table.Td>
                            <Table.Td data-label={t('common.actions')}>
                              {canManageCerts && (
                                <Group gap="xs" wrap="nowrap">
                                  <Button size="xs" variant="default" onClick={() => setAccountModal({ mode: 'edit', item: saved })}>
                                    {t('common.edit')}
                                  </Button>
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="red"
                                    onClick={() => {
                                      setDeleteError('');
                                      setDeleteTarget({ kind: 'account', item: saved });
                                    }}
                                  >
                                    {t('common.delete')}
                                  </Button>
                                </Group>
                              )}
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              )}
            </Stack>

            <Divider />

            {/* ACME Certificate Orders */}
            <Stack gap="sm">
              <Group justify="space-between" align="flex-end" wrap="wrap">
                <div>
                  <Title order={3} size="h4">{t('acme.orders.title')}</Title>
                  <Text size="sm" c="dimmed">
                    {t('acme.orders.description')}
                  </Text>
                </div>
                {canManageCerts && (
                  <Button
                    size="xs"
                    disabled={accounts.length === 0}
                    onClick={() => setOrderModal({ mode: 'create' })}
                  >
                    {t('acme.orders.add')}
                  </Button>
                )}
              </Group>

              {orders.length === 0 ? (
                <Alert role="status" title={t('acme.orders.empty.title')}>
                  {accounts.length === 0
                    ? t('acme.orders.empty.noAccount')
                    : t('acme.orders.empty.text')}
                </Alert>
              ) : (
                <ScrollArea>
                  <Table className="data-table" striped highlightOnHover>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('certificates.column.name')}</Table.Th>
                        <Table.Th>{t('acme.column.domains')}</Table.Th>
                        <Table.Th>{t('acme.column.challenge')}</Table.Th>
                        <Table.Th>{t('acme.column.certificate')}</Table.Th>
                        <Table.Th>{t('acme.column.status')}</Table.Th>
                        <Table.Th>{t('common.actions')}</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {orders.map((saved) => {
                        const order = saved.value;
                        const st = orderStatusById.get(order.id);
                        const badge = orderStateBadge(st?.state);
                        const lastError = st?.lastError ? engineText(st.lastError).trim() : '';
                        const linkedCert = order.certificateId ? certsById.get(order.certificateId) : undefined;
                        const account = accountsById.get(order.accountId);
                        const challengeSummary = order.challenge.type === 'http-01'
                          ? t('acme.challenge.http', { segments: (order.challenge.http01?.listenSegments ?? []).map((id) => segmentsById.get(id) ?? id).join(', ') || t('acme.challenge.none') })
                          : t('acme.challenge.dns', { provider: order.challenge.dns01?.provider ?? t('acme.challenge.unknown') });
                        const isRunning = st?.state === 'running' || busyOrderId === order.id;

                        return (
                          <Table.Tr key={order.id}>
                            <Table.Td data-label={t('certificates.column.name')}>
                              <Stack gap={2}>
                                <Group gap="xs">
                                  <Text fw={600} size="sm">{order.name}</Text>
                                  {!order.enabled && <Badge size="xs" color="gray" variant="light">{t('common.disabled')}</Badge>}
                                </Group>
                                <Text size="xs" c="dimmed">{account?.name ?? order.accountId}</Text>
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('acme.column.domains')}>
                              <Text size="sm" ff="monospace">{order.domains.join(', ')}</Text>
                            </Table.Td>
                            <Table.Td data-label={t('acme.column.challenge')}>
                              <Text size="sm">{challengeSummary}</Text>
                            </Table.Td>
                            <Table.Td data-label={t('acme.column.certificate')}>
                              {linkedCert ? (
                                <Text size="sm" fw={500}>{linkedCert.name}</Text>
                              ) : order.certificateId ? (
                                <Text size="sm" ff="monospace">{order.certificateId}</Text>
                              ) : (
                                <Text size="xs" c="dimmed">{t('acme.certificate.pending')}</Text>
                              )}
                            </Table.Td>
                            <Table.Td data-label={t('acme.column.status')}>
                              <Stack gap={2}>
                                <Badge size="sm" color={badge.color} variant="light">{badge.label}</Badge>
                                {lastError && (
                                  <Text size="xs" className="error-text" lineClamp={2} title={lastError}>{lastError}</Text>
                                )}
                                {st?.nextRenewAt && (
                                  <Text size="xs" c="dimmed" className="tabular">
                                    {t('acme.next', { time: formatTimestamp(st.nextRenewAt, timeZone) })}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('common.actions')}>
                              {canManageCerts && (
                                <Group gap="xs" wrap="nowrap">
                                  <Button
                                    size="xs"
                                    variant="default"
                                    disabled={!order.enabled || isRunning}
                                    loading={isRunning}
                                    onClick={() => void triggerOrder(order.id, false)}
                                  >
                                    {t('acme.renewNow')}
                                  </Button>
                                  <Button
                                    size="xs"
                                    variant="subtle"
                                    disabled={isRunning || (!order.enabled && order.challenge.type === 'http-01')}
                                    title={!order.enabled && order.challenge.type === 'http-01' ? t('acme.testStagingDisabled') : undefined}
                                    onClick={() => void triggerOrder(order.id, true)}
                                  >
                                    {t('acme.testStaging')}
                                  </Button>
                                  <Button size="xs" variant="default" onClick={() => setOrderModal({ mode: 'edit', item: saved })}>
                                    {t('common.edit')}
                                  </Button>
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="red"
                                    onClick={() => {
                                      setDeleteError('');
                                      setDeleteTarget({ kind: 'order', item: saved });
                                    }}
                                  >
                                    {t('common.delete')}
                                  </Button>
                                </Group>
                              )}
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              )}
            </Stack>
          </Stack>
        )}
      </Loaded>

      {accountModal && (
        <AcmeAccountModal
          api={api}
          existing={accountModal.mode === 'edit' ? accountModal.item : undefined}
          onClose={() => setAccountModal(null)}
          onSaved={(saved) => {
            setAccountModal(null);
            handleSaved(t('acme.account.saved', { name: saved.value.name }));
          }}
          onSessionLost={onSessionLost}
        />
      )}

      {orderModal && (
        <AcmeOrderModal
          api={api}
          existing={orderModal.mode === 'edit' ? orderModal.item : undefined}
          accounts={accounts.map((a) => a.value)}
          segments={segments}
          onClose={() => setOrderModal(null)}
          onSaved={(saved) => {
            setOrderModal(null);
            handleSaved(t('acme.order.saved', { name: saved.value.name }));
          }}
          onSessionLost={onSessionLost}
        />
      )}

      <Modal
        opened={deleteTarget !== null}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        title={deleteTarget?.kind === 'account' ? t('acme.delete.accountTitle') : t('acme.delete.orderTitle')}
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: deleting }}
      >
        <Stack>
          {deleteError && <Alert color="red" role="alert" title={t('certificates.delete.failed')}>{deleteError}</Alert>}
          <Text size="sm">
            {t('certificates.delete.before')}<strong>{deleteTarget?.item.value.name}</strong>
            {deleteTarget?.kind === 'account'
              ? t('acme.delete.accountAfter')
              : t('acme.delete.orderAfter')}
          </Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={deleting} onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button>
            <Button color="red" loading={deleting} onClick={() => void confirmDelete()}>{t('common.delete')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}

interface AcmeAccountModalProps {
  api: ApiClient;
  existing?: SavedObject<AcmeAccount>;
  onClose(): void;
  onSaved(saved: SavedObject<AcmeAccount>): void;
  onSessionLost(): void;
}

function AcmeAccountModal({ api, existing, onClose, onSaved, onSessionLost }: AcmeAccountModalProps) {
  const initialUrl = existing?.value.directoryUrl ?? LETS_ENCRYPT_PROD;
  const initialPreset = initialUrl === LETS_ENCRYPT_PROD || initialUrl === LETS_ENCRYPT_STAGING ? initialUrl : 'custom';

  const [name, setName] = useState(existing?.value.name ?? '');
  const [preset, setPreset] = useState(initialPreset);
  const [customUrl, setCustomUrl] = useState(initialPreset === 'custom' ? initialUrl : '');
  const [email, setEmail] = useState(existing?.value.email ?? '');
  const [eabKeyId, setEabKeyId] = useState(existing?.value.eabKeyId ?? '');
  const [eabHmac, setEabHmac] = useState('');
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;
    const directoryUrl = preset === 'custom' ? customUrl.trim() : preset;
    const nextErrors = new Map<string, string>();
    if (!name.trim()) nextErrors.set('name', t('acme.error.accountName'));
    if (!directoryUrl.startsWith('https://')) nextErrors.set('directoryUrl', t('acme.error.directoryUrl'));
    if (!email.trim() || !email.includes('@')) nextErrors.set('email', t('acme.error.email'));
    if (eabKeyId.trim() && !eabHmac.trim() && !existing?.value.eabHmacRef?.isSet) {
      nextErrors.set('eabHmacRef', t('acme.error.eabHmac'));
    }
    if (nextErrors.size > 0) {
      setErrors(nextErrors);
      return;
    }

    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    const eabWrite = secretWriteIfSet(eabHmac, existing?.value.eabHmacRef, 'acme_eab_hmac');
    const payload: AcmeAccountWrite = {
      name: name.trim(),
      directoryUrl,
      email: email.trim(),
      ...(eabKeyId.trim() ? { eabKeyId: eabKeyId.trim() } : {}),
      ...(eabWrite ? { eabHmacRef: eabWrite } : {}),
    };
    try {
      const saved = existing
        ? await api.replaceAcmeAccount(existing.value.id, payload, existing.version)
        : await api.createAcmeAccount(payload);
      onSaved(saved);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      const fields = fieldErrors(error, acmeFieldPattern);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('acme.what.account')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={existing ? t('acme.account.edit') : t('acme.accounts.add')}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('acme.account.failed')}>{failure}</Alert>}
          <TextInput
            label={t('certificates.field.name')}
            placeholder={t('acme.directory.production')}
            required
            disabled={busy}
            value={name}
            error={errors.get('name')}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <Select
            label={t('acme.account.directory')}
            allowDeselect={false}
            disabled={busy}
            data={directoryPresets}
            value={preset}
            onChange={(val) => { if (val) setPreset(val); }}
          />
          {preset === 'custom' && (
            <TextInput
              label={t('acme.account.customUrl')}
              placeholder={directoryUrlExample}
              required
              disabled={busy}
              value={customUrl}
              error={errors.get('directoryUrl')}
              onChange={(e) => setCustomUrl(e.currentTarget.value)}
            />
          )}
          <TextInput
            label={t('acme.account.email')}
            placeholder={emailExample}
            required
            disabled={busy}
            value={email}
            error={errors.get('email')}
            onChange={(e) => setEmail(e.currentTarget.value)}
          />
          <Divider label={t('acme.account.eab')} labelPosition="left" />
          <TextInput
            label={t('acme.account.eabKeyId')}
            placeholder={t('acme.account.eabKeyIdPlaceholder')}
            disabled={busy}
            value={eabKeyId}
            error={errors.get('eabKeyId')}
            onChange={(e) => setEabKeyId(e.currentTarget.value)}
          />
          <PasswordInput
            label={t('acme.account.eabHmac')}
            placeholder={existing?.value.eabHmacRef?.isSet ? t('acme.account.eabHmacKeep') : t('acme.account.eabHmacPlaceholder')}
            autoComplete="new-password"
            disabled={busy}
            value={eabHmac}
            error={errors.get('eabHmacRef')}
            onChange={(e) => setEabHmac(e.currentTarget.value)}
          />
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{existing ? t('acme.account.save') : t('acme.account.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

interface AcmeOrderModalProps {
  api: ApiClient;
  existing?: SavedObject<AcmeOrder>;
  accounts: AcmeAccount[];
  segments: Segment[];
  onClose(): void;
  onSaved(saved: SavedObject<AcmeOrder>): void;
  onSessionLost(): void;
}

function AcmeOrderModal({ api, existing, accounts, segments, onClose, onSaved, onSessionLost }: AcmeOrderModalProps) {
  const initChallenge = existing?.value.challenge;
  const initDns = initChallenge?.dns01;

  const [name, setName] = useState(existing?.value.name ?? '');
  const [accountId, setAccountId] = useState(existing?.value.accountId ?? accounts[0]?.id ?? '');
  const [domainsInput, setDomainsInput] = useState((existing?.value.domains ?? []).join('\n'));
  const [keyAlgorithm, setKeyAlgorithm] = useState<AcmeKeyAlgorithm>(existing?.value.keyAlgorithm ?? 'ecdsa-p256');
  const [renewBeforeDays, setRenewBeforeDays] = useState<number | string>(existing?.value.renewBeforeDays ?? 30);
  const [enabled, setEnabled] = useState(existing?.value.enabled ?? true);

  const [challengeType, setChallengeType] = useState<'http-01' | 'dns-01'>(initChallenge?.type ?? 'dns-01');
  const [listenSegments, setListenSegments] = useState<string[]>(initChallenge?.http01?.listenSegments ?? []);

  const [provider, setProvider] = useState<AcmeDnsProvider>(initDns?.provider ?? 'cloudflare');
  const [propagationTimeout, setPropagationTimeout] = useState<number | string>(initDns?.propagationTimeoutSeconds ?? 120);

  // Provider inputs
  const [apiToken, setApiToken] = useState('');
  const [porkbunApiKey, setPorkbunApiKey] = useState('');
  const [porkbunSecretKey, setPorkbunSecretKey] = useState('');
  const [acmeDnsServerUrl, setAcmeDnsServerUrl] = useState(initDns?.acmeDns?.serverUrl ?? 'https://auth.acme-dns.io');
  const [acmeDnsUsername, setAcmeDnsUsername] = useState(initDns?.acmeDns?.username ?? '');
  const [acmeDnsPassword, setAcmeDnsPassword] = useState('');
  const [acmeDnsSubdomain, setAcmeDnsSubdomain] = useState(initDns?.acmeDns?.subdomain ?? '');
  const [acmeDnsFullDomain, setAcmeDnsFullDomain] = useState(initDns?.acmeDns?.fullDomain ?? '');
  const [webhookUrl, setWebhookUrl] = useState(initDns?.webhook?.url ?? '');
  const [webhookAuth, setWebhookAuth] = useState('');
  const [webhookAllowPrivateIp, setWebhookAllowPrivateIp] = useState(Boolean(initDns?.webhook?.allowPrivateIp));

  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

  const sameProvider = initDns?.provider === provider;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;

    const parsedDomains = parseDomains(domainsInput);
    const hasWildcard = parsedDomains.some((d) => d.startsWith('*.'));
    const nextErrors = new Map<string, string>();
    if (!name.trim()) nextErrors.set('name', t('acme.error.orderName'));
    if (!accountId) nextErrors.set('accountId', t('acme.error.accountId'));
    if (parsedDomains.length === 0) nextErrors.set('domains', t('acme.error.domains'));
    if (challengeType === 'http-01' && hasWildcard) {
      nextErrors.set('domains', t('acme.error.wildcard'));
    }
    if (challengeType === 'http-01' && listenSegments.length === 0) {
      nextErrors.set('challenge', t('acme.error.segments'));
    }
    const renewDays = typeof renewBeforeDays === 'number' ? renewBeforeDays : Number(renewBeforeDays);
    if (!Number.isInteger(renewDays) || renewDays < 1 || renewDays > 60) {
      nextErrors.set('renewBeforeDays', t('acme.error.renewBefore'));
    }
    const propSecs = typeof propagationTimeout === 'number' ? propagationTimeout : Number(propagationTimeout);
    if (challengeType === 'dns-01' && (!Number.isInteger(propSecs) || propSecs < 10 || propSecs > 600)) {
      nextErrors.set('challenge', t('acme.error.propagation'));
    }
    if (nextErrors.size > 0) {
      setErrors(nextErrors);
      return;
    }

    let challenge: AcmeOrderWrite['challenge'];
    if (challengeType === 'http-01') {
      challenge = {
        type: 'http-01',
        http01: { listenSegments },
      };
    } else {
      const dns01: NonNullable<AcmeOrderWrite['challenge']['dns01']> = {
        provider,
        propagationTimeoutSeconds: propSecs,
      };
      if (provider === 'cloudflare' || provider === 'hetzner' || provider === 'digitalocean') {
        const prefix = provider === 'cloudflare' ? 'acme_cf_token' : provider === 'hetzner' ? 'acme_hetzner_token' : 'acme_do_token';
        const ref = secretWriteIfSet(apiToken, sameProvider ? initDns?.[provider]?.apiTokenRef : undefined, prefix);
        dns01[provider] = ref ? { apiTokenRef: ref } : {};
      } else if (provider === 'porkbun') {
        const kRef = secretWriteIfSet(porkbunApiKey, sameProvider ? initDns?.porkbun?.apiKeyRef : undefined, 'acme_porkbun_key');
        const sRef = secretWriteIfSet(porkbunSecretKey, sameProvider ? initDns?.porkbun?.secretKeyRef : undefined, 'acme_porkbun_secret');
        dns01.porkbun = {
          ...(kRef ? { apiKeyRef: kRef } : {}),
          ...(sRef ? { secretKeyRef: sRef } : {}),
        };
      } else if (provider === 'acme-dns') {
        const pRef = secretWriteIfSet(acmeDnsPassword, sameProvider ? initDns?.acmeDns?.passwordRef : undefined, 'acme_acmedns_pass');
        dns01.acmeDns = {
          serverUrl: acmeDnsServerUrl.trim(),
          username: acmeDnsUsername.trim(),
          subdomain: acmeDnsSubdomain.trim(),
          ...(acmeDnsFullDomain.trim() ? { fullDomain: acmeDnsFullDomain.trim() } : {}),
          ...(pRef ? { passwordRef: pRef } : {}),
        };
      } else if (provider === 'webhook') {
        const aRef = secretWriteIfSet(webhookAuth, sameProvider ? initDns?.webhook?.authorizationRef : undefined, 'acme_webhook_auth');
        dns01.webhook = {
          url: webhookUrl.trim(),
          ...(aRef ? { authorizationRef: aRef } : {}),
          ...(webhookAllowPrivateIp ? { allowPrivateIp: true } : {}),
        };
      }
      challenge = { type: 'dns-01', dns01 };
    }

    const payload: AcmeOrderWrite = {
      name: name.trim(),
      accountId,
      ...(existing?.value.certificateId ? { certificateId: existing.value.certificateId } : {}),
      domains: parsedDomains,
      keyAlgorithm,
      renewBeforeDays: renewDays,
      enabled,
      challenge,
    };

    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const saved = existing
        ? await api.replaceAcmeOrder(existing.value.id, payload, existing.version)
        : await api.createAcmeOrder(payload);
      onSaved(saved);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      const fields = fieldErrors(error, acmeFieldPattern);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('acme.what.order')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={existing ? t('acme.order.edit') : t('acme.orders.add')}
      size="lg"
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('acme.order.failed')}>{failure}</Alert>}
          <TextInput
            label={t('certificates.field.name')}
            placeholder={t('acme.order.namePlaceholder')}
            required
            disabled={busy}
            value={name}
            error={errors.get('name')}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <Select
            label={t('acme.order.account')}
            required
            searchable
            allowDeselect={false}
            disabled={busy}
            data={accounts.map((a) => ({ value: a.id, label: `${a.name} (${directoryLabel(a.directoryUrl)})` }))}
            value={accountId || null}
            error={errors.get('accountId')}
            onChange={(val) => setAccountId(val ?? '')}
          />
          <Textarea
            label={t('acme.column.domains')}
            description={t('acme.order.domainsDescription')}
            placeholder={domainsExample}
            required
            autosize
            minRows={2}
            maxRows={5}
            disabled={busy}
            value={domainsInput}
            error={errors.get('domains')}
            onChange={(e) => setDomainsInput(e.currentTarget.value)}
          />
          <Group grow>
            <Select
              label={t('certificates.field.keyAlgorithm')}
              allowDeselect={false}
              disabled={busy}
              data={acmeAlgorithms}
              value={keyAlgorithm}
              onChange={(val) => { if (val) setKeyAlgorithm(val as AcmeKeyAlgorithm); }}
            />
            <NumberInput
              label={t('acme.order.renewBefore')}
              required
              disabled={busy}
              allowDecimal={false}
              min={1}
              max={60}
              value={renewBeforeDays}
              error={errors.get('renewBeforeDays')}
              onChange={setRenewBeforeDays}
            />
          </Group>
          <Switch
            label={t('acme.order.enable')}
            checked={enabled}
            disabled={busy}
            onChange={(e) => setEnabled(e.currentTarget.checked)}
          />

          <Divider label={t('acme.order.challenge')} labelPosition="left" />
          <SegmentedControl
            disabled={busy}
            value={challengeType}
            onChange={(val) => setChallengeType(val as 'http-01' | 'dns-01')}
            data={[
              { value: 'dns-01', label: t('acme.challenge.dnsOption') },
              { value: 'http-01', label: t('acme.challenge.httpOption') },
            ]}
          />
          {errors.get('challenge') && (
            <Alert color="red" role="alert">{errors.get('challenge')}</Alert>
          )}

          {challengeType === 'http-01' ? (
            <Stack gap="xs">
              <MultiSelect
                label={t('acme.order.segments')}
                description={t('acme.order.segmentsDescription')}
                placeholder={t('acme.order.segmentsPlaceholder')}
                required
                searchable
                disabled={busy}
                data={segments.map((s) => ({ value: s.id, label: s.name }))}
                value={listenSegments}
                onChange={setListenSegments}
              />
              <Alert color="blue" role="status">
                {t('acme.order.httpApply')}
              </Alert>
            </Stack>
          ) : (
            <Stack gap="sm">
              <Group grow>
                <Select
                  label={t('acme.order.provider')}
                  allowDeselect={false}
                  disabled={busy}
                  data={dnsProviders}
                  value={provider}
                  onChange={(val) => { if (val) setProvider(val as AcmeDnsProvider); }}
                />
                <NumberInput
                  label={t('acme.order.propagation')}
                  disabled={busy}
                  allowDecimal={false}
                  min={10}
                  max={600}
                  value={propagationTimeout}
                  onChange={setPropagationTimeout}
                />
              </Group>

              {(provider === 'cloudflare' || provider === 'hetzner' || provider === 'digitalocean') && (
                <PasswordInput
                  label={t('acme.order.apiToken')}
                  required={!sameProvider}
                  placeholder={sameProvider ? t('acme.order.apiTokenKeep') : t('acme.order.apiTokenEnter')}
                  autoComplete="new-password"
                  disabled={busy}
                  value={apiToken}
                  onChange={(e) => setApiToken(e.currentTarget.value)}
                />
              )}

              {provider === 'porkbun' && (
                <>
                  <PasswordInput
                    label={t('acme.order.porkbunApiKey')}
                    required={!sameProvider}
                    placeholder={sameProvider ? t('acme.order.apiKeyKeep') : t('acme.order.apiKeyEnter')}
                    autoComplete="new-password"
                    disabled={busy}
                    value={porkbunApiKey}
                    onChange={(e) => setPorkbunApiKey(e.currentTarget.value)}
                  />
                  <PasswordInput
                    label={t('acme.order.porkbunSecretKey')}
                    required={!sameProvider}
                    placeholder={sameProvider ? t('acme.order.secretKeyKeep') : t('acme.order.secretKeyEnter')}
                    autoComplete="new-password"
                    disabled={busy}
                    value={porkbunSecretKey}
                    onChange={(e) => setPorkbunSecretKey(e.currentTarget.value)}
                  />
                </>
              )}

              {provider === 'acme-dns' && (
                <>
                  <TextInput
                    label={t('acme.order.acmeDnsServer')}
                    required
                    disabled={busy}
                    value={acmeDnsServerUrl}
                    onChange={(e) => setAcmeDnsServerUrl(e.currentTarget.value)}
                  />
                  <Group grow>
                    <TextInput
                      label={t('acme.order.username')}
                      required
                      disabled={busy}
                      value={acmeDnsUsername}
                      onChange={(e) => setAcmeDnsUsername(e.currentTarget.value)}
                    />
                    <TextInput
                      label={t('acme.order.subdomain')}
                      required
                      disabled={busy}
                      value={acmeDnsSubdomain}
                      onChange={(e) => setAcmeDnsSubdomain(e.currentTarget.value)}
                    />
                  </Group>
                  <PasswordInput
                    label={t('acme.order.password')}
                    required={!sameProvider}
                    placeholder={sameProvider ? t('acme.order.passwordKeep') : t('acme.order.passwordEnter')}
                    autoComplete="new-password"
                    disabled={busy}
                    value={acmeDnsPassword}
                    onChange={(e) => setAcmeDnsPassword(e.currentTarget.value)}
                  />
                  <TextInput
                    label={t('acme.order.fullDomain')}
                    placeholder={t('acme.order.fullDomainPlaceholder')}
                    disabled={busy}
                    value={acmeDnsFullDomain}
                    onChange={(e) => setAcmeDnsFullDomain(e.currentTarget.value)}
                  />
                </>
              )}

              {provider === 'webhook' && (
                <>
                  <TextInput
                    label={t('acme.order.webhookUrl')}
                    placeholder={webhookUrlExample}
                    required
                    disabled={busy}
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.currentTarget.value)}
                  />
                  <PasswordInput
                    label={t('acme.order.authorization')}
                    placeholder={initDns?.webhook?.authorizationRef?.isSet ? t('acme.order.authorizationKeep') : authorizationExample}
                    autoComplete="new-password"
                    disabled={busy}
                    value={webhookAuth}
                    onChange={(e) => setWebhookAuth(e.currentTarget.value)}
                  />
                  <Switch
                    label={t('acme.order.allowPrivateIp')}
                    description={t('acme.order.allowPrivateIpDescription')}
                    checked={webhookAllowPrivateIp}
                    disabled={busy}
                    onChange={(e) => setWebhookAllowPrivateIp(e.currentTarget.checked)}
                  />
                </>
              )}
            </Stack>
          )}

          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{existing ? t('acme.order.save') : t('acme.order.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
