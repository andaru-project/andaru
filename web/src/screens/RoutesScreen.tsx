import {
  Alert,
  Badge,
  Button,
  Drawer,
  Fieldset,
  Group,
  Modal,
  NumberInput,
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
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, fieldErrors, saveFailure } from '../api';
import { t } from '../i18n';
import type { IPsecConnection, RouteTargetKind, SavedObject, Segment, Session, StaticRoute, WireGuardInterface } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { SaveAlert } from './SaveAlert';

interface RoutesScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

interface LoadedRoutes {
  routes: Array<SavedObject<StaticRoute>>;
  segments: Segment[];
  wireguard: WireGuardInterface[];
  ipsec: IPsecConnection[];
}

const MAX_METRIC = 4_294_967_295;
const routeFieldPattern = /^\/?(name|description|destination|target\/id|target|gateway|metric)(?:\/|$)/;

const targetKindLabels: Record<RouteTargetKind, string> = {
  segment: t('routes.kind.segment'),
  wireguard: 'WireGuard',
  ipsec: 'IPsec',
  openvpn: 'OpenVPN',
};

export function RoutesScreen({ api, session, onSaved, onSessionLost }: RoutesScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const [notice, setNotice] = useState('');
  const [editor, setEditor] = useState<SavedObject<StaticRoute> | 'new' | undefined>(undefined);
  const [deleteTarget, setDeleteTarget] = useState<SavedObject<StaticRoute> | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const load = useCallback(async (): Promise<LoadedRoutes> => {
    const [routesRes, segmentsRes, wgRes, ipsecRes] = await Promise.all([
      api.routes(),
      api.segments(),
      api.wireguardInterfaces(),
      api.ipsecConnections(),
    ]);
    return {
      routes: routesRes.items,
      segments: segmentsRes.items.map((item) => item.value),
      wireguard: wgRes.items.map((item) => item.value),
      ipsec: ipsecRes.items
        .map((item) => item.value)
        .filter((conn) => conn.mode !== 'policy-based' && Boolean(conn.ifname)),
    };
  }, [api]);

  const resource = useResource(load, onSessionLost);
  const segments = resource.data?.segments ?? [];
  const wireguard = resource.data?.wireguard ?? [];
  const ipsec = resource.data?.ipsec ?? [];
  const hasTargets = segments.length > 0 || wireguard.length > 0 || ipsec.length > 0;

  function handleSaved(message: string) {
    setNotice(message);
    onSaved();
    void resource.reload();
  }

  async function confirmDelete() {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError('');
    try {
      await api.deleteRoute(deleteTarget.value.id, deleteTarget.version);
      const deletedName = deleteTarget.value.name;
      setDeleteTarget(null);
      handleSaved(t('routes.deleted', { name: deletedName }));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        void resource.reload();
      }
      setDeleteError(saveFailure(error, new Map(), t('routes.noun')));
    } finally {
      setDeleting(false);
    }
  }

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('routes.title')}</Title>
          <Text size="sm" c="dimmed">
            {t('routes.description')}
          </Text>
        </div>
        <Group gap="xs">
          <Button
            size="sm"
            variant="default"
            loading={resource.loading && resource.data !== undefined}
            onClick={() => void resource.reload()}
          >
            {t('routes.refresh')}
          </Button>
          {canWrite && (
            <Button size="sm" disabled={!hasTargets} onClick={() => setEditor('new')}>
              {t('routes.add')}
            </Button>
          )}
        </Group>
      </Group>

      {notice && (
        <Alert color="green" role="status" withCloseButton onClose={() => setNotice('')}>
          {notice}
        </Alert>
      )}

      <Loaded resource={resource} what={t('routes.what')}>
        {({ routes, segments: loadedSegments, wireguard: loadedWireguard, ipsec: loadedIpsec }) => {
          const segmentsById = new Map(loadedSegments.map((s) => [s.id, s.name]));
          const wireguardById = new Map(loadedWireguard.map((w) => [w.id, `${w.name} (${w.ifname})`]));
          const ipsecById = new Map(loadedIpsec.map((c) => [c.id, `${c.name} (${c.ifname})`]));
          const sortedRoutes = [...routes].sort((a, b) =>
            a.value.destination.localeCompare(b.value.destination, undefined, { numeric: true })
            || a.value.name.localeCompare(b.value.name, undefined, { sensitivity: 'base' }));

          if (sortedRoutes.length === 0) {
            return (
              <Alert role="status" title={t('routes.empty.title')}>
                {!canWrite
                  ? t('routes.empty.readOnly')
                  : loadedSegments.length === 0 && loadedWireguard.length === 0 && loadedIpsec.length === 0
                    ? t('routes.empty.noTargets')
                    : t('routes.empty.add')}
              </Alert>
            );
          }

          return (
            <ScrollArea>
              <Table className="data-table" striped highlightOnHover>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>{t('routes.column.name')}</Table.Th>
                    <Table.Th>{t('routes.column.destination')}</Table.Th>
                    <Table.Th>{t('routes.column.target')}</Table.Th>
                    <Table.Th>{t('routes.column.gateway')}</Table.Th>
                    <Table.Th>{t('routes.column.metric')}</Table.Th>
                    <Table.Th>{t('routes.column.status')}</Table.Th>
                    {canWrite && <Table.Th>{t('routes.column.actions')}</Table.Th>}
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {sortedRoutes.map((saved) => {
                    const r = saved.value;
                    return (
                      <Table.Tr key={r.id}>
                        <Table.Td data-label={t('routes.column.name')}>
                          <Stack gap={2}>
                            <Text fw={600} size="sm">{r.name}</Text>
                            {r.description && <Text size="xs" c="dimmed">{r.description}</Text>}
                          </Stack>
                        </Table.Td>
                        <Table.Td data-label={t('routes.column.destination')}>
                          <Text size="sm" ff="monospace">{r.destination}</Text>
                        </Table.Td>
                        <Table.Td data-label={t('routes.column.target')}>
                          <Group gap="xs" wrap="nowrap">
                            <Badge size="xs" variant="light">{targetKindLabels[r.target.kind]}</Badge>
                            <Text size="sm">
                              {r.target.kind === 'wireguard'
                                ? (wireguardById.get(r.target.id) ?? r.target.id)
                                : r.target.kind === 'ipsec'
                                  ? (ipsecById.get(r.target.id) ?? r.target.id)
                                  : (segmentsById.get(r.target.id) ?? r.target.id)}
                            </Text>
                          </Group>
                        </Table.Td>
                        <Table.Td data-label={t('routes.column.gateway')}>
                          {r.gateway ? (
                            <Text size="sm" ff="monospace">{r.gateway}</Text>
                          ) : (
                            <Text size="xs" c="dimmed">{t('routes.gateway.direct')}</Text>
                          )}
                        </Table.Td>
                        <Table.Td data-label={t('routes.column.metric')}>
                          {r.metric !== undefined ? (
                            <Text size="sm" className="tabular">{r.metric}</Text>
                          ) : (
                            <Text size="xs" c="dimmed">{t('routes.metric.default')}</Text>
                          )}
                        </Table.Td>
                        <Table.Td data-label={t('routes.column.status')}>
                          <Badge size="sm" color={r.enabled ? 'green' : 'gray'} variant="light">
                            {r.enabled ? t('routes.status.enabled') : t('routes.status.disabled')}
                          </Badge>
                        </Table.Td>
                        {canWrite && (
                          <Table.Td data-label={t('routes.column.actions')}>
                            <Group gap="xs" wrap="nowrap">
                              <Button
                                size="compact-xs"
                                variant="default"
                                aria-label={t('routes.editAria', { name: r.name })}
                                onClick={() => setEditor(saved)}
                              >
                                {t('routes.edit')}
                              </Button>
                              <Button
                                size="compact-xs"
                                variant="subtle"
                                color="red"
                                aria-label={t('routes.deleteAria', { name: r.name })}
                                onClick={() => {
                                  setDeleteError('');
                                  setDeleteTarget(saved);
                                }}
                              >
                                {t('routes.delete')}
                              </Button>
                            </Group>
                          </Table.Td>
                        )}
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          );
        }}
      </Loaded>

      {editor !== undefined && (
        <RouteEditor
          api={api}
          existing={editor === 'new' ? undefined : editor}
          segments={segments}
          wireguard={wireguard}
          ipsec={ipsec}
          onClose={() => setEditor(undefined)}
          onSaved={(saved) => {
            setEditor(undefined);
            handleSaved(t('routes.saved', { name: saved.value.name }));
          }}
          onConflict={() => void resource.reload()}
          onSessionLost={onSessionLost}
        />
      )}

      <Modal
        opened={deleteTarget !== null}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        title={t('routes.deleteModal.title')}
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: deleting }}
      >
        <Stack>
          {deleteError && <SaveAlert title={t('routes.deleteModal.failed')}>{deleteError}</SaveAlert>}
          <Text size="sm">
            {t('routes.deleteModal.before')}{' '}
            <strong>{deleteTarget?.value.name}</strong>{' '}
            {t('routes.deleteModal.after', { destination: deleteTarget?.value.destination ?? '' })}
          </Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={deleting} onClick={() => setDeleteTarget(null)}>{t('routes.cancel')}</Button>
            <Button color="red" loading={deleting} onClick={() => void confirmDelete()}>{t('routes.delete')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}

interface RouteEditorProps {
  api: ApiClient;
  existing?: SavedObject<StaticRoute>;
  segments: Segment[];
  wireguard: WireGuardInterface[];
  ipsec: IPsecConnection[];
  onClose(): void;
  onSaved(saved: SavedObject<StaticRoute>): void;
  onConflict(): void;
  onSessionLost(): void;
}

function RouteEditor({ api, existing, segments, wireguard, ipsec, onClose, onSaved, onConflict, onSessionLost }: RouteEditorProps) {
  const sortedSegments = [...segments].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const sortedWireguard = [...wireguard].sort((a, b) => a.ifname.localeCompare(b.ifname, undefined, { numeric: true }));
  const sortedIpsec = [...ipsec].sort((a, b) => (a.ifname ?? '').localeCompare(b.ifname ?? '', undefined, { numeric: true }));
  const defaultKind: RouteTargetKind = existing?.value.target.kind
    ?? (sortedSegments.length > 0 ? 'segment' : sortedWireguard.length > 0 ? 'wireguard' : 'ipsec');
  const [name, setName] = useState(existing?.value.name ?? '');
  const [description, setDescription] = useState(existing?.value.description ?? '');
  const [destination, setDestination] = useState(existing?.value.destination ?? '');
  const [targetKind, setTargetKind] = useState<RouteTargetKind>(defaultKind);
  const [targetId, setTargetId] = useState(
    existing?.value.target.id
      ?? (defaultKind === 'wireguard'
        ? sortedWireguard[0]?.id
        : defaultKind === 'ipsec'
          ? sortedIpsec[0]?.id
          : sortedSegments[0]?.id)
      ?? '',
  );
  const [gateway, setGateway] = useState(existing?.value.gateway ?? '');
  const [metric, setMetric] = useState<number | string>(existing?.value.metric ?? '');
  const [enabled, setEnabled] = useState(existing?.value.enabled ?? true);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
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

  const isPointToPoint = targetKind === 'wireguard' || targetKind === 'ipsec';
  const kindOptions = [
    ...(sortedSegments.length > 0 || targetKind === 'segment' ? [{ value: 'segment', label: targetKindLabels.segment }] : []),
    ...(sortedWireguard.length > 0 || targetKind === 'wireguard' ? [{ value: 'wireguard', label: targetKindLabels.wireguard }] : []),
    ...(sortedIpsec.length > 0 || targetKind === 'ipsec' ? [{ value: 'ipsec', label: targetKindLabels.ipsec }] : []),
  ];

  const targetData = targetKind === 'wireguard'
    ? sortedWireguard.map((w) => ({ value: w.id, label: `${w.name} (${w.ifname})` }))
    : targetKind === 'ipsec'
      ? sortedIpsec.map((c) => ({ value: c.id, label: `${c.name} (${c.ifname})` }))
      : sortedSegments.map((s) => ({ value: s.id, label: s.name }));
  if (targetId && !targetData.some((i) => i.value === targetId)) {
    targetData.unshift({ value: targetId, label: t('routes.field.targetMissing', { id: targetId, kind: targetKindLabels[targetKind] }) });
  }

  function handleTargetKindChange(nextKind: RouteTargetKind) {
    setTargetKind(nextKind);
    if (nextKind === 'wireguard') {
      setTargetId(sortedWireguard[0]?.id ?? '');
      setGateway('');
    } else if (nextKind === 'ipsec') {
      setTargetId(sortedIpsec[0]?.id ?? '');
      setGateway('');
    } else {
      setTargetId(sortedSegments[0]?.id ?? '');
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;

    const nextErrors = new Map<string, string>();
    if (!name.trim()) nextErrors.set('name', t('routes.validation.name'));
    if (!destination.trim() || !destination.includes('/')) {
      nextErrors.set('destination', t('routes.validation.destination'));
    }
    if (!targetId.trim()) {
      nextErrors.set(
        'target/id',
        targetKind === 'wireguard'
          ? t('routes.validation.wireguard')
          : targetKind === 'ipsec'
            ? t('routes.validation.ipsec')
            : t('routes.validation.segment'),
      );
    }

    let parsedMetric: number | undefined;
    if (metric !== '') {
      const m = Number(metric);
      if (!Number.isInteger(m) || m < 1 || m > MAX_METRIC) {
        nextErrors.set('metric', t('routes.validation.metric', { max: MAX_METRIC }));
      } else {
        parsedMetric = m;
      }
    }

    if (nextErrors.size > 0) {
      setFailure('');
      setErrors(nextErrors);
      setErrorFocusTick((n) => n + 1);
      return;
    }

    const payload: Omit<StaticRoute, 'id'> = {
      name: name.trim(),
      ...(description.trim() ? { description: description.trim() } : {}),
      destination: destination.trim(),
      target: { kind: targetKind, id: targetId.trim() },
      ...(!isPointToPoint && gateway.trim() ? { gateway: gateway.trim() } : {}),
      ...(parsedMetric !== undefined ? { metric: parsedMetric } : {}),
      enabled,
    };

    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const saved = await api.saveRoute(payload, existing);
      onSaved(saved);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        onConflict();
      }
      const fields = fieldErrors(error, routeFieldPattern);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('routes.noun')));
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
      size="md"
      title={existing ? t('routes.modal.edit') : t('routes.modal.add')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} title={t('routes.modal.failed')}>{failure}</SaveAlert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput
                data-autofocus
                label={t('routes.field.name')}
                placeholder={t('routes.field.namePlaceholder')}
                required
                value={name}
                error={errors.get('name')}
                onChange={(e) => setName(e.currentTarget.value)}
              />
              <Textarea
                label={t('routes.field.description')}
                placeholder={t('routes.field.descriptionPlaceholder')}
                autosize
                minRows={1}
                maxRows={3}
                value={description}
                error={errors.get('description')}
                onChange={(e) => setDescription(e.currentTarget.value)}
              />
              <TextInput
                label={t('routes.field.destination')}
                description={t('routes.field.destinationHelp')}
                placeholder={t('routes.field.destinationPlaceholder')}
                classNames={{ input: 'mono-input' }}
                required
                value={destination}
                error={errors.get('destination')}
                onChange={(e) => setDestination(e.currentTarget.value)}
              />
              {kindOptions.length > 1 && (
                <Select
                  label={t('routes.field.targetKind')}
                  required
                  allowDeselect={false}
                  data={kindOptions}
                  value={targetKind}
                  onChange={(val) => {
                    if (val === 'segment' || val === 'wireguard' || val === 'ipsec') handleTargetKindChange(val);
                  }}
                />
              )}
              <Select
                label={
                  targetKind === 'wireguard'
                    ? t('routes.field.target.wireguard')
                    : targetKind === 'ipsec'
                      ? t('routes.field.target.ipsec')
                      : t('routes.field.target.segment')
                }
                required
                searchable
                allowDeselect={false}
                data={targetData}
                value={targetId || null}
                error={errors.get('target/id') ?? errors.get('target')}
                onChange={(val) => setTargetId(val ?? '')}
              />
              {!isPointToPoint && (
                <TextInput
                  label={t('routes.field.gateway')}
                  description={t('routes.field.gatewayHelp')}
                  placeholder={t('routes.field.gatewayPlaceholder')}
                  classNames={{ input: 'mono-input' }}
                  value={gateway}
                  error={errors.get('gateway')}
                  onChange={(e) => setGateway(e.currentTarget.value)}
                />
              )}
              <NumberInput
                label={t('routes.field.metric')}
                description={t('routes.field.metricHelp')}
                placeholder={t('routes.metric.default')}
                allowDecimal={false}
                min={1}
                max={MAX_METRIC}
                value={metric}
                error={errors.get('metric')}
                onChange={setMetric}
              />
              <Switch
                label={t('routes.field.enable')}
                checked={enabled}
                onChange={(e) => setEnabled(e.currentTarget.checked)}
              />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('routes.cancel')}</Button>
            <Button type="submit" loading={busy}>{existing ? t('routes.saveRoute') : t('routes.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}
