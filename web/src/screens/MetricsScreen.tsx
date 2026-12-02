import {
  Alert, Anchor, Badge, Button, Checkbox, CopyButton, Fieldset, Group, Loader, Paper, PasswordInput, SegmentedControl, Select, Stack, Switch, Text,
  TextInput, Title,
} from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import {
  checkMetrics, metricsDraftOf, metricsErrors, metricsHosts, metricsPayload, metricsUrls, newMetricsToken, storedSecret, type MetricsDraft,
} from '../metricsEdit';
import type { MetricsAuthMethod, MetricsService, SavedObject, Segment, Session, Snapshot } from '../types';
import { useConnected, useResource } from '../useResource';
import { isSingleVirtualAddress, virtualAddressKind, virtualAddressKindLabel } from '../virtualIps';
import { zoneColorMap } from '../zones';
import { ZoneBadge } from './ZoneBadge';

interface MetricsScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };

export function MetricsScreen({ api, session, onSaved, onSessionLost }: MetricsScreenProps) {
  const connected = useConnected();
  const canWrite = session.capabilities.includes('configuration.write');

  const readSeq = useRef(0);
  const load = useCallback(async () => {
    const seq = ++readSeq.current;
    const [snapshot, metrics] = await Promise.all([api.config(), api.metrics()]);
    return { snapshot, metrics, seq };
  }, [api]);
  const resource = useResource(load, onSessionLost);

  const [seen, setSeen] = useState<{ snapshot: Snapshot; metrics: SavedObject<MetricsService> | null; seq: number } | undefined>();
  // What a save answered, until a read started after it supersedes it.
  const [savedOverride, setSavedOverride] = useState<{ value: SavedObject<MetricsService>; afterSeq: number } | undefined>();
  const [draft, setDraft] = useState<MetricsDraft | null>(null);
  const [baseVersion, setBaseVersion] = useState('0');
  const [dirty, setDirty] = useState(false);
  const [configuring, setConfiguring] = useState(false);
  // A stored secret the user chose to replace shows its field.
  const [replacing, setReplacing] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"], [role="alert"]');
    invalid?.scrollIntoView?.({ block: 'center' });
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errorFocusTick]);

  if (resource.data !== seen && !busy) {
    setSeen(resource.data);
    if (resource.data && (!savedOverride || resource.data.seq > savedOverride.afterSeq)) {
      if (savedOverride) setSavedOverride(undefined);
      if (!dirty) {
        setDraft(metricsDraftOf(resource.data.metrics?.value));
        setBaseVersion(resource.data.metrics?.version ?? '0');
      }
    }
  }

  if (!resource.data) {
    return resource.error
      ? <Alert color="red" role="alert" title={t('metrics.requestFailed')}><Stack gap="xs"><Text size="sm">{resource.error}</Text><Group><Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('common.reload')}</Button></Group></Stack></Alert>
      : <Loader aria-label={t('metrics.loading')} />;
  }

  const { snapshot } = resource.data;
  const current = savedOverride ? savedOverride.value : resource.data.metrics;
  const saved = current?.value;
  const serverVersion = current?.version ?? '0';
  const remoteChanged = dirty && serverVersion !== baseVersion;
  const segments = snapshot.value.segments ?? [];
  const allVips = snapshot.value.virtualAddresses ?? [];
  const certificates = snapshot.value.pki?.certificates ?? [];
  const zoneName = new Map((snapshot.value.zones ?? []).map((z) => [z.id, z.name]));
  const zoneColors = zoneColorMap(snapshot.value.zones ?? []);
  const active = draft ?? metricsDraftOf(saved);
  // Unsaved edits stay reachable when another session deletes the listener.
  const showForm = Boolean(current) || configuring || dirty;
  const noManagement = !snapshot.value.management?.segment;
  const stored = storedSecret(saved, active.method);
  const secretField = active.method === 'basic' ? 'password' : 'token';
  const showSecret = !stored || replacing || Boolean(active[secretField]);

  const segmentById = new Map(segments.map((s) => [s.id, s]));
  const danglingSegments = active.segments.filter((id) => !segmentById.has(id));
  const vipById = new Map(allVips.map((v) => [v.id, v]));
  const vips = allVips.filter((v) => isSingleVirtualAddress(v) || active.virtualAddresses.includes(v.id));
  const danglingVips = active.virtualAddresses.filter((id) => !vipById.has(id));

  const certificateOptions = certificates.map((c) => ({ value: c.id, label: c.subject ? `${c.name} (${c.subject})` : c.name }));
  if (active.certificate && !certificateOptions.some((o) => o.value === active.certificate)) {
    certificateOptions.push({ value: active.certificate, label: t('metrics.missing', { id: active.certificate }) });
  }

  const urls = metricsUrls(saved, segments, allVips);
  const dynamicSegments = saved?.enabled ? (saved.segments ?? []).filter((id) => metricsHosts({ segments: [id] }, segments, allVips).length === 0) : [];

  const patch = (change: Partial<MetricsDraft>) => {
    setDraft({ ...active, ...change });
    setDirty(true);
  };
  const toggle = (field: 'segments' | 'virtualAddresses', id: string, checked: boolean) =>
    patch({ [field]: checked ? [...new Set([...active[field], id])] : active[field].filter((x) => x !== id) });

  function reset() {
    setDraft(metricsDraftOf(saved));
    setBaseVersion(serverVersion);
    setDirty(false);
    setReplacing(false);
    setErrors(new Map());
    setFailure('');
    if (!current) setConfiguring(false);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy) return;
    const found = checkMetrics(active, saved);
    if (found.size > 0) {
      setErrors(found);
      setFailure('');
      setErrorFocusTick((n) => n + 1);
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const result = await api.saveMetrics(metricsPayload(active, saved), baseVersion);
      if (!mounted.current) return;
      setSavedOverride({ value: result, afterSeq: readSeq.current });
      setDraft(metricsDraftOf(result.value));
      setBaseVersion(result.version);
      setDirty(false);
      setReplacing(false);
      setConfiguring(false);
      onSaved();
      await resource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!mounted.current) return;
      const fields = metricsErrors(error);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('metrics.what')));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  const segmentAddresses = (s: Segment) => [...(s.addressing?.ipv4?.addresses ?? []), ...(s.addressing?.ipv6?.addresses ?? [])].join(', ');

  return (
    <Stack className="details">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Group gap="xs" align="center">
            <Title order={2}>{t('metrics.title')}</Title>
            {saved?.enabled ? <Badge variant="dot" color="green">{t('metrics.state.enabled')}</Badge>
              : current ? <Badge variant="dot" color="gray">{t('metrics.state.disabled')}</Badge>
                : configuring ? <Badge variant="dot" color="blue">{t('metrics.state.configuring')}</Badge>
                  : <Badge variant="dot" color="gray">{t('metrics.state.off')}</Badge>}
          </Group>
          <Text c="dimmed">{t('metrics.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('common.refresh')}</Button>
      </Group>

      {resource.error && connected && <Alert color="red" role="alert" title={t('metrics.requestFailed')}>{resource.error}</Alert>}
      {remoteChanged && (
        <Alert color="yellow" role="status" title={t('metrics.remote.title')}>
          {current ? t('metrics.remote.newer') : t('metrics.remote.deleted')}
        </Alert>
      )}

      {!showForm ? (
        <Paper component="section" withBorder p="md" aria-labelledby="metrics-off">
          <Stack gap="sm" align="flex-start">
            <Title order={3} size="h5" id="metrics-off">{t('metrics.off.title')}</Title>
            <Text size="sm" c="dimmed">{t('metrics.off.description')}</Text>
            {canWrite && <Button onClick={() => { setConfiguring(true); setDraft(metricsDraftOf(null)); setBaseVersion(serverVersion); setDirty(true); }}>{t('metrics.off.setUp')}</Button>}
          </Stack>
        </Paper>
      ) : (
        <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
          <Stack>
            {!current && <Text size="sm" c="dimmed">{t('metrics.draftNote')}</Text>}
            {failure && <Alert ref={failureRef} color="red" role="alert" title={t('metrics.saveFailed')}>{failure}</Alert>}
            {noManagement && active.enabled && (
              <Alert color="yellow" role="status" title={t('metrics.management.title')}>
                {t('metrics.management.body')}
              </Alert>
            )}
            <Fieldset variant="unstyled" disabled={!canWrite || busy}>
              <Stack>
                <Paper component="section" withBorder p="md" aria-labelledby="metrics-service">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="metrics-service">{t('metrics.service.title')}</Title>
                    <Switch label={t('metrics.service.enable')} checked={active.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
                    <Switch label={t('metrics.service.node')} description={t('metrics.service.nodeHelp')} checked={active.nodeExporter}
                      error={errors.get('nodeExporter')} onChange={(e) => patch({ nodeExporter: e.currentTarget.checked })} />
                    {errors.get('enabled') && <Text size="xs" className="error-text" role="alert">{errors.get('enabled')}</Text>}
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="metrics-listen">
                  <Stack gap="xs">
                    <Title order={3} size="h5" id="metrics-listen">{t('metrics.listen.title')}</Title>
                    <Text size="xs" c="dimmed">{t('metrics.listen.help')}</Text>
                    {errors.get('segments') && <Text size="xs" className="error-text" role="alert">{errors.get('segments')}</Text>}
                    {segments.length === 0 && danglingSegments.length === 0 && (
                      <Text size="sm" c="dimmed">{t('metrics.listen.noSegment.before')}<Anchor component={Link} to="/network/interfaces">{t('nav.network.interfaces')}</Anchor>{t('metrics.listen.noSegment.after')}</Text>
                    )}
                    {segments.map((s) => (
                      <Group key={s.id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                        <Checkbox
                          checked={active.segments.includes(s.id)}
                          aria-label={`${s.name} (${zoneName.get(s.zone) ?? s.zone})`}
                          onChange={(e) => toggle('segments', s.id, e.currentTarget.checked)}
                          label={
                            <Group gap="xs" wrap="wrap">
                              <Text fw={600} size="sm">{s.name}</Text>
                              <ZoneBadge name={zoneName.get(s.zone) ?? s.zone} color={zoneColors.get(s.zone)} />
                            </Group>
                          }
                        />
                        <Text size="xs" c="dimmed" ff="monospace">{segmentAddresses(s) || t('metrics.listen.dynamic')}</Text>
                      </Group>
                    ))}
                    {danglingSegments.map((id) => (
                      <Group key={id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                        <Checkbox checked onChange={(e) => toggle('segments', id, e.currentTarget.checked)} label={<Text fw={600} size="sm" ff="monospace">{id}</Text>} />
                        <Text size="xs" className="warning-text">{t('metrics.listen.missing')}</Text>
                      </Group>
                    ))}
                    {(vips.length > 0 || danglingVips.length > 0) && (
                      <Stack gap="xs" mt="xs">
                        <Text size="sm" fw={600}>{t('metrics.vips.title')}</Text>
                        <Text size="xs" c="dimmed">{t('metrics.vips.help')}</Text>
                        {errors.get('virtualAddresses') && <Text size="xs" className="error-text" role="alert">{errors.get('virtualAddresses')}</Text>}
                        {vips.map((vip) => {
                          const kind = virtualAddressKind(vip);
                          return (
                            <Group key={vip.id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                              <Checkbox checked={active.virtualAddresses.includes(vip.id)} onChange={(e) => toggle('virtualAddresses', vip.id, e.currentTarget.checked)}
                                label={<Text fw={600} size="sm">{vip.name}</Text>} />
                              <Group gap="xs" wrap="wrap">
                                <Text size="xs" c="dimmed" ff="monospace">{vip.address}</Text>
                                {kind !== 'address' && <Text size="xs" className="warning-text">{t('metrics.vips.cannotListen', { kind: virtualAddressKindLabel[kind] })}</Text>}
                              </Group>
                            </Group>
                          );
                        })}
                        {danglingVips.map((id) => (
                          <Group key={id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                            <Checkbox checked onChange={(e) => toggle('virtualAddresses', id, e.currentTarget.checked)} label={<Text fw={600} size="sm" ff="monospace">{id}</Text>} />
                            <Text size="xs" className="warning-text">{t('metrics.vips.missing')}</Text>
                          </Group>
                        ))}
                      </Stack>
                    )}
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="metrics-http">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="metrics-http">{t('metrics.http.title')}</Title>
                    <TextInput label={t('metrics.http.port')} classNames={mono} inputMode="numeric" w={160} value={active.port} error={errors.get('port')}
                      onChange={(e) => patch({ port: e.currentTarget.value })} />
                    <Select
                      label={t('metrics.http.certificate')}
                      description={t('metrics.http.certificateHelp')}
                      placeholder={t('metrics.http.plain')}
                      searchable
                      clearable
                      data={certificateOptions}
                      value={active.certificate || null}
                      error={errors.get('certificate')}
                      onChange={(value) => patch({ certificate: value ?? '' })}
                    />
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="metrics-auth">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="metrics-auth">{t('metrics.auth.title')}</Title>
                    <SegmentedControl
                      aria-label={t('metrics.auth.title')}
                      value={active.method}
                      onChange={(value) => { setReplacing(false); patch({ method: value as MetricsAuthMethod }); }}
                      data={[
                        { value: 'basic', label: t('metrics.auth.basic') },
                        { value: 'bearer', label: t('metrics.auth.bearer') },
                        { value: 'none', label: t('metrics.auth.none') },
                      ]}
                    />
                    {errors.get('method') && <Text size="xs" className="error-text" role="alert">{errors.get('method')}</Text>}
                    {active.method === 'basic' && (
                      <TextInput label={t('metrics.auth.username')} classNames={mono} autoComplete="off" value={active.username} error={errors.get('username')}
                        onChange={(e) => patch({ username: e.currentTarget.value })} />
                    )}
                    {active.method !== 'none' && stored && !showSecret && (
                      <Group gap="xs" align="center">
                        <Badge variant="light" color="green">{active.method === 'basic' ? t('metrics.auth.passwordSet') : t('metrics.auth.tokenSet')}</Badge>
                        {canWrite && <Button size="compact-xs" variant="subtle" onClick={() => setReplacing(true)}>{t('metrics.auth.replace')}</Button>}
                      </Group>
                    )}
                    {active.method === 'basic' && showSecret && (
                      <PasswordInput label={t('common.password')} autoComplete="new-password" value={active.password} error={errors.get('password')}
                        description={stored ? t('metrics.auth.keepHelp') : undefined} onChange={(e) => patch({ password: e.currentTarget.value })} />
                    )}
                    {active.method === 'bearer' && showSecret && (
                      <Group align="flex-end" gap="xs" wrap="wrap">
                        <TextInput className="grow" label={t('metrics.auth.token')} classNames={mono} autoComplete="off" value={active.token} error={errors.get('token')}
                          description={stored ? t('metrics.auth.keepHelp') : t('metrics.auth.tokenHelp')} onChange={(e) => patch({ token: e.currentTarget.value })} />
                        {canWrite && <Button variant="default" onClick={() => patch({ token: newMetricsToken() })}>{t('metrics.auth.generate')}</Button>}
                        {active.token && (
                          <CopyButton value={active.token}>
                            {({ copied, copy }) => <Button variant="default" onClick={copy}>{copied ? t('common.copied') : t('common.copy')}</Button>}
                          </CopyButton>
                        )}
                      </Group>
                    )}
                    {active.method === 'none' && (
                      <Alert color="yellow" role="status" title={t('metrics.auth.noneTitle')}>{t('metrics.auth.noneBody')}</Alert>
                    )}
                  </Stack>
                </Paper>
              </Stack>
            </Fieldset>
            {canWrite && (
              <Group justify="flex-end" gap="xs">
                {(dirty || !current) && <Button variant="default" disabled={busy} onClick={reset}>{current ? t('common.reset') : t('common.cancel')}</Button>}
                <Button type="submit" loading={busy} disabled={Boolean(current) && !dirty}>{t('common.save')}</Button>
              </Group>
            )}
          </Stack>
        </form>
      )}

      {current && (
        <Paper component="section" withBorder p="md" aria-labelledby="metrics-urls">
          <Stack gap="xs">
            <Title order={3} size="h5" id="metrics-urls">{t('metrics.urls.title')}</Title>
            <Text size="xs" c="dimmed">{t('metrics.urls.help')}</Text>
            {!saved?.enabled ? <Text size="sm" c="dimmed">{t('metrics.urls.disabled')}</Text>
              : !saved.nodeExporter ? <Text size="sm" c="dimmed">{t('metrics.urls.nothing')}</Text>
                : urls.map((url) => (
                  <Group key={url} gap="xs" wrap="nowrap">
                    <Text size="sm" ff="monospace" className="grow">{url}</Text>
                    <CopyButton value={url}>
                      {({ copied, copy }) => (
                        <Button size="compact-xs" variant="subtle" aria-label={t('metrics.urls.copy', { url })} onClick={copy}>{copied ? t('common.copied') : t('common.copy')}</Button>
                      )}
                    </CopyButton>
                  </Group>
                ))}
            {saved?.enabled && saved.nodeExporter && dynamicSegments.length > 0 && (
              <Text size="xs" c="dimmed">{t('metrics.urls.dynamic', { segments: dynamicSegments.map((id) => segmentById.get(id)?.name ?? id).join(', ') })}</Text>
            )}
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
