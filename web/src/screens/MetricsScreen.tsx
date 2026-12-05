import {
  AccordionChevron, Alert, Anchor, Badge, Button, Checkbox, Collapse, CopyButton, Fieldset, Group, List, Loader, Paper, PasswordInput, SegmentedControl,
  Stack, Switch, Text, TextInput, Title, UnstyledButton,
} from '@mantine/core';
import { Fragment, useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import {
  addonMetricPath, checkMetrics, metricsDraftOf, metricsErrors, metricsOrigins, metricsPayload, metricsUrls, newMetricsToken, runtimeSegments, segmentHosts, urlParts,
  storedSecret, type MetricsDraft,
} from '../metricsEdit';
import type { AddonSummary, MetricsAuthMethod, MetricsService, SavedObject, Session, Snapshot } from '../types';
import { useConnected, useResource } from '../useResource';
import { isSingleVirtualAddress, virtualAddressKind, virtualAddressKindLabel } from '../virtualIps';
import { zoneColorMap } from '../zones';
import { CertificateSelect } from './CertificateSelect';
import { ZoneBadge } from './ZoneBadge';

interface MetricsScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };

// breakable is a URL that may break only after its scheme and its path's slashes (urlParts).
const breakable = (url: string) => urlParts(url).map((part, i) => <Fragment key={i}>{i > 0 && <wbr />}{part}</Fragment>);

export function MetricsScreen({ api, session, onSaved, onSessionLost }: MetricsScreenProps) {
  const connected = useConnected();
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadAddons = session.capabilities.includes('addons.read');

  const readSeq = useRef(0);
  const load = useCallback(async () => {
    const seq = ++readSeq.current;
    // The add-on list only adds rows to the add-on metrics: without it the page still shows the rest,
    // but a lost session still ends the page like any other read.
    const [snapshot, metrics, addons] = await Promise.all([
      api.config(), api.metrics(), canReadAddons ? api.addons().then((list) => list.items, (error) => {
        if (error instanceof ApiError && error.status === 401) throw error;
        return null;
      }) : null,
    ]);
    return { snapshot, metrics, addons, seq };
  }, [api, canReadAddons]);
  const resource = useResource(load, onSessionLost);
  const [addonsOpen, setAddonsOpen] = useState(false);

  const [seen, setSeen] = useState<{ snapshot: Snapshot; metrics: SavedObject<MetricsService> | null; addons: AddonSummary[] | null; seq: number } | undefined>();
  // What a save answered, until a read started after it supersedes it.
  const [savedOverride, setSavedOverride] = useState<{ value: SavedObject<MetricsService>; afterSeq: number } | undefined>();
  const [draft, setDraft] = useState<MetricsDraft | null>(null);
  const [baseVersion, setBaseVersion] = useState('0');
  const [dirty, setDirty] = useState(false);
  const [configuring, setConfiguring] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const form = formRef.current;
    // A field marks itself invalid; a checkbox group or the method's control shows its error as an alert after it.
    const first = form?.querySelector<HTMLElement>('[aria-invalid="true"], [role="group"] ~ [role="alert"], [role="radiogroup"] ~ [role="alert"]');
    (first ?? form?.querySelector<HTMLElement>('[role="alert"]'))?.scrollIntoView?.({ block: 'center' });
    const field = first?.matches('[role="alert"]') ? first.parentElement?.querySelector<HTMLElement>('[role="group"] input:not(:disabled), [role="radiogroup"] input:checked') : first;
    field?.focus();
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
  const zones = snapshot.value.zones ?? [];
  const allVips = snapshot.value.virtualAddresses ?? [];
  const certificates = snapshot.value.pki?.certificates ?? [];
  const zoneName = new Map(zones.map((z) => [z.id, z.name]));
  const zoneColors = zoneColorMap(zones);
  const managementSegment = snapshot.value.management?.segment ?? '';
  const active = draft ?? metricsDraftOf(saved);
  // Unsaved edits stay reachable when another session deletes the listener.
  const showForm = Boolean(current) || configuring || dirty;
  const noManagement = !managementSegment;
  const stored = storedSecret(saved, active.method);
  const token = active.token.trim();
  const typedSecret = active.method === 'basic' ? active.password : token;
  // Read-only users get the stored secret's state, not instructions to change it.
  const storedState = stored === 'set' ? t(active.method === 'basic' ? 'metrics.auth.passwordStored' : 'metrics.auth.tokenStored')
    : stored === 'unresolved' ? t('metrics.auth.unresolvedTitle') : undefined;

  // Saved and ticked ids both stay listed, so a deleted one can be unchecked.
  const listed = (field: 'segments' | 'virtualAddresses') => [...new Set([...(saved?.[field] ?? []), ...active[field]])];
  const segmentIds = new Set(segments.map((s) => s.id));
  const danglingSegments = listed('segments').filter((id) => !segmentIds.has(id));
  const vipIds = new Set(allVips.map((v) => v.id));
  const vips = allVips.filter((v) => isSingleVirtualAddress(v) || listed('virtualAddresses').includes(v.id));
  const danglingVips = listed('virtualAddresses').filter((id) => !vipIds.has(id));

  const serving = Boolean(saved?.enabled && saved.nodeExporter);
  const urls = metricsUrls(saved, segments, allVips);
  // Add-on metrics are served whenever the listener is enabled, so its run-time addresses answer then too.
  const dynamicSegments = saved?.enabled ? runtimeSegments(saved, segments) : [];
  // Add-on URLs name the first fixed host only: the node URLs above list every host, and the paths are the same on each.
  const origins = metricsOrigins(saved, segments, allVips);
  const origin = origins[0] ?? '';
  // Installed add-ons with declared metrics; odd entries (no slug, no metric name) are left out.
  const addonRows = resource.data.addons?.flatMap((a) => {
    const metrics = (Array.isArray(a.metrics) ? a.metrics : []).filter((m) => typeof m?.name === 'string' && m.name);
    return a.installed && a.slug && metrics.length ? [{ addon: a, metrics }] : [];
  });
  const addonMetricCount = 1 + (addonRows ?? []).reduce((n, r) => n + r.metrics.length, 0);
  // With no fixed host to name, an add-on row is its path alone.
  const urlRow = (url: string) => (
    <Group gap="xs" wrap="nowrap">
      <Text size="sm" ff="monospace" className="grow metrics-url">{breakable(url)}</Text>
      <CopyButton value={url}>
        {({ copied, copy }) => (
          <Button size="compact-xs" variant="subtle" className="no-shrink" aria-label={copied ? undefined : t('metrics.urls.copy', { url })} onClick={copy}>{copied ? t('common.copied') : t('common.copy')}</Button>
        )}
      </CopyButton>
    </Group>
  );

  const patch = (change: Partial<MetricsDraft>) => {
    setDraft({ ...active, ...change });
    setDirty(true);
    setNotice('');
  };

  function reset() {
    setDraft(metricsDraftOf(saved));
    setBaseVersion(serverVersion);
    setDirty(false);
    setErrors(new Map());
    setFailure('');
    setNotice('');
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
    setNotice('');
    try {
      const result = await api.saveMetrics(metricsPayload(active, saved), baseVersion);
      if (!mounted.current) return;
      setSavedOverride({ value: result, afterSeq: readSeq.current });
      setDraft(metricsDraftOf(result.value));
      setBaseVersion(result.version);
      setDirty(false);
      setConfiguring(false);
      setNotice(t('metrics.saved'));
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
            {canWrite && <Button onClick={() => { setConfiguring(true); setDraft(metricsDraftOf(null, managementSegment)); setBaseVersion(serverVersion); setDirty(true); setNotice(''); }}>{t('metrics.off.setUp')}</Button>}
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
                    <Switch label={t('metrics.service.enable')} checked={active.enabled} error={errors.get('enabled')} aria-invalid={errors.has('enabled') || undefined}
                      onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
                    <Switch label={t('metrics.service.node')} description={t('metrics.service.nodeHelp')} checked={active.nodeExporter}
                      error={errors.get('nodeExporter')} aria-invalid={errors.has('nodeExporter') || undefined} onChange={(e) => patch({ nodeExporter: e.currentTarget.checked })} />
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="metrics-listen">
                  <Stack gap="xs">
                    <Title order={3} size="h5" id="metrics-listen">{t('metrics.listen.title')}</Title>
                    <Checkbox.Group label={t('metrics.listen.title')} labelProps={{ className: 'visually-hidden' }} description={t('metrics.listen.help')} value={active.segments}
                      error={errors.get('segments')} errorProps={{ role: 'alert' }} onChange={(ids) => patch({ segments: ids })}>
                      <Stack gap="xs" mt="xs">
                        {segments.length === 0 && danglingSegments.length === 0 && (
                          <Text size="sm" c="dimmed">{t('metrics.listen.noSegment.before')}<Anchor component={Link} to="/network/interfaces">{t('nav.network.interfaces')}</Anchor>{t('metrics.listen.noSegment.after')}</Text>
                        )}
                        {segments.map((s) => {
                          const { addresses, dynamic } = segmentHosts(s);
                          return (
                            <Group key={s.id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                              <Checkbox
                                value={s.id}
                                aria-label={`${s.name} (${zoneName.get(s.zone) ?? s.zone})`}
                                label={
                                  <Group gap="xs" wrap="wrap">
                                    <Text fw={600} size="sm">{s.name}</Text>
                                    <ZoneBadge name={zoneName.get(s.zone) ?? s.zone} color={zoneColors.get(s.zone)} />
                                  </Group>
                                }
                              />
                              {(addresses.length > 0 || dynamic) && (
                                <Group gap="xs" wrap="wrap">
                                  {addresses.length > 0 && <Text size="xs" c="dimmed" ff="monospace" className="metrics-url">{addresses.join(', ')}</Text>}
                                  {dynamic && <Text size="xs" c="dimmed">{t('metrics.listen.dynamic')}</Text>}
                                </Group>
                              )}
                            </Group>
                          );
                        })}
                        {danglingSegments.map((id) => (
                          <Group key={id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                            <Checkbox value={id} aria-label={t('metrics.missing', { id })} label={<Text fw={600} size="sm" ff="monospace">{id}</Text>} />
                            <Text size="xs" className="warning-text">{t('metrics.listen.missing')}</Text>
                          </Group>
                        ))}
                      </Stack>
                    </Checkbox.Group>
                    {(vips.length > 0 || danglingVips.length > 0) && (
                      <Checkbox.Group
                        mt="xs"
                        label={t('metrics.vips.title')}
                        description={t('metrics.vips.help')}
                        value={active.virtualAddresses}
                        error={errors.get('virtualAddresses')}
                        errorProps={{ role: 'alert' }}
                        onChange={(ids) => patch({ virtualAddresses: ids })}
                      >
                        <Stack gap="xs" mt="xs">
                          {vips.map((vip) => {
                            const kind = virtualAddressKind(vip);
                            return (
                              <Group key={vip.id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                                <Checkbox value={vip.id} aria-label={t('metrics.vips.option', { name: vip.name, address: vip.address })}
                                  label={<Text fw={600} size="sm">{vip.name}</Text>} />
                                <Group gap="xs" wrap="wrap">
                                  <Text size="xs" c="dimmed" ff="monospace" className="metrics-url">{vip.address}</Text>
                                  {kind !== 'address'
                                    ? <Text size="xs" className="warning-text">{t('metrics.vips.cannotListen', { kind: virtualAddressKindLabel[kind] })}</Text>
                                    : !isSingleVirtualAddress(vip) && <Text size="xs" className="warning-text">{t('metrics.vips.blockCannotListen')}</Text>}
                                </Group>
                              </Group>
                            );
                          })}
                          {danglingVips.map((id) => (
                            <Group key={id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                              <Checkbox value={id} aria-label={t('metrics.missing', { id })} label={<Text fw={600} size="sm" ff="monospace">{id}</Text>} />
                              <Text size="xs" className="warning-text">{t('metrics.vips.missing')}</Text>
                            </Group>
                          ))}
                        </Stack>
                      </Checkbox.Group>
                    )}
                    <Text size="xs">
                      <Anchor component={Link} to="/network/virtual-ips" size="xs">{canWrite ? t('metrics.vips.manage') : t('metrics.vips.view')}</Anchor>
                    </Text>
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="metrics-http">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="metrics-http">{t('metrics.http.title')}</Title>
                    <TextInput label={t('metrics.http.port')} classNames={mono} styles={{ wrapper: { maxWidth: '12rem' } }} inputMode="numeric" value={active.port} error={errors.get('port')}
                      onChange={(e) => patch({ port: e.currentTarget.value })} />
                    <CertificateSelect
                      label={t('metrics.http.certificate')}
                      description={t('metrics.http.certificateHelp')}
                      placeholder={t('metrics.http.plain')}
                      clearable
                      canManage={session.capabilities.includes('certificates.manage')}
                      certificates={certificates}
                      value={active.certificate}
                      error={errors.get('certificate')}
                      onChange={(id) => patch({ certificate: id })}
                    />
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="metrics-auth">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="metrics-auth">{t('metrics.auth.title')}</Title>
                    <SegmentedControl
                      aria-label={t('metrics.auth.title')}
                      value={active.method}
                      onChange={(value) => patch({ method: value as MetricsAuthMethod })}
                      data={[
                        { value: 'basic', label: t('metrics.auth.basic') },
                        { value: 'bearer', label: t('metrics.auth.bearer') },
                        { value: 'none', label: t('metrics.auth.none') },
                      ]}
                    />
                    {errors.get('method') && <Text size="xs" className="error-text" role="alert">{errors.get('method')}</Text>}
                    {active.method === 'basic' && (
                      <TextInput label={t('metrics.auth.username')} classNames={mono} autoComplete="off" maxLength={64} value={active.username} error={errors.get('username')}
                        onChange={(e) => patch({ username: e.currentTarget.value })} />
                    )}
                    {canWrite && stored === 'unresolved' && !typedSecret && (
                      <Alert color="orange" role="status" title={t('metrics.auth.unresolvedTitle')}>
                        {active.method === 'basic' ? t('metrics.auth.unresolvedPassword') : t('metrics.auth.unresolvedToken')}
                      </Alert>
                    )}
                    {active.method === 'basic' && (
                      <PasswordInput label={t('common.password')} autoComplete="new-password" value={active.password} error={errors.get('password')}
                        description={!canWrite ? storedState : stored === 'set' ? t('metrics.auth.keepHelp') : undefined} onChange={(e) => patch({ password: e.currentTarget.value })} />
                    )}
                    {active.method === 'bearer' && (
                      <TextInput label={t('metrics.auth.token')} classNames={mono} autoComplete="off" value={active.token} error={errors.get('token')}
                        description={!canWrite ? storedState : stored === 'set' && !token ? t('metrics.auth.keepHelp') : t('metrics.auth.tokenHelp')}
                        onChange={(e) => patch({ token: e.currentTarget.value })}
                        // The buttons sit beside the input box itself, so an error below it does not misalign them; on a phone
                        // they go under the error.
                        className="field-actions"
                        inputContainer={(input) => (
                          <Group gap="xs" wrap="nowrap" align="center" className="field-actions-row">
                            <div className="grow" style={{ minWidth: 0 }}>{input}</div>
                            {(canWrite || token) && (
                              <Group gap="xs" wrap="wrap" className="no-shrink">
                                {canWrite && <Button variant="default" onClick={() => patch({ token: newMetricsToken() })}>{t('metrics.auth.generate')}</Button>}
                                {token && (
                                  <CopyButton value={token}>
                                    {({ copied, copy }) => (
                                      <Button variant="default" aria-label={copied ? undefined : t('metrics.auth.copyToken')} onClick={copy}>
                                        {copied ? t('common.copied') : t('common.copy')}
                                      </Button>
                                    )}
                                  </CopyButton>
                                )}
                              </Group>
                            )}
                          </Group>
                        )} />
                    )}
                    {active.method !== 'none' && !active.certificate && (
                      <Alert color="yellow" role="status" title={t('metrics.auth.cleartextTitle')}>{t('metrics.auth.cleartextBody')}</Alert>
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
            {notice && <Alert role="status">{notice}</Alert>}
          </Stack>
        </form>
      )}

      {current && (
        <Paper component="section" withBorder p="md" aria-labelledby="metrics-urls">
          <Stack gap="xs">
            <Title order={3} size="h5" id="metrics-urls">{t('metrics.urls.title')}</Title>
            <Text size="xs" c="dimmed">{t('metrics.urls.help')}</Text>
            {!saved?.enabled ? <Text size="sm" c="dimmed">{t('metrics.urls.disabled')}</Text>
              : !serving ? <Text size="sm" c="dimmed">{t('metrics.urls.nothing')}</Text>
                : urls.map((url) => <div key={url}>{urlRow(url)}</div>)}
            {saved?.enabled && !origin && <Text size="sm" c="dimmed">{t('metrics.urls.none')}</Text>}
            {dynamicSegments.length > 0 && (
              <>
                <Text size="xs" c="dimmed">{t('metrics.urls.dynamic', { count: dynamicSegments.length })}</Text>
                <List size="xs" c="dimmed">
                  {dynamicSegments.map((s) => <List.Item key={s.id}>{s.name}</List.Item>)}
                </List>
              </>
            )}
            {saved?.enabled && (
              <section aria-labelledby="metrics-addons">
                <Group justify="space-between" mt="xs">
                  <Title order={4} size="h6" id="metrics-addons">
                    <UnstyledButton className="section-toggle" aria-expanded={addonsOpen} aria-controls="metrics-addons-body" onClick={() => setAddonsOpen((o) => !o)}>
                      <AccordionChevron aria-hidden />
                      <span>{t('metrics.addons.title')}</span>
                    </UnstyledButton>
                  </Title>
                  {addonRows && <Badge variant="light" color="gray" className="tabular">{t('metrics.addons.count', { count: addonMetricCount })}</Badge>}
                </Group>
                <Collapse expanded={addonsOpen} id="metrics-addons-body">
                  <Stack gap="xs" pt="xs">
                    <div>
                      <Text size="sm">{t('metrics.addons.resources')}</Text>
                      {urlRow(`${origin}/addons/metrics`)}
                    </div>
                    {!addonRows && <Text size="sm" c="dimmed">{canReadAddons ? t('metrics.addons.unavailable') : t('metrics.addons.noAccess')}</Text>}
                    {addonRows?.length === 0 && <Text size="sm" c="dimmed">{t('metrics.addons.none')}</Text>}
                    {addonRows?.map(({ addon, metrics }) => {
                      const addonName = (typeof addon.name === 'string' && addon.name.trim()) || addon.slug;
                      return (
                        <Stack key={addon.slug} gap={4}>
                          <Group gap="xs">
                            <Text size="sm" fw={500}>{addonName}</Text>
                            {addon.runtime?.activeState !== 'active' && <Badge variant="light" color="yellow">{t('metrics.addons.stopped')}</Badge>}
                          </Group>
                          {metrics.map((m) => {
                            // A metric named as its add-on is (Vector's "vector") goes by the add-on's name alone.
                            const title = (typeof m.title === 'string' && m.title.trim()) || m.name.trim();
                            return (
                              <div key={m.name}>
                                {title.toLowerCase() !== addonName.toLowerCase() && <Text size="xs" c="dimmed">{title}</Text>}
                                {urlRow(origin + addonMetricPath(addon.slug, m.name))}
                              </div>
                            );
                          })}
                        </Stack>
                      );
                    })}
                    {origins.length > 1 && (
                      <div>
                        <Text size="xs" c="dimmed">{t('metrics.addons.otherHosts')}</Text>
                        <List size="sm">
                          {origins.slice(1).map((o) => <List.Item key={o}><Text size="sm" ff="monospace" className="metrics-url">{breakable(o)}</Text></List.Item>)}
                        </List>
                      </div>
                    )}
                  </Stack>
                </Collapse>
              </section>
            )}
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
