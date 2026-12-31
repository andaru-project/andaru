import {
  Alert, Anchor, Badge, Button, Checkbox, Fieldset, Group, Loader, Paper, SegmentedControl, Select, Stack, Switch, Table, Text, TextInput, Title,
} from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, actionFailure, saveFailure } from '../api';
import { bytes } from '../format';
import { engineText, t } from '../i18n';
import type { LeaseView, SavedObject, Segment, Session, Snapshot, UpnpService, UpnpStatus } from '../types';
import {
  checkUpnp, isUpnpExternal, isUpnpListener, newUpnpRule, upnpDraftOf, upnpErrors, upnpPayload, type UpnpAddressMode, type UpnpDraft, type UpnpRuleDraft,
} from '../upnpEdit';
import { useConnected, useResource, useVisiblePoll } from '../useResource';
import { zoneColorMap } from '../zones';
import { ReloadButton } from './ReloadButton';
import { SaveAlert } from './SaveAlert';
import { ZoneBadge } from './ZoneBadge';

interface UpnpScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };
const statusPollMilliseconds = 15_000;
// Example values, typed as is in any language.
const examples = { publicAddress: '203.0.113.10', network: '192.168.1.0/24', ports: '1024-65535' };

export function UpnpScreen({ api, session, onSaved, onSessionLost }: UpnpScreenProps) {
  const connected = useConnected();
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('status.read');
  const canClear = session.capabilities.includes('configuration.apply');

  const readSeq = useRef(0);
  const load = useCallback(async () => {
    const seq = ++readSeq.current;
    const [snapshot, upnp] = await Promise.all([api.config(), api.upnp()]);
    return { snapshot, upnp, seq };
  }, [api]);
  const resource = useResource(load, onSessionLost);

  const loadStatus = useCallback(async (): Promise<{ status: UpnpStatus; leases: LeaseView } | null> => {
    if (!canReadStatus) return null;
    // Lease host names say who holds a mapping; without them the address still does.
    const [status, leases] = await Promise.all([api.upnpStatus(), api.leases().catch((): LeaseView => ({ v4: [], v6: [] }))]);
    return { status, leases };
  }, [api, canReadStatus]);
  const statusResource = useResource(loadStatus, onSessionLost);
  useVisiblePoll(statusResource.refresh, statusPollMilliseconds, canReadStatus);

  const [seen, setSeen] = useState<{ snapshot: Snapshot; upnp: SavedObject<UpnpService> | null; seq: number } | undefined>();
  // What a save answered, until a read started after it supersedes it.
  const [savedOverride, setSavedOverride] = useState<{ value: SavedObject<UpnpService>; afterSeq: number } | undefined>();
  const [draft, setDraft] = useState<UpnpDraft | null>(null);
  const [baseVersion, setBaseVersion] = useState('0');
  const [dirty, setDirty] = useState(false);
  const [configuring, setConfiguring] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [cleared, setCleared] = useState(false);
  const [clearFailure, setClearFailure] = useState('');
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);
  const keepRef = useRef<HTMLButtonElement>(null);
  const clearRef = useRef<HTMLButtonElement>(null);
  const restoreClearFocus = useRef(false);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"], [role="alert"]');
    invalid?.scrollIntoView?.({ block: 'center' });
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errorFocusTick]);
  useEffect(() => {
    if (confirmClear) keepRef.current?.focus();
    else if (restoreClearFocus.current) {
      restoreClearFocus.current = false;
      clearRef.current?.focus();
    }
  }, [confirmClear]);

  if (resource.data !== seen && !busy) {
    setSeen(resource.data);
    if (resource.data && (!savedOverride || resource.data.seq > savedOverride.afterSeq)) {
      if (savedOverride) setSavedOverride(undefined);
      if (!dirty) {
        setDraft(upnpDraftOf(resource.data.upnp?.value, resource.data.snapshot.value.segments, resource.data.snapshot.value.links));
        setBaseVersion(resource.data.upnp?.version ?? '0');
      }
    }
  }
  const serviceActive = statusResource.data?.status.serviceActive ?? false;
  if (confirmClear && !serviceActive && !statusResource.error) setConfirmClear(false);

  if (!resource.data) {
    return resource.error
      ? <Stack><Title order={2}>{t('upnp.title')}</Title><Alert color="red" role="alert" title={t('upnp.requestFailed')}><Stack gap="xs"><Text size="sm">{resource.error}</Text><Group><ReloadButton resource={resource} /></Group></Stack></Alert></Stack>
      : <Loader aria-label={t('upnp.loading')} />;
  }

  const { snapshot } = resource.data;
  const current = savedOverride ? savedOverride.value : resource.data.upnp;
  const serverVersion = current?.version ?? '0';
  const remoteChanged = dirty && serverVersion !== baseVersion;
  const { segments, links, zones } = snapshot.value;
  const active = draft ?? upnpDraftOf(current?.value, segments, links);
  const zoneName = new Map(zones.map((z) => [z.id, z.name]));
  const zoneColors = zoneColorMap(zones);
  const externals = segments.filter((s) => isUpnpExternal(s, links) || s.id === active.externalSegment);
  const listeners = segments.filter((s) => isUpnpListener(s, links) || active.listenSegments.includes(s.id));
  // Unsaved edits stay reachable when another session deletes the service.
  const showForm = Boolean(current) || configuring || dirty;
  const noManagement = !snapshot.value.management?.segment;

  const patch = (change: Partial<UpnpDraft>) => {
    setDraft({ ...active, ...change });
    setDirty(true);
    setNotice('');
  };
  const patchRule = (i: number, change: Partial<UpnpRuleDraft>) => patch({ acl: active.acl.map((r, j) => (j === i ? { ...r, ...change } : r)) });
  // Rule errors are keyed by position: once rules move, they no longer name the right row.
  const reorderRules = (acl: UpnpRuleDraft[]) => {
    setErrors((prev) => new Map([...prev].filter(([key]) => !key.startsWith('acl/'))));
    patch({ acl });
  };
  const moveRule = (i: number, by: number) => {
    const acl = [...active.acl];
    [acl[i], acl[i + by]] = [acl[i + by], acl[i]];
    reorderRules(acl);
  };

  function reset() {
    setDraft(upnpDraftOf(current?.value, segments, links));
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
    const found = checkUpnp(active);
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
      const result = await api.saveUpnp(upnpPayload(active), baseVersion);
      if (!mounted.current) return;
      setSavedOverride({ value: result, afterSeq: readSeq.current });
      setDraft(upnpDraftOf(result.value, segments, links));
      setBaseVersion(result.version);
      setDirty(false);
      setConfiguring(false);
      setNotice(t('upnp.saved'));
      onSaved();
      await resource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!mounted.current) return;
      if (error instanceof ApiError && error.status === 412) {
        // Saved elsewhere: the reload shows the newer version's banner, which says the same once it is read.
        setFailure(t('upnp.remote.newer'));
        void resource.reload();
        return;
      }
      const fields = upnpErrors(error);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('upnp.what')));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  async function clearMappings() {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    setClearing(true);
    setCleared(false);
    setClearFailure('');
    try {
      await api.clearUpnpMappings();
      if (!mounted.current) return;
      setCleared(true);
      void statusResource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!mounted.current) return;
      setClearFailure(actionFailure(error));
    } finally {
      if (mounted.current) {
        setClearing(false);
        setConfirmClear(false);
      }
    }
  }

  const status = statusResource.data?.status;
  const waits = (status?.waiting ?? []).map(engineText).filter(Boolean);
  const hostnames = new Map((statusResource.data?.leases.v4 ?? []).filter((l) => l.hostname).map((l) => [l.address, l.hostname]));
  const segmentLabel = (s: Segment) => `${s.name} (${zoneName.get(s.zone) ?? s.zone})`;

  return (
    <Stack className="details">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Group gap="xs" align="center">
            <Title order={2}>{t('upnp.title')}</Title>
            {current?.value.enabled ? <Badge variant="dot" color="green">{t('upnp.state.enabled')}</Badge>
              : current ? <Badge variant="dot" color="gray">{t('upnp.state.disabled')}</Badge>
                : configuring ? <Badge variant="dot" color="blue">{t('upnp.state.configuring')}</Badge>
                  : <Badge variant="dot" color="gray">{t('upnp.state.off')}</Badge>}
          </Group>
          <Text c="dimmed">{t('upnp.intro')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void statusResource.reload(); }}>{t('common.refresh')}</Button>
      </Group>

      {resource.error && connected && <Alert color="red" role="alert" title={t('upnp.requestFailed')}>{resource.error}</Alert>}
      {remoteChanged && (
        <Alert color="yellow" role="status" title={t('upnp.remote.title')}>
          {current ? t('upnp.remote.newer') : t('upnp.remote.deleted')}
        </Alert>
      )}

      {!showForm ? (
        <Paper component="section" withBorder p="md" aria-labelledby="upnp-off">
          <Stack gap="sm" align="flex-start">
            <Title order={3} size="h5" id="upnp-off">{t('upnp.off.title')}</Title>
            <Text size="sm" c="dimmed">{t('upnp.off.description')}</Text>
            {canWrite && <Button onClick={() => { setConfiguring(true); setDraft(upnpDraftOf(null, segments, links)); setBaseVersion(serverVersion); setDirty(true); }}>{t('upnp.off.setUp')}</Button>}
          </Stack>
        </Paper>
      ) : (
        <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
          <Stack>
            {!current && <Text size="sm" c="dimmed">{t('upnp.draftNote')}</Text>}
            {failure && !(remoteChanged && failure === t('upnp.remote.newer')) && <SaveAlert ref={failureRef} title={t('upnp.saveFailed')}>{failure}</SaveAlert>}
            {noManagement && active.enabled && (
              <Alert color="yellow" role="status" title={t('upnp.management.title')}>
                {t('upnp.management.body')}
              </Alert>
            )}
            <Fieldset variant="unstyled" disabled={!canWrite || busy}>
              <Stack>
                <Paper component="section" withBorder p="md" aria-labelledby="upnp-service">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="upnp-service">{t('upnp.service.title')}</Title>
                    <Switch label={t('upnp.service.enable')} checked={active.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
                    <Group gap="lg" wrap="wrap">
                      <Switch label={t('upnp.service.igd')} description={t('upnp.service.igdHelp')} checked={active.upnp} onChange={(e) => patch({ upnp: e.currentTarget.checked })} />
                      <Switch label={t('upnp.service.natpmp')} description={t('upnp.service.natpmpHelp')} checked={active.natpmp} onChange={(e) => patch({ natpmp: e.currentTarget.checked })} />
                    </Group>
                    {errors.get('upnp') && <Text size="xs" className="error-text" role="alert">{errors.get('upnp')}</Text>}
                    <Switch
                      label={t('upnp.service.secure')}
                      description={t('upnp.service.secureHelp')}
                      checked={active.secureMode}
                      onChange={(e) => patch({ secureMode: e.currentTarget.checked })}
                    />
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="upnp-interfaces">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="upnp-interfaces">{t('upnp.interfaces.title')}</Title>
                    <Select
                      label={t('upnp.interfaces.external')}
                      description={t('upnp.interfaces.externalHelp')}
                      placeholder={externals.length === 0 ? t('upnp.interfaces.noUplink') : t('upnp.interfaces.chooseUplink')}
                      data={externals.map((s) => ({ value: s.id, label: segmentLabel(s) }))}
                      value={active.externalSegment || null}
                      error={errors.get('externalSegment')}
                      onChange={(value) => patch({ externalSegment: value ?? '' })}
                      allowDeselect={false}
                    />
                    <Checkbox.Group
                      label={t('upnp.interfaces.listen')}
                      description={t('upnp.interfaces.listenHelp')}
                      value={active.listenSegments}
                      onChange={(listenSegments) => patch({ listenSegments })}
                      error={errors.get('listenSegments')}
                    >
                      <Stack gap="xs" mt="xs">
                        {listeners.length === 0 && (
                          <Text size="sm" c="dimmed">{t('upnp.interfaces.noListener.before')}<Anchor component={Link} to="/network/interfaces">{t('nav.network.interfaces')}</Anchor>{t('upnp.interfaces.noListener.after')}</Text>
                        )}
                        {listeners.map((s) => (
                          <Checkbox
                            key={s.id}
                            value={s.id}
                            aria-label={segmentLabel(s)}
                            label={
                              <Group gap="xs" wrap="wrap">
                                <Text fw={600} size="sm">{s.name}</Text>
                                <ZoneBadge name={zoneName.get(s.zone) ?? s.zone} color={zoneColors.get(s.zone)} />
                                <Text size="xs" c="dimmed" ff="monospace">{(s.addressing.ipv4.addresses ?? []).join(', ')}</Text>
                              </Group>
                            }
                          />
                        ))}
                      </Stack>
                    </Checkbox.Group>
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="upnp-external">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="upnp-external">{t('upnp.external.title')}</Title>
                    <SegmentedControl
                      aria-label={t('upnp.external.address')}
                      value={active.addressMode}
                      onChange={(value) => patch({ addressMode: value as UpnpAddressMode })}
                      data={[
                        { value: 'interface', label: t('upnp.external.interface') },
                        { value: 'stun', label: t('upnp.external.stun') },
                        { value: 'override', label: t('upnp.external.override') },
                      ]}
                    />
                    <Text size="xs" c="dimmed">{t('upnp.external.help')}</Text>
                    {errors.get('externalAddress') && active.addressMode !== 'override' && <Text size="xs" className="error-text" role="alert">{errors.get('externalAddress')}</Text>}
                    {active.addressMode === 'stun' && <Text size="xs" c="dimmed">{t('upnp.external.stunHelp', { server: 'stun.nextcloud.com' })}</Text>}
                    {active.addressMode === 'override' && (
                      <TextInput label={t('upnp.external.public')} classNames={mono} placeholder={examples.publicAddress} value={active.externalAddress}
                        error={errors.get('externalAddress')} onChange={(e) => patch({ externalAddress: e.currentTarget.value })} />
                    )}
                    <Group align="flex-start" wrap="wrap">
                      <TextInput className="grow" label={t('upnp.external.download')} description={t('upnp.external.bandwidthHelp')} classNames={mono} inputMode="numeric"
                        value={active.downloadKbps} error={errors.get('downloadKbps')} onChange={(e) => patch({ downloadKbps: e.currentTarget.value })} />
                      <TextInput className="grow" label={t('upnp.external.upload')} description={t('upnp.external.bandwidthHelp')} classNames={mono} inputMode="numeric"
                        value={active.uploadKbps} error={errors.get('uploadKbps')} onChange={(e) => patch({ uploadKbps: e.currentTarget.value })} />
                    </Group>
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="upnp-acl">
                  <Stack gap="sm">
                    <Group justify="space-between" align="flex-end" wrap="wrap">
                      <div>
                        <Title order={3} size="h5" id="upnp-acl">{t('upnp.acl.title')}</Title>
                        <Text size="xs" c="dimmed">{t('upnp.acl.help')}</Text>
                      </div>
                      {canWrite && (
                        <Button size="compact-xs" variant="light" disabled={active.acl.length >= 64}
                          onClick={() => patch({ acl: [...active.acl, newUpnpRule()] })}>
                          {t('upnp.acl.add')}
                        </Button>
                      )}
                    </Group>
                    {errors.get('acl') && <Text size="xs" className="error-text" role="alert">{errors.get('acl')}</Text>}
                    {active.acl.length === 0 && <Text size="sm" c="dimmed">{t('upnp.acl.empty')}</Text>}
                    {active.acl.map((rule, i) => (
                      <Group key={rule.key} align="flex-start" gap="xs" wrap="wrap" className="dhcp-repeat-row">
                        <SegmentedControl size="xs" mt={24} aria-label={t('upnp.acl.ruleAction', { number: i + 1 })} value={rule.action}
                          onChange={(value) => patchRule(i, { action: value as 'allow' | 'deny' })}
                          data={[{ value: 'allow', label: t('upnp.acl.allow') }, { value: 'deny', label: t('upnp.acl.deny') }]} />
                        <TextInput className="grow" classNames={mono} label={t('upnp.acl.network')} aria-label={t('upnp.acl.ruleNetwork', { number: i + 1 })}
                          placeholder={examples.network} value={rule.address} error={errors.get(`acl/${i}/address`)}
                          onChange={(e) => patchRule(i, { address: e.currentTarget.value })} />
                        <TextInput classNames={mono} label={t('upnp.acl.ports')} aria-label={t('upnp.acl.rulePorts', { number: i + 1 })}
                          placeholder={examples.ports} value={rule.ports} error={errors.get(`acl/${i}/ports`)}
                          onChange={(e) => patchRule(i, { ports: e.currentTarget.value })} />
                        <TextInput className="grow" label={t('upnp.acl.description')} placeholder={t('upnp.acl.optional')} aria-label={t('upnp.acl.ruleDescription', { number: i + 1 })}
                          value={rule.description ?? ''} error={errors.get(`acl/${i}/description`)}
                          onChange={(e) => patchRule(i, { description: e.currentTarget.value })} />
                        {canWrite && (
                          <Group gap={4} mt={28}>
                            <Button size="compact-xs" variant="subtle" aria-label={t('upnp.acl.moveUp', { number: i + 1 })} disabled={i === 0} onClick={() => moveRule(i, -1)}>{t('upnp.acl.up')}</Button>
                            <Button size="compact-xs" variant="subtle" aria-label={t('upnp.acl.moveDown', { number: i + 1 })} disabled={i === active.acl.length - 1} onClick={() => moveRule(i, 1)}>{t('upnp.acl.down')}</Button>
                            <Button size="compact-xs" variant="subtle" color="red" aria-label={t('upnp.acl.remove', { number: i + 1 })}
                              onClick={() => reorderRules(active.acl.filter((_, j) => j !== i))}>{t('common.remove')}</Button>
                          </Group>
                        )}
                      </Group>
                    ))}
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

      {canReadStatus && (
        <Paper component="section" withBorder p="md" aria-labelledby="upnp-mappings">
          <Stack gap="sm">
            <Group justify="space-between" align="center" wrap="wrap">
              <Group gap="xs">
                <Title order={3} size="h5" id="upnp-mappings">{t('upnp.mappings.title')}</Title>
                {status && (status.serviceActive
                  ? <Badge size="sm" variant="light" color="green">{t('upnp.mappings.running')}</Badge>
                  : waits.length
                    ? <Badge size="sm" variant="light" color="yellow">{t('upnp.mappings.waiting')}</Badge>
                    : <Badge size="sm" variant="light" color="gray">{t('upnp.mappings.stopped')}</Badge>)}
              </Group>
              {canClear && (status?.serviceActive || statusResource.error) && (
                <Group gap="xs">
                  {confirmClear && (
                    <Button ref={keepRef} size="xs" variant="default" disabled={clearing} onClick={() => { restoreClearFocus.current = true; setConfirmClear(false); }}>
                      {t('upnp.clear.keep')}
                    </Button>
                  )}
                  <Button ref={clearRef} size="xs" color="red" variant={confirmClear ? 'filled' : 'light'} loading={clearing} onClick={() => void clearMappings()}>
                    {confirmClear ? t('upnp.clear.confirm') : t('upnp.clear.ask')}
                  </Button>
                </Group>
              )}
            </Group>
            {confirmClear && <Text size="sm" role="alert">{t('upnp.clear.warning')}</Text>}
            {cleared && <Alert color="green" role="status" withCloseButton onClose={() => setCleared(false)}>{t('upnp.clear.done')}</Alert>}
            {clearFailure && <SaveAlert withCloseButton onClose={() => setClearFailure('')}>{clearFailure}</SaveAlert>}
            {statusResource.error && (connected || !status) && <Alert color="red" role="alert" title={t('upnp.mappings.unavailable')}>{statusResource.error}</Alert>}
            {!status ? (
              !statusResource.error && <Loader size="sm" aria-label={t('upnp.mappings.loading')} />
            ) : !status.serviceActive && waits.length ? (
              <Alert color="yellow" role="status" title={t('upnp.mappings.waitingTitle')}>
                {t('upnp.mappings.waitingBody', { reason: waits.join(' ') })}
              </Alert>
            ) : !status.serviceActive ? (
              <Text size="sm" c="dimmed">{t('upnp.mappings.notRunning')}</Text>
            ) : status.mappings.length === 0 ? (
              <Text size="sm" c="dimmed">{t('upnp.mappings.empty')}</Text>
            ) : (
              <Table className="data-table" striped aria-label={t('upnp.mappings.title')}>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>{t('upnp.mappings.protocol')}</Table.Th>
                    <Table.Th>{t('upnp.mappings.externalPort')}</Table.Th>
                    <Table.Th>{t('upnp.mappings.client')}</Table.Th>
                    <Table.Th>{t('upnp.mappings.internalPort')}</Table.Th>
                    <Table.Th>{t('upnp.mappings.description')}</Table.Th>
                    <Table.Th>{t('upnp.mappings.traffic')}</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {status.mappings.map((m) => (
                    <Table.Tr key={`${m.protocol}/${m.externalPort}`}>
                      <Table.Td data-label={t('upnp.mappings.protocol')}>{m.protocol.toUpperCase()}</Table.Td>
                      <Table.Td data-label={t('upnp.mappings.externalPort')} className="tabular">{m.externalPort}</Table.Td>
                      <Table.Td data-label={t('upnp.mappings.client')}>
                        <Text size="sm" ff="monospace">{m.internalAddress}</Text>
                        {hostnames.get(m.internalAddress) && <Text size="xs" c="dimmed">{hostnames.get(m.internalAddress)}</Text>}
                      </Table.Td>
                      <Table.Td data-label={t('upnp.mappings.internalPort')} className="tabular">{m.internalPort}</Table.Td>
                      <Table.Td data-label={t('upnp.mappings.description')}>{m.description || <Text span size="sm" c="dimmed">{t('upnp.mappings.none')}</Text>}</Table.Td>
                      <Table.Td data-label={t('upnp.mappings.traffic')} className="tabular">{t('upnp.mappings.trafficValue', { count: m.packets, bytes: bytes(m.bytes) })}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
