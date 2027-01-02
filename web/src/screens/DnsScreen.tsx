import { Alert, Anchor, Badge, Button, Checkbox, Fieldset, Group, Loader, Paper, SegmentedControl, Select, Stack, Switch, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, saveFailure } from '../api';
import { engineText, t, type EngineMessage } from '../i18n';
import { newRowKey, servedIpv4 } from '../dhcpEdit';
import {
  checkDns, dnsDraftOf, dnsErrors, dnsListenAddresses, dnsPayload, dohPort, encryptedDnsName, encryptedDnsOn, isDnsEligibleSegment, linkLocalOnly, pruneDnsDraft, resolverVipOn, servedDnsIpv6, type DnsDraft,
} from '../dnsEdit';
import type { DnsMode, DnsService, DnsUpstreamProtocol, ResolverVipMode, SavedObject, Session, Snapshot } from '../types';
import { useConnected, useResource } from '../useResource';
import { isSingleVirtualAddress, virtualAddressKind, virtualAddressKindLabel } from '../virtualIps';
import { zoneColorMap } from '../zones';
import { CertificateSelect } from './CertificateSelect';
import { ReloadButton } from './ReloadButton';
import { UrlRow } from './UrlRow';
import { ZoneBadge } from './ZoneBadge';

interface DnsScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };
// Example values, not prose.
const tlsNamePlaceholders = { dot: 'cloudflare-dns.com', doh: 'cloudflare-dns.com', doq: 'dns.adguard-dns.com', odoh: 'odoh.cloudflare-dns.com' };
const relayPlaceholder = 'https://relay.example.net/proxy';
const localDomainPlaceholder = 'home.arpa';
const searchDomainsPlaceholder = 'home.arpa, lab.example';
const encryptedNamePlaceholder = 'dns.example.com';
const autoVip4Placeholder = '10.255.255.53';
const autoVip6Placeholder = 'fd00:53:53::1';

export function DnsScreen({ api, session, onSaved, onSessionLost }: DnsScreenProps) {
  const connected = useConnected();
  const canWrite = session.capabilities.includes('configuration.write');

  const protocolHelp = useId();
  const readSeq = useRef(0);
  const load = useCallback(async () => {
    const seq = ++readSeq.current;
    const [snapshot, dns] = await Promise.all([api.config(), api.dns()]);
    return { snapshot, dns, seq };
  }, [api]);

  const resource = useResource(load, onSessionLost);

  const [enabling, setEnabling] = useState(false);
  const [savedOverride, setSavedOverride] = useState<{ value: SavedObject<DnsService> | null; afterSeq: number } | undefined>();
  const [draft, setDraft] = useState<DnsDraft | null>(null);
  const [baseVersion, setBaseVersion] = useState('0');
  const [dirty, setDirty] = useState(false);
  const [seenData, setSeenData] = useState<{ snapshot: Snapshot; dns: SavedObject<DnsService> | null; seq: number } | undefined>();
  const [errors, setErrors] = useState(new Map<string, string>());
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  const [failure, setFailure] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [disabling, setDisabling] = useState(false);

  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const failureRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const keepRef = useRef<HTMLButtonElement>(null);
  const disableRef = useRef<HTMLButtonElement>(null);
  const restoreDisableFocus = useRef(false);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.scrollIntoView?.({ block: 'center' });
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errorFocusTick]);
  useEffect(() => {
    if (disabling) {
      keepRef.current?.focus();
    } else if (restoreDisableFocus.current) {
      restoreDisableFocus.current = false;
      disableRef.current?.focus();
    }
  }, [disabling]);

  if (resource.data !== seenData && !busy) {
    setSeenData(resource.data);
    if (resource.data) {
      const supersedesOverride = !savedOverride || resource.data.seq > savedOverride.afterSeq;
      if (supersedesOverride) {
        if (savedOverride) setSavedOverride(undefined);
        const serverVersion = resource.data.dns?.version ?? '0';
        if ((!dirty && !disabling) || draft === null) {
          setDraft(dnsDraftOf(resource.data.dns?.value, resource.data.snapshot));
          setBaseVersion(serverVersion);
          if (resource.data.dns) setEnabling(false);
        } else if (!resource.data.dns && !enabling) {
          // Remote delete while editing: clear stale dirty state so the Off card renders cleanly.
          setDraft(dnsDraftOf(null, resource.data.snapshot));
          setBaseVersion('0');
          setDirty(false);
          setDisabling(false);
          setErrors(new Map());
          setFailure('');
          setNotice(t('dns.disabledElsewhere'));
        }
      }
    }
  }

  if (!resource.data) {
    return resource.error
      ? <Stack><Title order={2}>{t('dns.title')}</Title><Alert color="red" role="alert" title={t('dns.requestFailed')}><Stack gap="xs"><Text size="sm">{resource.error}</Text><Group><ReloadButton resource={resource} /></Group></Stack></Alert></Stack>
      : <Loader aria-label={t('dns.loading')} />;
  }

  const { snapshot } = resource.data;
  const dns = savedOverride ? savedOverride.value : resource.data.dns;
  const serverVersion = dns?.version ?? '0';
  const activeDraft = draft ?? dnsDraftOf(dns?.value, snapshot);
  const remoteChanged = dirty && serverVersion !== baseVersion;
  const segments = snapshot.value.segments;
  const segmentById = new Map(segments.map((s) => [s.id, s]));
  const zones = new Map(snapshot.value.zones.map((z) => [z.id, z.name]));
  const zoneColors = zoneColorMap(snapshot.value.zones);
  const dhcp4Served = new Set((snapshot.value.dhcp ?? []).filter((d) => !d.dnsServers?.length).map((d) => d.segment));
  const dhcp6Served = new Set((snapshot.value.dhcp6 ?? []).filter((d) => !d.dnsServers?.length).map((d) => d.segment));
  const hostDnsSegments = segments.filter((s) => Boolean(s.addressing.dns));

  const selectedSegmentSet = new Set(activeDraft.segments);
  const retainedSegmentIds = new Set([...(dns?.value.segments ?? []), ...activeDraft.segments]);
  const selectableSegments = segments.filter((s) => isDnsEligibleSegment(s) || retainedSegmentIds.has(s.id));
  const danglingSegmentIds = Array.from(retainedSegmentIds).filter((id) => !segmentById.has(id));

  const allVirtualAddresses = snapshot.value.virtualAddresses ?? [];
  const allVipById = new Map(allVirtualAddresses.map((v) => [v.id, v]));
  const retainedVipIds = new Set([...(dns?.value.virtualAddresses ?? []), ...activeDraft.virtualAddresses]);
  const virtualAddresses = allVirtualAddresses.filter((v) => isSingleVirtualAddress(v) || retainedVipIds.has(v.id));
  const danglingVipIds = Array.from(retainedVipIds).filter((id) => !allVipById.has(id));
  const showVirtualAddresses = virtualAddresses.length > 0 || danglingVipIds.length > 0;
  const singleVips = allVirtualAddresses.filter((v) => virtualAddressKind(v) === 'address' && isSingleVirtualAddress(v));
  const vip4Options = singleVips.filter((v) => !v.address.includes(':')).map((v) => ({ value: v.id, label: `${v.name} (${v.address})` }));
  const vip6Options = singleVips.filter((v) => v.address.includes(':')).map((v) => ({ value: v.id, label: `${v.name} (${v.address})` }));
  const needsManagementForVips = (activeDraft.virtualAddresses.length > 0 || resolverVipOn(activeDraft)) && !snapshot.value.management?.segment;
  const showForm = Boolean(dns) || enabling;
  const encryptedName = encryptedDnsName(activeDraft);
  const odoh = activeDraft.protocol === 'odoh';

  const patchDraft = (patch: Partial<DnsDraft>) => {
    setDraft((prev) => ({ ...(prev ?? activeDraft), ...patch }));
    setDirty(true);
  };

  function startEnable() {
    setDraft(dnsDraftOf(null, snapshot));
    setBaseVersion('0');
    setEnabling(true);
    setDirty(false);
    setErrors(new Map());
    setFailure('');
    setDisabling(false);
  }

  function resetForm() {
    setDraft(dnsDraftOf(dns?.value, snapshot));
    setBaseVersion(serverVersion);
    setDirty(false);
    setErrors(new Map());
    setFailure('');
    setDisabling(false);
    if (!dns) setEnabling(false);
  }

  function changeMode(mode: DnsMode) {
    setDraft((prev) => {
      const base = prev ?? activeDraft;
      const upstreams = mode === 'forward' && base.upstreams.length === 0
        ? [{ key: newRowKey(), address: '', tlsName: '' }]
        : base.upstreams;
      return { ...base, mode, upstreams };
    });
    setDirty(true);
  }

  function toggleSegment(id: string, checked: boolean) {
    setDraft((prev) => {
      const base = prev ?? activeDraft;
      const next = checked
        ? Array.from(new Set([...base.segments, id]))
        : base.segments.filter((item) => item !== id);
      return { ...base, segments: next };
    });
    setDirty(true);
  }

  function toggleVirtualAddress(id: string, checked: boolean) {
    setDraft((prev) => {
      const base = prev ?? activeDraft;
      const next = checked
        ? Array.from(new Set([...base.virtualAddresses, id]))
        : base.virtualAddresses.filter((item) => item !== id);
      return { ...base, virtualAddresses: next };
    });
    setDirty(true);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy) return;
    const pruned = pruneDnsDraft(activeDraft);
    setDraft(pruned);
    const found = checkDns(pruned);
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
      const saved = await api.saveDns(dnsPayload(pruned), baseVersion);
      if (!mounted.current) return;
      setSavedOverride({ value: saved, afterSeq: readSeq.current });
      setDraft(dnsDraftOf(saved.value, snapshot));
      setBaseVersion(saved.version);
      onSaved();
      await resource.reload();
      if (!mounted.current) return;
      setDirty(false);
      setEnabling(false);
      setDisabling(false);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!mounted.current) return;
      const fields = dnsErrors(error, pruned.protocol);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, t('dns.noun'), 'page'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  async function confirmDisable() {
    if (!canWrite || !dns || busy) return;
    if (!disabling) {
      setDisabling(true);
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    setNotice('');
    try {
      await api.deleteDns(baseVersion);
      if (!mounted.current) return;
      setSavedOverride({ value: null, afterSeq: readSeq.current });
      setDraft(dnsDraftOf(null, snapshot));
      setBaseVersion('0');
      onSaved();
      await resource.reload();
      if (!mounted.current) return;
      setDirty(false);
      setEnabling(false);
      setDisabling(false);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!mounted.current) return;
      const fields = dnsErrors(error, activeDraft.protocol);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('dns.noun'), 'page'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  return (
    <Stack className="details">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Group gap="xs" align="center">
            <Title order={2}>{t('dns.title')}</Title>
            {dns ? (
              <Badge variant="light" color="blue">{t('common.enabled')}</Badge>
            ) : enabling ? (
              <Badge variant="dot" color="blue">{t('dns.status.configuring')}</Badge>
            ) : (
              <Badge variant="dot" color="gray">{t('dns.status.off')}</Badge>
            )}
          </Group>
          <Text c="dimmed">{t('dns.description')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('dns.refresh')}</Button>
      </Group>

      {resource.error && connected && <Alert color="red" role="alert" title={t('dns.requestFailed')}>{resource.error}</Alert>}

      {notice && (
        <Alert color="yellow" role="status" withCloseButton onClose={() => setNotice('')}>{notice}</Alert>
      )}

      {remoteChanged && (
        <Alert color="yellow" role="status" title={t('dns.remoteChanged.title')}>
          {t('dns.remoteChanged.body')}
        </Alert>
      )}

      {hostDnsSegments.length > 0 && (
        <Alert color="yellow" role="status" title={t('dns.hostDns.title')}>
          {t('dns.hostDns.before', { count: hostDnsSegments.length, names: hostDnsSegments.map((s) => s.name).join(', ') })}{' '}
          <Anchor component={Link} to="/network/interfaces">{t('dns.interfacesLink')}</Anchor>{' '}
          {t('dns.hostDns.after')}
        </Alert>
      )}

      {!showForm ? (
        <Paper component="section" withBorder p="md" aria-labelledby="dns-off">
          <Stack gap="sm" align="flex-start">
            <Title order={3} size="h5" id="dns-off">{t('dns.off.title')}</Title>
            <Text size="sm" c="dimmed">
              {t('dns.off.body')}
            </Text>
            {canWrite && (
              <Button onClick={startEnable}>{t('dns.off.enable')}</Button>
            )}
          </Stack>
        </Paper>
      ) : (
        <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
          <Stack>
            {!dns && (
              <Text size="sm" c="dimmed">
                {t('dns.draftNote')}
              </Text>
            )}
            {failure && <Alert ref={failureRef} color="red" role="alert" title={t('dns.notSaved')}>{failure}</Alert>}
            {needsManagementForVips && (
              <Alert color="yellow" role="status" title={t('dns.vipsNeedManagement.title')}>
                {t('dns.vipsNeedManagement.body')}
              </Alert>
            )}

            <Fieldset variant="unstyled" disabled={!canWrite || busy || disabling}>
              <Stack>
                <Paper component="section" withBorder p="md" aria-labelledby="dns-resolver-mode">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="dns-resolver-mode">{t('dns.mode.label')}</Title>
                    <SegmentedControl
                      aria-label={t('dns.mode.label')}
                      value={activeDraft.mode}
                      onChange={(value) => changeMode(value as DnsMode)}
                      data={[
                        { value: 'recursive', label: t('dns.mode.recursive') },
                        { value: 'forward', label: t('dns.mode.forward') },
                      ]}
                    />
                    <Text size="xs" c="dimmed">
                      {activeDraft.mode === 'recursive'
                        ? t('dns.mode.recursiveHelp')
                        : t('dns.mode.forwardHelp')}
                    </Text>

                    {activeDraft.mode === 'forward' && (
                      <Stack gap="xs">
                        <Group justify="space-between" align="flex-end" wrap="wrap">
                          <Stack gap={4} flex="1 1 20rem">
                            <Text size="sm" fw={600}>{t('dns.protocol.label')}</Text>
                            <SegmentedControl
                              size="xs"
                              aria-label={t('dns.protocol.label')}
                              aria-describedby={protocolHelp}
                              value={activeDraft.protocol}
                              onChange={(value) => patchDraft({ protocol: value as DnsUpstreamProtocol })}
                              data={[
                                { value: 'do53', label: t('dns.protocol.do53') },
                                { value: 'dot', label: t('dns.protocol.dot') },
                                { value: 'doh', label: t('dns.protocol.doh') },
                                { value: 'doq', label: t('dns.protocol.doq') },
                                { value: 'odoh', label: <span aria-label={t('dns.protocol.odoh')}>{t('dns.protocol.odoh.short')}</span> },
                              ]}
                            />
                            <Text id={protocolHelp} size="xs" c="dimmed">{t(`dns.protocolHelp.${activeDraft.protocol}`)}</Text>
                          </Stack>
                          {canWrite && (
                            <Button
                              size="compact-xs"
                              variant="light"
                              disabled={activeDraft.upstreams.length >= 8}
                              onClick={() => patchDraft({
                                upstreams: [...activeDraft.upstreams, { key: newRowKey(), address: '', tlsName: '' }],
                              })}
                            >
                              {t('dns.upstream.add')}
                            </Button>
                          )}
                        </Group>
                        {errors.get('upstreams') && <Text size="xs" className="error-text">{errors.get('upstreams')}</Text>}
                        {activeDraft.upstreams.length === 0 && (
                          <Text size="xs" c="dimmed">{t(odoh ? 'dns.odoh.none' : 'dns.upstream.none')}</Text>
                        )}
                        {activeDraft.upstreams.map((upstream, i) => (
                          <Group key={upstream.key} align="flex-start" gap="xs" wrap="wrap" className="dhcp-repeat-row">
                            {activeDraft.protocol !== 'odoh' && <TextInput
                              className="grow"
                              classNames={mono}
                              label={i === 0 ? t('dns.upstream.address') : undefined}
                              aria-label={t('dns.upstream.addressAria', { number: i + 1 })}
                              placeholder={t(`dns.upstream.addressPlaceholder.${activeDraft.protocol}`)}
                              required
                              value={upstream.address}
                              error={errors.get(`upstreams/${i}/address`)}
                              onChange={(e) => {
                                const address = e.currentTarget.value;
                                patchDraft({
                                  upstreams: activeDraft.upstreams.map((item, idx) => (idx === i ? { ...item, address } : item)),
                                });
                              }}
                            />}
                            {activeDraft.protocol !== 'do53' && (
                              <TextInput
                                className="grow"
                                classNames={mono}
                                label={i === 0 ? t(odoh ? 'dns.odoh.hostname' : 'dns.upstream.tlsName') : undefined}
                                aria-label={t(odoh ? 'dns.odoh.hostnameAria' : 'dns.upstream.tlsNameAria', { number: i + 1 })}
                                description={odoh && i === 0 ? t('dns.odoh.hostnameHelp') : undefined}
                                placeholder={tlsNamePlaceholders[activeDraft.protocol]}
                                required
                                value={upstream.tlsName}
                                error={errors.get(`upstreams/${i}/tlsName`)}
                                onChange={(e) => {
                                  const tlsName = e.currentTarget.value;
                                  patchDraft({
                                    upstreams: activeDraft.upstreams.map((item, idx) => (idx === i ? { ...item, tlsName } : item)),
                                  });
                                }}
                              />
                            )}
                            {odoh && (
                              <TextInput
                                className="grow"
                                classNames={mono}
                                label={i === 0 ? t('dns.odoh.relay') : undefined}
                                aria-label={t('dns.odoh.relayAria', { number: i + 1 })}
                                description={i === 0 ? t('dns.odoh.relayHelp') : undefined}
                                placeholder={relayPlaceholder}
                                type="url"
                                required
                                value={upstream.relay ?? ''}
                                error={errors.get(`upstreams/${i}/relay`)}
                                onChange={(e) => {
                                  const relay = e.currentTarget.value;
                                  patchDraft({
                                    upstreams: activeDraft.upstreams.map((item, idx) => (idx === i ? { ...item, relay } : item)),
                                  });
                                }}
                              />
                            )}
                            {canWrite && (
                              <Button
                                size="compact-xs"
                                variant="subtle"
                                color="red"
                                mt={odoh ? { base: 0, sm: 28 } : i === 0 ? 28 : 6}
                                aria-label={t('dns.upstream.removeAria', { number: i + 1 })}
                                onClick={() => patchDraft({
                                  upstreams: activeDraft.upstreams.filter((_, idx) => idx !== i),
                                })}
                              >
                                {t('dns.upstream.remove')}
                              </Button>
                            )}
                            {odoh && canWrite && (
                              <ObliviousDnsCheck api={api} host={upstream.tlsName.trim()} relay={upstream.relay?.trim() ?? ''} onSessionLost={onSessionLost}
                                key={JSON.stringify([upstream.tlsName, upstream.relay])} />
                            )}
                          </Group>
                        ))}
                        {odoh && (
                          <Stack gap={4}>
                            <Text size="xs" c="dimmed">{t('dns.odoh.privacy')}</Text>
                            <Text size="xs" c="dimmed">{t('dns.odoh.key')}</Text>
                            <Text size="xs" c="dimmed">{t('dns.odoh.fallback')}</Text>
                          </Stack>
                        )}
                      </Stack>
                    )}
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="dns-served-segments">
                  <Stack gap="xs">
                    <Title order={3} size="h5" id="dns-served-segments">{t('dns.segments.title')}</Title>
                    <Text size="xs" c="dimmed">
                      {t('dns.segments.help')}
                    </Text>
                    {errors.get('segments') && <Text size="xs" className="error-text">{errors.get('segments')}</Text>}
                    {selectableSegments.length === 0 && danglingSegmentIds.length === 0 ? (
                      <Text size="sm" c="dimmed">
                        {t('dns.segments.none')}{' '}
                        <Anchor component={Link} to="/network/interfaces">{t('dns.interfacesLink')}</Anchor>{t('dns.segments.none.after')}
                      </Text>
                    ) : (
                      <Stack gap="xs">
                        {selectableSegments.map((segment) => {
                          const addrs = dnsListenAddresses(segment);
                          const checked = selectedSegmentSet.has(segment.id);
                          const hasDefaultDhcp = checked && ((dhcp4Served.has(segment.id) && servedIpv4(segment) !== null) || (dhcp6Served.has(segment.id) && servedDnsIpv6(segment) !== null));
                          return (
                            <Group key={segment.id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                              <Checkbox
                                checked={checked}
                                onChange={(e) => toggleSegment(segment.id, e.currentTarget.checked)}
                                label={
                                  <Group gap="xs" wrap="wrap">
                                    <Text fw={600} size="sm">{segment.name}</Text>
                                    <ZoneBadge name={zones.get(segment.zone) ?? segment.zone} color={zoneColors.get(segment.zone)} />
                                  </Group>
                                }
                              />
                              <Group gap="xs" wrap="wrap">
                                {linkLocalOnly(segment)
                                  ? <Text size="xs" className="warning-text">{t('dns.segments.linkLocalOnly')}</Text>
                                  : addrs.length > 0
                                  ? <Text size="xs" c="dimmed">{checked && `${t('dns.segments.address')} `}<Text span inherit ff="monospace">{addrs.join(', ')}</Text></Text>
                                  : <Text size="xs" className="warning-text">{t('dns.segments.noListenAddress')}</Text>}
                                {hasDefaultDhcp && (
                                  <Badge size="xs" variant="light" color="gray" className="plain-badge">{t('dns.segments.dhcpDefault')}</Badge>
                                )}
                              </Group>
                            </Group>
                          );
                        })}
                        {danglingSegmentIds.map((id) => (
                          <Group key={id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                            <Checkbox
                              checked={selectedSegmentSet.has(id)}
                              onChange={(e) => toggleSegment(id, e.currentTarget.checked)}
                              label={<Text fw={600} size="sm" ff="monospace">{id}</Text>}
                            />
                            <Text size="xs" className="warning-text">{t('dns.segments.missing')}</Text>
                          </Group>
                        ))}
                      </Stack>
                    )}

                    {showVirtualAddresses ? (
                      <Stack gap="xs" mt="xs">
                        <Group justify="space-between" align="center" wrap="wrap">
                          <Text size="sm" fw={600}>{t('dns.vips.title')}</Text>
                          <Anchor component={Link} to="/network/virtual-ips" size="xs">{canWrite ? t('dns.vips.manage') : t('dns.vips.view')}</Anchor>
                        </Group>
                        <Text size="xs" c="dimmed">{t('dns.vips.help')}</Text>
                        {errors.get('virtualAddresses') && <Text size="xs" className="error-text">{errors.get('virtualAddresses')}</Text>}
                        {virtualAddresses.map((vip) => {
                          const kind = virtualAddressKind(vip);
                          return (
                            <Group key={vip.id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                              <Checkbox
                                checked={activeDraft.virtualAddresses.includes(vip.id)}
                                onChange={(e) => toggleVirtualAddress(vip.id, e.currentTarget.checked)}
                                label={<Text fw={600} size="sm">{vip.name}</Text>}
                              />
                              <Group gap="xs" wrap="wrap">
                                <Text size="xs" c="dimmed" ff="monospace">{vip.address}</Text>
                                {kind !== 'address'
                                  ? <Text size="xs" className="warning-text">{t('dns.vips.cannotListen', { kind: virtualAddressKindLabel[kind] })}</Text>
                                  : !isSingleVirtualAddress(vip) && <Text size="xs" className="warning-text">{t('dns.vips.blockCannotListen')}</Text>}
                              </Group>
                            </Group>
                          );
                        })}
                        {danglingVipIds.map((id) => (
                          <Group key={id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
                            <Checkbox
                              checked={activeDraft.virtualAddresses.includes(id)}
                              onChange={(e) => toggleVirtualAddress(id, e.currentTarget.checked)}
                              label={<Text fw={600} size="sm" ff="monospace">{id}</Text>}
                            />
                            <Text size="xs" className="warning-text">{t('dns.vips.missing')}</Text>
                          </Group>
                        ))}
                      </Stack>
                    ) : canWrite ? (
                      <Text size="xs" c="dimmed" mt="xs">
                        {t('dns.vips.needListener')}{' '}
                        <Anchor component={Link} to="/network/virtual-ips" size="xs">{t('dns.vips.add')}</Anchor>{t('dns.vips.needListener.after')}
                      </Text>
                    ) : null}
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="dns-resolver-vips">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="dns-resolver-vips">{t('dns.resolverVip.title')}</Title>
                    <Text size="xs" c="dimmed">{t('dns.resolverVip.help')}</Text>
                    {errors.get('resolverVip') && <Text size="xs" className="error-text">{errors.get('resolverVip')}</Text>}
                    <Stack gap={4}>
                      <Text size="sm" fw={600}>{t('dns.resolverVip.ipv4')}</Text>
                      <SegmentedControl
                        size="xs"
                        aria-label={t('dns.resolverVip.ipv4')}
                        value={activeDraft.resolverVip4Mode}
                        onChange={(value) => patchDraft({ resolverVip4Mode: value as 'none' | ResolverVipMode })}
                        data={[
                          { value: 'none', label: t('dns.resolverVip.mode.none') },
                          { value: 'auto', label: t('dns.resolverVip.mode.auto') },
                          { value: 'vip', label: t('dns.resolverVip.mode.vip') },
                        ]}
                      />
                      {activeDraft.resolverVip4Mode === 'auto' && (
                        <TextInput
                          label={t('dns.resolverVip.ipv4Address')}
                          description={t('dns.resolverVip.autoHelp')}
                          placeholder={autoVip4Placeholder}
                          classNames={mono}
                          styles={{ wrapper: { maxWidth: '18rem' } }}
                          value={activeDraft.resolverVip4Address}
                          error={errors.get('resolverVip/ipv4/address')}
                          onChange={(e) => patchDraft({ resolverVip4Address: e.currentTarget.value })}
                        />
                      )}
                      {activeDraft.resolverVip4Mode === 'vip' && (
                        <Select
                          label={t('dns.resolverVip.ipv4Select')}
                          placeholder={t('dns.resolverVip.selectVipPlaceholder')}
                          data={vip4Options}
                          value={activeDraft.resolverVip4Id || null}
                          error={errors.get('resolverVip/ipv4/virtualAddressId')}
                          onChange={(val) => patchDraft({ resolverVip4Id: val ?? '' })}
                        />
                      )}
                    </Stack>
                    <Stack gap={4}>
                      <Text size="sm" fw={600}>{t('dns.resolverVip.ipv6')}</Text>
                      <SegmentedControl
                        size="xs"
                        aria-label={t('dns.resolverVip.ipv6')}
                        value={activeDraft.resolverVip6Mode}
                        onChange={(value) => patchDraft({ resolverVip6Mode: value as 'none' | ResolverVipMode })}
                        data={[
                          { value: 'none', label: t('dns.resolverVip.mode.none') },
                          { value: 'auto', label: t('dns.resolverVip.mode.auto') },
                          { value: 'vip', label: t('dns.resolverVip.mode.vip') },
                        ]}
                      />
                      {activeDraft.resolverVip6Mode === 'auto' && (
                        <TextInput
                          label={t('dns.resolverVip.ipv6Address')}
                          description={t('dns.resolverVip.autoHelp')}
                          placeholder={autoVip6Placeholder}
                          classNames={mono}
                          styles={{ wrapper: { maxWidth: '18rem' } }}
                          value={activeDraft.resolverVip6Address}
                          error={errors.get('resolverVip/ipv6/address')}
                          onChange={(e) => patchDraft({ resolverVip6Address: e.currentTarget.value })}
                        />
                      )}
                      {activeDraft.resolverVip6Mode === 'vip' && (
                        <Select
                          label={t('dns.resolverVip.ipv6Select')}
                          placeholder={t('dns.resolverVip.selectVipPlaceholder')}
                          data={vip6Options}
                          value={activeDraft.resolverVip6Id || null}
                          error={errors.get('resolverVip/ipv6/virtualAddressId')}
                          onChange={(val) => patchDraft({ resolverVip6Id: val ?? '' })}
                        />
                      )}
                    </Stack>
                    {resolverVipOn(activeDraft) && (
                      <Switch
                        label={t('dns.resolverVip.vipOnly')}
                        description={t('dns.resolverVip.vipOnlyHelp')}
                        checked={activeDraft.resolverVipOnly}
                        error={errors.get('resolverVip/vipOnly')}
                        onChange={(e) => patchDraft({ resolverVipOnly: e.currentTarget.checked })}
                      />
                    )}
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="dns-encrypted">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="dns-encrypted">{t('dns.encrypted.title')}</Title>
                    <Text size="xs" c="dimmed">{t('dns.encrypted.help')}</Text>
                    <Switch label={t('dns.encrypted.dot')} description={t('dns.encrypted.dotHelp')} checked={activeDraft.dot} error={errors.get('encrypted/dot')}
                      onChange={(e) => patchDraft({ dot: e.currentTarget.checked })} />
                    <Switch label={t('dns.encrypted.doh')} description={t('dns.encrypted.dohHelp')} checked={activeDraft.doh}
                      onChange={(e) => patchDraft({ doh: e.currentTarget.checked })} />
                    <Switch label={t('dns.encrypted.doq')} description={t('dns.encrypted.doqHelp')} checked={activeDraft.doq} error={errors.get('encrypted/doq')}
                      onChange={(e) => patchDraft({ doq: e.currentTarget.checked })} />
                    {encryptedDnsOn(activeDraft) && (
                      <>
                        <CertificateSelect
                          label={t('dns.encrypted.certificate')}
                          placeholder={t('dns.encrypted.certificatePlaceholder')}
                          canManage={session.capabilities.includes('certificates.manage')}
                          certificates={snapshot.value.pki?.certificates ?? []}
                          value={activeDraft.certificate}
                          error={errors.get('encrypted/certificate')}
                          onChange={(id) => patchDraft({ certificate: id })}
                        />
                        <TextInput
                          label={t('dns.encrypted.name')}
                          description={t('dns.encrypted.nameHelp')}
                          placeholder={encryptedNamePlaceholder}
                          maxLength={253}
                          classNames={mono}
                          value={activeDraft.encryptedName}
                          error={errors.get('encrypted/name')}
                          onChange={(e) => patchDraft({ encryptedName: e.currentTarget.value })}
                        />
                        {activeDraft.doh && (
                          <TextInput label={t('dns.encrypted.dohPort')} classNames={mono} styles={{ wrapper: { maxWidth: '12rem' } }} inputMode="numeric"
                            value={activeDraft.dohPort} error={errors.get('encrypted/dohPort')} onChange={(e) => patchDraft({ dohPort: e.currentTarget.value })} />
                        )}
                        <Switch
                          label={t('dns.encrypted.dnr')}
                          description={t('dns.encrypted.dnrHelp')}
                          checked={activeDraft.dnr}
                          error={errors.get('encrypted/dnr')}
                          onChange={(e) => patchDraft({ dnr: e.currentTarget.checked })}
                        />
                        {activeDraft.dnr && activeDraft.doh && (
                          <TextInput
                            label={t('dns.encrypted.dnrDohPort')}
                            description={t('dns.encrypted.dnrDohPortHelp')}
                            placeholder={String(dohPort(activeDraft) ?? 4443)}
                            classNames={mono}
                            styles={{ wrapper: { maxWidth: '12rem' } }}
                            inputMode="numeric"
                            value={activeDraft.dnrDohPort}
                            error={errors.get('encrypted/dnrDohPort')}
                            onChange={(e) => patchDraft({ dnrDohPort: e.currentTarget.value })}
                          />
                        )}
                        {encryptedName && (
                          <div>
                            <Text size="sm" fw={600}>{t('dns.encrypted.devices')}</Text>
                            {(activeDraft.dot || activeDraft.doq) && (
                              <>
                                <Text size="xs" c="dimmed">{t(activeDraft.dot && activeDraft.doq ? 'dns.encrypted.devicesName' : activeDraft.dot ? 'dns.encrypted.dot' : 'dns.encrypted.doq')}</Text>
                                <UrlRow url={encryptedName} />
                              </>
                            )}
                            {activeDraft.doh && dohPort(activeDraft) !== null && (
                              <>
                                <Text size="xs" c="dimmed">{t('dns.encrypted.doh')}</Text>
                                <UrlRow
                                  url={activeDraft.resolverVip4Mode === 'auto' || activeDraft.resolverVip6Mode === 'auto'
                                    ? `https://${encryptedName}/dns-query`
                                    : `https://${encryptedName}:${dohPort(activeDraft)}/dns-query`}
                                />
                              </>
                            )}
                          </div>
                        )}
                      </>
                    )}
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="dns-local-names">
                  <Stack gap="xs">
                    <Title order={3} size="h5" id="dns-local-names">{t('dns.local.title')}</Title>
                    <TextInput
                      label={t('dns.local.domain')}
                      description={t('dns.local.domainHelp')}
                      placeholder={localDomainPlaceholder}
                      maxLength={189}
                      value={activeDraft.localDomain}
                      error={errors.get('localDomain')}
                      onChange={(e) => patchDraft({ localDomain: e.currentTarget.value })}
                    />
                    <TextInput
                      label={t('dns.local.search')}
                      description={t('dns.local.searchHelp')}
                      placeholder={searchDomainsPlaceholder}
                      value={activeDraft.searchDomains}
                      error={errors.get('searchDomains')}
                      onChange={(e) => patchDraft({ searchDomains: e.currentTarget.value })}
                    />
                    <Switch
                      label={t('dns.local.register')}
                      description={t('dns.local.registerHelp')}
                      checked={activeDraft.registerLeases}
                      onChange={(e) => patchDraft({ registerLeases: e.currentTarget.checked })}
                    />
                  </Stack>
                </Paper>
              </Stack>
            </Fieldset>

            {disabling && (
              <Alert color="red" role="alert" title={t('dns.disable.title')}>
                {t('dns.disable.body')}
              </Alert>
            )}

            {canWrite && (
              <Group justify="space-between">
                <div>
                  {dns && !disabling && (
                    <Button ref={disableRef} variant="subtle" color="red" disabled={busy} onClick={() => void confirmDisable()}>{t('dns.disable.open')}</Button>
                  )}
                  {disabling && (
                    <Button color="red" loading={busy} onClick={() => void confirmDisable()}>{t('dns.disable.confirm')}</Button>
                  )}
                </div>
                <Group gap="xs">
                  {(dirty || !dns || disabling) && (
                    <Button
                      ref={keepRef}
                      variant="default"
                      disabled={busy}
                      onClick={() => {
                        if (disabling) {
                          restoreDisableFocus.current = true;
                          setDisabling(false);
                          if (!dirty) {
                            setDraft(dnsDraftOf(dns?.value, snapshot));
                            setBaseVersion(serverVersion);
                          }
                        } else {
                          resetForm();
                        }
                      }}
                    >
                      {disabling ? t('dns.disable.keep') : dns ? t('dns.reset') : t('dns.cancel')}
                    </Button>
                  )}
                  {!disabling && (
                    <Button type="submit" loading={busy} disabled={Boolean(dns) && !dirty}>
                      {dns ? t('dns.save') : t('dns.enable')}
                    </Button>
                  )}
                </Group>
              </Group>
            )}
          </Stack>
        </form>
      )}
      {dns && <Text component="footer" c="dimmed" size="xs" mt="sm">{t('dns.poweredBy')}</Text>}
    </Stack>
  );
}

function ObliviousDnsCheck({ api, host, relay, onSessionLost }: { api: ApiClient; host: string; relay: string; onSessionLost(): void }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ works: boolean; reason?: EngineMessage }>();
  async function check() {
    setBusy(true);
    setResult(undefined);
    try {
      setResult(await api.checkObliviousDns(host, relay));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      setResult({ works: false, reason: error instanceof ApiError ? { message: error.message } : undefined });
    } finally {
      setBusy(false);
    }
  }
  return (
    <Group gap="xs" w="100%">
      <Button type="button" size="compact-xs" variant="light" disabled={!host || !relay} loading={busy} onClick={() => void check()}>
        {t('dns.odoh.check')}
      </Button>
      <Text size="xs" role="status" c={result?.works ? 'dimmed' : 'red'}>
        {result && (result.works ? t('dns.odoh.success') : result.reason ? engineText(result.reason) : t('dns.odoh.failed'))}
      </Text>
    </Group>
  );
}
