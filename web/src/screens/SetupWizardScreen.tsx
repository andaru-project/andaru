import {
  Alert,
  Badge,
  Button,
  Group,
  Loader,
  Paper,
  PasswordInput,
  SegmentedControl,
  Select,
  Stack,
  Stepper,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { ApiClient, apiErrorMessage, reportError } from '../api';
import { existingSecretsOf, isPort, validatePppoePassword, validatePppoeUsername } from '../interfaceEdit';
import {
  buildSetupOperations,
  defaultDhcpRange,
  effectiveMgmtIpv6Mode,
  type SetupManagement,
  type SetupNetworkDraft,
  type SetupSingletonVersions,
} from '../setup';
import { formatTime, formatTimestamp, setTimeZone, timeZoneOptions, useTimeZone } from '../timezone';
import type { Apply, LinkStatus, Session } from '../types';
import { engineText, t } from '../i18n';
import { useVisiblePoll } from '../useResource';

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <Table.Tr><Table.Th scope="row">{label}</Table.Th><Table.Td>{children}</Table.Td></Table.Tr>;
}

function Facts({ children }: { children: ReactNode }) {
  return <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0}><Table.Tbody>{children}</Table.Tbody></Table>;
}

const applyConfirmSeconds = 180;

// Protocol names and example values, the same in every language.
const DHCP = 'DHCP';
const PPPOE = 'PPPoE';
const DHCPV6 = 'DHCPv6';
const SLAAC = 'SLAAC';
const examples = { hostname: 'andaru-gw', mgmtIpv6: 'fd00:1::1/64', pppoeUser: 'user@isp.example', wanIpv6: '2001:db8::2/64', wanIpv6Gateway: '2001:db8::1' };
const hostnamePattern = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

interface SetupWizardScreenProps {
  api: ApiClient;
  session: Session;
  onComplete?(): void;
  onSessionLost?(): void;
}

function linkOptionLabel(link: LinkStatus): string {
  const mac = link.linkAddress || t('setup.link.noMac');
  const ips = link.addresses.map((a) => `${a.address}/${a.prefixLength}`).join(', ');
  return `${link.name} (${mac}) · ${link.operState}${ips ? ` · ${ips}` : ''}`;
}

export function SetupWizardScreen({ api, onComplete, onSessionLost }: SetupWizardScreenProps) {
  const activeTimeZone = useTimeZone();
  const zoneChoices = useMemo(() => timeZoneOptions(activeTimeZone), [activeTimeZone]);

  const [step, setStep] = useState(0);
  const [loadingHost, setLoadingHost] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [links, setLinks] = useState<LinkStatus[]>([]);
  const [initialHostname, setInitialHostname] = useState('');
  const [hostname, setHostname] = useState('');
  const [selectedZone, setSelectedZone] = useState(activeTimeZone);
  const [previewAt] = useState(() => Date.now());
  const [savedVersion, setSavedVersion] = useState<string | undefined>(undefined);
  const [singletonVersions, setSingletonVersions] = useState<SetupSingletonVersions>({});
  const [hasExistingConfig, setHasExistingConfig] = useState(false);
  // The saved management segment (from the installer or a factory reset), which the assistant keeps as it is.
  const [management, setManagement] = useState<SetupManagement>();
  // Ports the saved management network holds, which the WAN cannot take.
  const [savedPorts, setSavedPorts] = useState<string[]>([]);

  // Once config save commits, step navigation is locked so retries reuse committedVersion
  // instead of re-creating duplicate zones/links or colliding on singleton versions.
  const [committedVersion, setCommittedVersion] = useState<string | null>(null);

  const [draft, setDraft] = useState<SetupNetworkDraft>({
    mgmtMac: '',
    mgmtName: 'lan0',
    mgmtIpv4Address: '192.168.1.1/24',
    mgmtIpv6Mode: 'none',
    mgmtIpv6Address: '',
    mgmtIpv6RaMode: 'unmanaged',
    serveDhcp: true,
    dhcpStart: '192.168.1.100',
    dhcpEnd: '192.168.1.199',
    serveDns: true,
    wanMac: '',
    wanName: 'wan0',
    wanIpv4Mode: 'dhcp',
    wanIpv4Address: '',
    wanIpv4Gateway: '',
    wanPppoeUsername: '',
    wanPppoePassword: '',
    wanPppoeVlanId: '',
    wanIpv6Mode: 'none',
    wanIpv6Address: '',
    wanIpv6Gateway: '',
    wanDhcp6PrefixLen: '56',
    wanDnsServers: '',
  });

  const [applyBusy, setApplyBusy] = useState(false);
  const [applyError, setApplyError] = useState('');
  const [hostnameWarning, setHostnameWarning] = useState('');
  const [pendingApply, setPendingApply] = useState<Apply | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [completed, setCompleted] = useState(false);

  const updateDraft = useCallback((patch: Partial<SetupNetworkDraft>) => {
    setDraft((cur) => ({ ...cur, ...patch }));
  }, []);

  const handleSessionError = useCallback((error: unknown, setMsg: (msg: string) => void) => {
    if (onSessionLost) reportError(error, onSessionLost, setMsg);
    else setMsg(apiErrorMessage(error));
  }, [onSessionLost]);

  const loadHostData = useCallback(async () => {
    setLoadingHost(true);
    setLoadError('');
    try {
      const [sys, linkReply, snap, mgmtVer, dnsVer, natVer] = await Promise.all([
        api.system(),
        api.links(),
        api.config(),
        api.singletonVersion('management').catch(() => '0'),
        api.singletonVersion('dns').catch(() => '0'),
        api.singletonVersion('nat/outbound').catch(() => '0'),
      ]);
      // A saved Ethernet link names a port by its permanent address, which is the address this page goes by.
      const physical = linkReply.items.filter(isPort).map((l) => ({ ...l, linkAddress: l.permanentAddress }));
      setLinks(physical);
      setInitialHostname(sys.hostname);
      setHostname((cur) => cur || sys.hostname);
      setSingletonVersions({
        management: mgmtVer,
        dns: dnsVer,
        natOutbound: natVer,
        existingSecrets: existingSecretsOf(snap ?? undefined),
      });
      const saved = snap?.value;
      const mgmtSegment = saved?.segments.find((s) => s.id === saved.management?.segment);
      const ports = (saved?.links ?? []).flatMap((l) => (l.permanentMac ? [l.permanentMac.toLowerCase()] : []));
      if (snap) {
        setSavedVersion(snap.savedVersion);
        setHasExistingConfig(snap.value.segments.some((s) => s !== mgmtSegment) || (!mgmtSegment && snap.value.links.length > 0) || Boolean(snap.value.dhcp?.length || snap.value.rules?.length));
      }
      setManagement(mgmtSegment && { segment: mgmtSegment.id, zone: mgmtSegment.zone });
      setSavedPorts(mgmtSegment ? ports : []);
      setDraft((cur) => {
        if (cur.mgmtMac) return cur;
        if (mgmtSegment) {
          const address = mgmtSegment.addressing.ipv4.addresses?.[0] ?? '';
          const range = defaultDhcpRange(address);
          const free = physical.filter((l) => !ports.includes((l.linkAddress ?? '').toLowerCase()));
          const wan = free.find((l) => l.operState.toUpperCase() === 'UP') ?? free[0];
          const link = saved?.links.find((l) => l.id === mgmtSegment.link);
          return {
            ...cur,
            mgmtMac: link?.permanentMac ?? '',
            mgmtName: link?.name ?? mgmtSegment.name,
            mgmtIpv4Address: address,
            mgmtIpv6Mode: 'none',
            // No pool to suggest outside a /24: the administrator enters one.
            ...(range ? { dhcpStart: range.start, dhcpEnd: range.end } : { dhcpStart: '', dhcpEnd: '' }),
            wanMac: wan?.linkAddress ?? '',
            wanName: wan?.name ?? 'wan0',
          };
        }
        const firstUp = physical.find((l) => l.operState.toUpperCase() === 'UP') ?? physical[0];
        const second = physical.find((l) => l !== firstUp);
        return {
          ...cur,
          mgmtMac: firstUp?.linkAddress ?? '',
          mgmtName: firstUp?.name ?? 'lan0',
          wanMac: second?.linkAddress ?? '',
          wanName: second?.name ?? 'wan0',
        };
      });
    } catch (error) {
      handleSessionError(error, setLoadError);
    } finally {
      setLoadingHost(false);
    }
  }, [api, handleSessionError]);

  // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void loadHostData(); }, [loadHostData]);

  const normalizedHostname = hostname.trim().toLowerCase();
  const hostnameValid = normalizedHostname === '' || hostnamePattern.test(normalizedHostname);
  const mgmtOptions = links.map((l) => ({ value: l.linkAddress ?? '', label: linkOptionLabel(l) }));
  const wanOptions = [
    { value: '', label: t('setup.wan.interface.none') },
    ...links.filter((l) => (l.linkAddress ?? '') !== draft.mgmtMac && !savedPorts.includes((l.linkAddress ?? '').toLowerCase())).map((l) => ({ value: l.linkAddress ?? '', label: linkOptionLabel(l) })),
  ];
  const wanSupportsDelegation = Boolean(draft.wanMac) && draft.wanIpv6Mode === 'dhcp6';
  const resolvedMgmtIpv6 = effectiveMgmtIpv6Mode(draft);

  const hasMgmtPort = Boolean(management) || Boolean(draft.mgmtMac);
  const canAdvanceMgmt =
    hasMgmtPort &&
    draft.mgmtIpv4Address.trim().includes('/') &&
    (!draft.serveDhcp || (Boolean(draft.dhcpStart.trim()) && Boolean(draft.dhcpEnd.trim()))) &&
    (draft.mgmtIpv6Mode !== 'static' || draft.mgmtIpv6Address.trim().includes('/'));

  const pppoeUsername = draft.wanPppoeUsername.trim();
  const pppoeVlanRaw = draft.wanPppoeVlanId.trim();
  const pppoeUsernameError = pppoeUsername ? validatePppoeUsername(draft.wanPppoeUsername) : undefined;
  const pppoePasswordError = draft.wanPppoePassword ? validatePppoePassword(draft.wanPppoePassword, false) : undefined;
  const pppoeVlanNum = /^[1-9]\d*$/.test(pppoeVlanRaw) ? Number(pppoeVlanRaw) : NaN;
  const pppoeVlanError = pppoeVlanRaw !== '' && !(pppoeVlanNum >= 1 && pppoeVlanNum <= 4094)
    ? t('setup.wan.pppoe.vlan.error')
    : undefined;

  const canAdvanceWan =
    !draft.wanMac ||
    ((draft.wanIpv4Mode !== 'none' || draft.wanIpv6Mode !== 'none') &&
      (draft.wanIpv4Mode !== 'static' || (draft.wanIpv4Address.trim().includes('/') && Boolean(draft.wanIpv4Gateway.trim()))) &&
      (draft.wanIpv4Mode !== 'pppoe' || (!validatePppoeUsername(draft.wanPppoeUsername) && !validatePppoePassword(draft.wanPppoePassword, true) && !pppoeVlanError)) &&
      (draft.wanIpv6Mode !== 'static' || (draft.wanIpv4Mode !== 'pppoe' && draft.wanIpv6Address.trim().includes('/') && Boolean(draft.wanIpv6Gateway.trim()))));

  // Refresh pending apply state from the engine so an expired rollback or external confirmation clears cleanly.
  const refreshPendingApply = useCallback(async () => {
    if (!pendingApply) return;
    try {
      const applies = await api.listApplies();
      const latest = applies.items.find((item) => item.id === pendingApply.id);
      if (!latest) return;
      if (latest.state === 'activating' || latest.state === 'awaiting_confirmation') {
        setPendingApply(latest);
      } else if (latest.state === 'confirmed') {
        setPendingApply(null);
        setCompleted(true);
        onComplete?.();
      } else {
        setPendingApply(null);
        setApplyError((latest.reason && engineText(latest.reason)) || t('setup.apply.ended', { id: latest.id, state: latest.state }));
      }
    } catch {
      // Transient poll errors while network transitions are expected; keep showing confirmation controls.
    }
  }, [api, pendingApply, onComplete]);

  useVisiblePoll(refreshPendingApply, 3_000, pendingApply !== null);

  async function saveAndApply() {
    setApplyBusy(true);
    setApplyError('');
    setHostnameWarning('');
    try {
      setTimeZone(selectedZone);
      let versionToApply = committedVersion;
      if (!versionToApply) {
        const ops = buildSetupOperations(draft, singletonVersions, management);
        const saved = await api.applyConfigChanges(ops, savedVersion);
        setSavedVersion(saved.savedVersion);
        setCommittedVersion(saved.savedVersion);
        if (draft.wanPppoePassword) updateDraft({ wanPppoePassword: '' });
        versionToApply = saved.savedVersion;
      }
      const preview = await api.previewNetwork(versionToApply);
      const errors = preview.findings.filter((f) => f.severity === 'error');
      if (errors.length > 0) {
        setApplyError(errors.map((e) => e.message).join(' '));
        return;
      }
      const applied = await api.apply(versionToApply, applyConfirmSeconds);
      if (applied.state !== 'activating' && applied.state !== 'awaiting_confirmation') {
        if (applied.state === 'confirmed') {
          setCompleted(true);
          onComplete?.();
          return;
        }
        setApplyError((applied.reason && engineText(applied.reason)) || t('setup.apply.notAwaiting', { id: applied.id, state: applied.state }));
        return;
      }
      // Retain pendingApply immediately before attempting the hostname change so confirmation and
      // rollback controls remain available even if setHostname fails.
      setPendingApply(applied);
      if (normalizedHostname && normalizedHostname !== initialHostname.toLowerCase()) {
        try {
          await api.setHostname(normalizedHostname);
          setInitialHostname(normalizedHostname);
        } catch (hostErr) {
          setHostnameWarning(t('setup.hostname.notUpdated', { error: apiErrorMessage(hostErr) }));
        }
      }
    } catch (error) {
      handleSessionError(error, setApplyError);
    } finally {
      setApplyBusy(false);
    }
  }

  async function finishApply(action: 'confirmation' | 'rollback') {
    if (!pendingApply) return;
    setConfirmBusy(true);
    setApplyError('');
    try {
      await api.finishApply(pendingApply.id, action);
      setPendingApply(null);
      if (action === 'confirmation') {
        setCompleted(true);
        onComplete?.();
      }
    } catch (error) {
      handleSessionError(error, setApplyError);
    } finally {
      setConfirmBusy(false);
    }
  }

  return (
    <Stack className="details" gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('setup.title')}</Title>
          <Text c="dimmed">{t('setup.description')}</Text>
        </div>
        {onComplete && !pendingApply && (
          <Button variant="subtle" onClick={onComplete}>{t('setup.skip')}</Button>
        )}
      </Group>

      {hasExistingConfig && !pendingApply && !completed && (
        <Alert color="yellow" role="status" title={t('setup.existing.title')}>
          {t('setup.existing.body')}
        </Alert>
      )}

      {loadError && (
        <Alert color="red" role="alert" title={t('setup.load.error')}>
          <Group justify="space-between" wrap="wrap">
            <Text size="sm">{loadError}</Text>
            <Button size="xs" variant="default" onClick={() => void loadHostData()}>{t('setup.load.retry')}</Button>
          </Group>
        </Alert>
      )}

      {loadingHost ? (
        <Loader aria-label={t('setup.load.loading')} />
      ) : (
        <Paper withBorder p="lg">
          <Stepper active={step} onStepClick={(next) => { if (!applyBusy && !committedVersion && !pendingApply && next < step) setStep(next); }}>
            <Stepper.Step label={t('setup.step.system')} description={t('setup.step.system.description')}>
              <Stack gap="md" mt="md">
                <TextInput
                  label={t('setup.system.hostname')}
                  description={t('setup.system.hostname.description')}
                  placeholder={examples.hostname}
                  value={hostname}
                  error={hostnameValid ? undefined : t('setup.system.hostname.error')}
                  onChange={(e) => setHostname(e.currentTarget.value)}
                />
                <Select
                  label={t('setup.system.timeZone')}
                  description={t('setup.system.timeZone.description')}
                  data={zoneChoices}
                  value={selectedZone}
                  searchable
                  allowDeselect={false}
                  onChange={(v) => { if (v) setSelectedZone(v); }}
                />
                <Text size="sm" c="dimmed" className="tabular">{t('setup.system.timeZone.preview', { time: formatTimestamp(previewAt, selectedZone) })}</Text>
                <Group justify="flex-end">
                  <Button disabled={!hostnameValid} onClick={() => setStep(1)}>{t('setup.next.management')}</Button>
                </Group>
              </Stack>
            </Stepper.Step>

            <Stepper.Step label={t('setup.step.management')} description={t('setup.step.management.description')}>
              <Stack gap="md" mt="md">
                {management ? (
                  <Stack gap="xs">
                    <Facts>
                      <Row label={t('setup.management.interface')}>
                        {draft.mgmtName}{draft.mgmtMac && <> (<Text span ff="monospace" inherit>{draft.mgmtMac}</Text>)</>}
                      </Row>
                      <Row label={t('setup.management.address')}>{draft.mgmtIpv4Address}</Row>
                    </Facts>
                    <Text size="sm" c="dimmed">{t('setup.management.kept')}</Text>
                  </Stack>
                ) : links.length === 0 ? (
                  <Alert color="yellow" role="status">{t('setup.management.noLinks')}</Alert>
                ) : (
                  <Select
                    label={t('setup.management.interface')}
                    data={mgmtOptions}
                    value={draft.mgmtMac}
                    allowDeselect={false}
                    onChange={(mac) => {
                      if (!mac) return;
                      const found = links.find((l) => l.linkAddress === mac);
                      updateDraft({
                        mgmtMac: mac,
                        mgmtName: found?.name ?? draft.mgmtName,
                        ...(draft.wanMac === mac ? { wanMac: '', wanPppoePassword: '' } : {}),
                      });
                    }}
                  />
                )}

                {!management && <TextInput
                  label={t('setup.management.ipv4.address')}
                  placeholder="192.168.1.1/24"
                  value={draft.mgmtIpv4Address}
                  onChange={(e) => {
                    const val = e.currentTarget.value;
                    const range = defaultDhcpRange(val);
                    updateDraft({
                      mgmtIpv4Address: val,
                      ...(range ? { dhcpStart: range.start, dhcpEnd: range.end } : {}),
                    });
                  }}
                />}
                <Switch
                  label={t('setup.management.serveDhcp')}
                  checked={draft.serveDhcp}
                  onChange={(e) => updateDraft({ serveDhcp: e.currentTarget.checked })}
                />
                {draft.serveDhcp && (
                  <div className="setup-grid">
                    <TextInput label={t('setup.management.dhcpStart')} value={draft.dhcpStart} onChange={(e) => updateDraft({ dhcpStart: e.currentTarget.value })} />
                    <TextInput label={t('setup.management.dhcpEnd')} value={draft.dhcpEnd} onChange={(e) => updateDraft({ dhcpEnd: e.currentTarget.value })} />
                  </div>
                )}
                <Switch
                  label={t('setup.management.serveDns')}
                  checked={draft.serveDns}
                  onChange={(e) => updateDraft({ serveDns: e.currentTarget.checked })}
                />

                {!management && <div>
                  <Text size="sm" fw={500} mb={4}>{t('setup.management.ipv6')}</Text>
                  <SegmentedControl
                    value={draft.mgmtIpv6Mode}
                    data={[
                      { value: 'none', label: t('setup.mode.none') },
                      { value: 'static', label: t('setup.mode.static') },
                      { value: 'delegated', label: t('setup.management.ipv6.delegated'), disabled: !wanSupportsDelegation },
                    ]}
                    onChange={(v) => updateDraft({ mgmtIpv6Mode: v as SetupNetworkDraft['mgmtIpv6Mode'] })}
                  />
                </div>}

                {draft.mgmtIpv6Mode === 'static' && (
                  <TextInput
                    label={t('setup.management.ipv6.address')}
                    placeholder={examples.mgmtIpv6}
                    value={draft.mgmtIpv6Address}
                    onChange={(e) => updateDraft({ mgmtIpv6Address: e.currentTarget.value })}
                  />
                )}

                <Group justify="space-between">
                  <Button variant="default" onClick={() => setStep(0)}>{t('setup.back')}</Button>
                  <Button disabled={!canAdvanceMgmt} onClick={() => setStep(2)}>{t('setup.next.wan')}</Button>
                </Group>
              </Stack>
            </Stepper.Step>

            <Stepper.Step label={t('setup.step.wan')} description={t('setup.step.wan.description')}>
              <Stack gap="md" mt="md">
                <Select
                  label={t('setup.wan.interface')}
                  data={wanOptions}
                  value={draft.wanMac}
                  allowDeselect={false}
                  onChange={(mac) => {
                    const value = mac ?? '';
                    const found = links.find((l) => l.linkAddress === value);
                    updateDraft({ wanMac: value, wanName: found?.name ?? 'wan0', ...(!value ? { wanPppoePassword: '' } : {}) });
                  }}
                />

                {draft.wanMac && (
                  <>
                    <div>
                      <Text size="sm" fw={500} mb={4}>{t('setup.wan.ipv4')}</Text>
                      <SegmentedControl
                        value={draft.wanIpv4Mode}
                        data={[
                          { value: 'dhcp', label: DHCP },
                          { value: 'pppoe', label: PPPOE },
                          { value: 'static', label: t('setup.mode.static') },
                          { value: 'none', label: t('setup.mode.none') },
                        ]}
                        onChange={(v) => {
                          const mode = v as SetupNetworkDraft['wanIpv4Mode'];
                          updateDraft({
                            wanIpv4Mode: mode,
                            ...(mode === 'pppoe' && draft.wanIpv6Mode === 'static' ? { wanIpv6Mode: 'none' } : {}),
                            ...(mode !== 'pppoe' && draft.wanPppoePassword ? { wanPppoePassword: '' } : {}),
                          });
                        }}
                      />
                    </div>

                    {draft.wanIpv4Mode === 'pppoe' && (
                      <>
                        <div className="setup-grid">
                          <TextInput
                            label={t('setup.wan.pppoe.username')}
                            autoComplete="off"
                            required
                            placeholder={examples.pppoeUser}
                            value={draft.wanPppoeUsername}
                            error={pppoeUsernameError}
                            onChange={(e) => updateDraft({ wanPppoeUsername: e.currentTarget.value })}
                          />
                          <PasswordInput
                            label={t('setup.wan.pppoe.password')}
                            autoComplete="new-password"
                            required
                            value={draft.wanPppoePassword}
                            error={pppoePasswordError}
                            onChange={(e) => updateDraft({ wanPppoePassword: e.currentTarget.value })}
                          />
                        </div>
                        <TextInput
                          label={t('setup.wan.pppoe.vlan')}
                          description={t('setup.wan.pppoe.vlan.description')}
                          inputMode="numeric"
                          placeholder="6"
                          value={draft.wanPppoeVlanId}
                          error={pppoeVlanError}
                          onChange={(e) => updateDraft({ wanPppoeVlanId: e.currentTarget.value })}
                        />
                      </>
                    )}

                    {draft.wanIpv4Mode === 'static' && (
                      <div className="setup-grid">
                        <TextInput label={t('setup.wan.ipv4.address')} placeholder="203.0.113.2/30" value={draft.wanIpv4Address} onChange={(e) => updateDraft({ wanIpv4Address: e.currentTarget.value })} />
                        <TextInput label={t('setup.wan.ipv4.gateway')} placeholder="203.0.113.1" value={draft.wanIpv4Gateway} onChange={(e) => updateDraft({ wanIpv4Gateway: e.currentTarget.value })} />
                      </div>
                    )}

                    <div>
                      <Text size="sm" fw={500} mb={4}>{t('setup.wan.ipv6')}</Text>
                      <SegmentedControl
                        value={draft.wanIpv6Mode}
                        data={[
                          { value: 'none', label: t('setup.mode.none') },
                          { value: 'dhcp6', label: DHCPV6 },
                          { value: 'slaac', label: SLAAC },
                          { value: 'static', label: t('setup.mode.static'), disabled: draft.wanIpv4Mode === 'pppoe' },
                        ]}
                        onChange={(v) => updateDraft({ wanIpv6Mode: v as SetupNetworkDraft['wanIpv6Mode'] })}
                      />
                    </div>

                    {draft.wanIpv6Mode === 'dhcp6' && (
                      <TextInput
                        label={t('setup.wan.ipv6.prefixLength')}
                        placeholder="56"
                        value={draft.wanDhcp6PrefixLen}
                        onChange={(e) => updateDraft({ wanDhcp6PrefixLen: e.currentTarget.value })}
                      />
                    )}

                    {draft.wanIpv6Mode === 'static' && (
                      <div className="setup-grid">
                        <TextInput label={t('setup.wan.ipv6.address')} placeholder={examples.wanIpv6} value={draft.wanIpv6Address} onChange={(e) => updateDraft({ wanIpv6Address: e.currentTarget.value })} />
                        <TextInput label={t('setup.wan.ipv6.gateway')} placeholder={examples.wanIpv6Gateway} value={draft.wanIpv6Gateway} onChange={(e) => updateDraft({ wanIpv6Gateway: e.currentTarget.value })} />
                      </div>
                    )}

                    {(draft.wanIpv4Mode === 'static' || draft.wanIpv6Mode === 'static') && (
                      <TextInput
                        label={t('setup.wan.dns')}
                        description={t('setup.wan.dns.description')}
                        placeholder="1.1.1.1, 9.9.9.9"
                        value={draft.wanDnsServers}
                        onChange={(e) => updateDraft({ wanDnsServers: e.currentTarget.value })}
                      />
                    )}
                  </>
                )}

                <Group justify="space-between">
                  <Button variant="default" onClick={() => setStep(1)}>{t('setup.back')}</Button>
                  <Button disabled={!canAdvanceWan} onClick={() => setStep(3)}>{t('setup.next.review')}</Button>
                </Group>
              </Stack>
            </Stepper.Step>

            <Stepper.Step label={t('setup.step.review')} description={t('setup.step.review.description')}>
              <Stack gap="md" mt="md">
                {applyError && <Alert color="red" role="alert" title={t('setup.apply.failed')}>{applyError}</Alert>}
                {hostnameWarning && <Alert color="yellow" role="status" title={t('setup.hostname.warning')}>{hostnameWarning}</Alert>}

                {pendingApply ? (
                  <Alert color="orange" role="status" title={t('setup.pending.title')}>
                    <Stack gap="sm">
                      {pendingApply.deadline ? (
                        <Text size="sm">
                          {t('setup.pending.deadline.before', { id: pendingApply.id })}{' '}
                          <strong>{formatTime(pendingApply.deadline, selectedZone)}</strong>
                          {t('setup.pending.deadline.after')}
                        </Text>
                      ) : (
                        <Text size="sm">
                          {t('setup.pending.timer.before', { id: pendingApply.id })}{' '}
                          <strong>{t('setup.pending.timer.expires')}</strong>
                          {t('setup.pending.timer.after')}
                        </Text>
                      )}
                      <Group>
                        <Button color="green" loading={confirmBusy} onClick={() => void finishApply('confirmation')}>{t('setup.pending.confirm')}</Button>
                        <Button color="red" variant="light" loading={confirmBusy} onClick={() => void finishApply('rollback')}>{t('setup.pending.rollback')}</Button>
                      </Group>
                    </Stack>
                  </Alert>
                ) : (
                  <>
                    <Facts>
                      <Row label={t('setup.review.hostname')}>{normalizedHostname || initialHostname || t('setup.review.unchanged')}</Row>
                      <Row label={t('setup.system.timeZone')}>{selectedZone}</Row>
                      <Row label={t('setup.review.management')}>
                        {draft.mgmtName}{draft.mgmtMac && <> (<Text span ff="monospace" inherit>{draft.mgmtMac}</Text>)</>} ·{' '}
                        {draft.mgmtIpv4Address}
                        {resolvedMgmtIpv6 !== 'none' ? ` · ${(resolvedMgmtIpv6 === 'static' ? t('setup.review.ipv6', { value: draft.mgmtIpv6Address }) : t('setup.review.ipv6Delegated'))}` : ''}
                      </Row>
                      <Row label={t('setup.review.services')}>
                        {`${draft.serveDhcp ? t('setup.review.dhcp', { start: draft.dhcpStart, end: draft.dhcpEnd }) : t('setup.review.noDhcp')} · ${draft.serveDns ? t('setup.review.dns') : t('setup.review.noDns')}`}
                      </Row>
                      <Row label={t('setup.step.wan')}>
                        {draft.wanMac ? (
                          <>
                            {draft.wanName} (<Text span ff="monospace" inherit>{draft.wanMac}</Text>)
                            {draft.wanIpv4Mode === 'pppoe'
                              ? ` · ${pppoeVlanRaw ? t('setup.review.pppoeVlan', { username: pppoeUsername, vlan: pppoeVlanRaw }) : t('setup.review.pppoe', { username: pppoeUsername })}`
                              : ` · ${t('setup.review.ipv4', { value: draft.wanIpv4Mode })}`}
                            {draft.wanIpv6Mode !== 'none' ? ` · ${t('setup.review.ipv6', { value: draft.wanIpv6Mode })}` : ''} ·{' '}
                            <Badge size="sm" variant="light">{t('setup.review.nat')}</Badge>
                          </>
                        ) : (
                          t('setup.review.noWan')
                        )}
                      </Row>
                    </Facts>
                    <Text size="sm" c="dimmed">
                      {t('setup.review.timer', { seconds: applyConfirmSeconds })}
                    </Text>
                    <Group justify="space-between">
                      <Button variant="default" disabled={applyBusy || committedVersion !== null} onClick={() => setStep(2)}>{t('setup.back')}</Button>
                      <Button loading={applyBusy} disabled={!hasMgmtPort} onClick={() => void saveAndApply()}>
                        {committedVersion ? t('setup.apply.retry') : t('setup.apply.save')}
                      </Button>
                    </Group>
                  </>
                )}
              </Stack>
            </Stepper.Step>
          </Stepper>
        </Paper>
      )}
    </Stack>
  );
}
