import { AccordionChevron, Alert, Anchor, Badge, Button, Drawer, Fieldset, Group, MultiSelect, NumberInput, Paper, Select, Stack, Switch, Text, Textarea, TextInput, Title, UnstyledButton } from '@mantine/core';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useInRouterContext } from 'react-router';
import { isAddressLiteral } from '../aliasLiteral';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { isIpv6Uplink, isUplink } from '../trafficFlow';
import { t } from '../i18n';
import { isDynamicAddressAlias, type ManagementConfig, type SavedLink, type SavedObject, type Segment, type Snapshot } from '../types';
import { AliasMultiSelect } from './AliasPicker';
import { CertificateSelect } from './CertificateSelect';
import { SaveAlert } from './SaveAlert';
import { SegmentCheckboxes } from './SegmentCheckboxes';
import { ZoneBadge, ZonePill, ZoneSelectionPill } from './ZoneBadge';

interface ManagementPanelProps {
  api: ApiClient;
  snapshot?: Snapshot;
  // The fingerprint of the certificate the web UI serves, when known.
  webCertificateSha256?: string;
  canWrite: boolean;
  canManageCertificates: boolean;
  onSaved(): void;
  onRefresh?(): void;
  onSessionLost(): void;
}

const fieldPattern = /^\/(?:management\/)?(segment|allowedSources|recoverySegments|zones|certificate|standby\/(?:address|gateway)|ssh\/(?:port|keys|segments))(?:\/|$)/;

// The fields under Advanced, as fieldPattern names them.
const advancedFields = ['zones', 'recoverySegments', 'standby/address', 'standby/gateway'];

// sshExtras are the segments SSH listens on besides the management segment, which the engine takes among them too.
function sshExtras(ids: string[] | undefined, managementSegment?: string | null) {
  return [...new Set(ids ?? [])].filter((id) => id !== managementSegment);
}

function SectionLink({ to, children }: { to: string; children: string }) {
  const inRouter = useInRouterContext();
  return inRouter
    ? <Anchor component={Link} to={to} size="sm">{children}</Anchor>
    : <Anchor href={to} size="sm">{children}</Anchor>;
}

function isLinkChainEnabled(linkId: string, linksById: Map<string, SavedLink>): boolean {
  const seen = new Set<string>();
  let current = linksById.get(linkId);
  while (current) {
    if (!current.enabled) return false;
    if (seen.has(current.id)) break;
    seen.add(current.id);
    current = current.parent ? linksById.get(current.parent) : undefined;
  }
  return true;
}

function segmentSummaryLabel(segment: Segment, zonesById: Map<string, string>, linksById: Map<string, SavedLink>): string {
  const zone = zonesById.get(segment.zone) ?? segment.zone;
  const parts = [zone, !isLinkChainEnabled(segment.link, linksById) ? t('management.segment.disabled') : undefined].filter(Boolean);
  return parts.length > 0 ? `${segment.name} (${parts.join(' · ')})` : segment.name;
}

interface ManagementEditorProps {
  api: ApiClient;
  initial: SavedObject<ManagementConfig> | null;
  snapshot: Snapshot;
  canManageCertificates: boolean;
  onClose(): void;
  onSaved(): void;
  onRefresh?(): void;
  onAbandoned(message: string): void;
  onSessionLost(): void;
}

function ManagementEditor({ api, initial, snapshot, canManageCertificates, onClose, onSaved, onRefresh, onAbandoned, onSessionLost }: ManagementEditorProps) {
  const [segmentId, setSegmentId] = useState(initial?.value.segment ?? '');
  const [allowedSources, setAllowedSources] = useState<string[]>(() => Array.from(new Set(initial?.value.allowedSources ?? [])));
  const [recoverySegments, setRecoverySegments] = useState<string[]>(() => initial?.value.recoverySegments ?? []);
  const [managementZones, setManagementZones] = useState<string[]>(() => Array.from(new Set(initial?.value.zones ?? [])));
  const [certificateId, setCertificateId] = useState(initial?.value.certificate ?? '');
  const [standbyAddress, setStandbyAddress] = useState(initial?.value.standby?.address ?? '');
  const [standbyGateway, setStandbyGateway] = useState(initial?.value.standby?.gateway ?? '');
  const [ssh, setSsh] = useState({ enabled: false, port: 22, passwords: false, ...initial?.value.ssh });
  const [sshKeys, setSshKeys] = useState((initial?.value.ssh?.keys ?? []).join('\n'));
  const [sshSegments, setSshSegments] = useState<string[]>(() => initial?.value.ssh?.segments ?? []);
  const sshChosen = sshExtras(sshSegments, segmentId); // not dropped from the draft: going back to a segment brings it back
  const [advancedOpen, setAdvancedOpen] = useState(managementZones.length > 0 || recoverySegments.length > 0 || Boolean(standbyAddress || standbyGateway));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);

  const open = useRef(true);
  const submitting = useRef(false);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  const failureRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled), [role="group"] ~ [role="alert"]');
    invalid?.scrollIntoView?.({ block: 'nearest' });
    // A checkbox group shows its error as an alert after it; the focus goes to its first box.
    (invalid?.matches('[role="alert"]') ? invalid.parentElement?.querySelector<HTMLElement>('[role="group"] input:not(:disabled)') : invalid)?.focus();
  }, [errorFocusTick]);

  const segments = snapshot.value.segments ?? [];
  const zones = snapshot.value.zones ?? [];
  const zonesById = new Map(zones.map((z) => [z.id, z.name]));
  const linksById = new Map(snapshot.value.links.map((l) => [l.id, l]));
  // Management is reached at a static IPv4 address and never reaches out; IPv6 beside it is static or delegated.
  const segmentOptions = segments.filter((seg) => seg.addressing.ipv4.mode === 'static' && (seg.addressing.ipv4.addresses?.length ?? 0) > 0 && !isUplink(seg, linksById) && !isIpv6Uplink(seg)).map((seg) => ({
    value: seg.id,
    label: segmentSummaryLabel(seg, zonesById, linksById),
  }));
  if (segmentId && !segmentOptions.some((o) => o.value === segmentId)) {
    const current = segments.find((seg) => seg.id === segmentId);
    segmentOptions.push({ value: segmentId, label: current ? segmentSummaryLabel(current, zonesById, linksById) : t('management.missing', { id: segmentId }) });
  }
  // A recovery segment is a trusted LAN bound on this node: not the management segment, and not one that reaches out.
  const recoveryOptions = segments
    .filter((seg) => recoverySegments.includes(seg.id) || (seg.id !== segmentId && seg.link && !isUplink(seg, linksById) && !isIpv6Uplink(seg)))
    .map((seg) => ({ value: seg.id, label: segmentSummaryLabel(seg, zonesById, linksById) }));
  // A saved recovery segment that no longer exists stays listed, so it can be removed.
  for (const id of recoverySegments) {
    if (!recoveryOptions.some((o) => o.value === id)) recoveryOptions.push({ value: id, label: t('management.missing', { id }) });
  }
  // A management zone holds no segment and no OpenVPN client used as an uplink: only interfaces such as an add-on's
  // tunnel. A saved one that no longer qualifies stays listed, so it can be removed.
  const zoneColors = new Map(zones.flatMap((z) => (z.color ? [[z.id, z.color] as const] : [])));
  const zoneOptions = zones
    .filter((z) => managementZones.includes(z.id) || (!segments.some((seg) => seg.zone === z.id)
      && !(snapshot.value.vpn?.openvpn ?? []).some((o) => o.enabled && o.role === 'client' && o.uplinkNat && o.zone === z.id)))
    .map((z) => ({ value: z.id, label: z.name }));
  for (const id of managementZones) {
    if (!zoneOptions.some((o) => o.value === id)) zoneOptions.push({ value: id, label: t('management.missing', { id }) });
  }
  const addressOptions = (snapshot.value.aliases?.addresses ?? [])
    .filter((a) => !isDynamicAddressAlias(a) || allowedSources.includes(a.id))
    .map((a) => ({ value: a.id, label: a.name }));
  const selectedSegment = segments.find((s) => s.id === segmentId);
  // The standby keeps one of the management segment's static IPv4 addresses; a saved one it no longer has stays listed.
  const standbyOptions = selectedSegment?.addressing.ipv4.mode === 'static' ? [...(selectedSegment.addressing.ipv4.addresses ?? [])] : [];
  if (standbyAddress && !standbyOptions.includes(standbyAddress)) standbyOptions.push(standbyAddress);
  const movingSegment = Boolean(initial?.value.segment && segmentId && initial.value.segment !== segmentId);
  const disabledSegment = Boolean(selectedSegment && !isLinkChainEnabled(selectedSegment.link, linksById));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;
    if (!segmentId) {
      setErrors(new Map([['segment', t('management.segment.required')]]));
      setFailure('');
      setErrorFocusTick((t) => t + 1);
      return;
    }
    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    const uniqueSources = Array.from(new Set(allowedSources));
    // An invalid port, under a field that is disabled while SSH is off, is not saved: the stored one stays.
    const port = ssh.enabled || (ssh.port >= 1 && ssh.port <= 65535) ? ssh.port : initial?.value.ssh?.port ?? 22;
    const keys = sshKeys.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
    const sshPayload = { enabled: ssh.enabled, port, passwords: ssh.passwords, ...(keys.length > 0 ? { keys } : {}), ...(sshChosen.length > 0 ? { segments: sshChosen } : {}) };
    const payload: ManagementConfig = {
      segment: segmentId,
      ...(uniqueSources.length > 0 ? { allowedSources: uniqueSources } : {}),
      ...(recoverySegments.length > 0 ? { recoverySegments } : {}),
      ...(managementZones.length > 0 ? { zones: Array.from(new Set(managementZones)) } : {}),
      ...(certificateId ? { certificate: certificateId } : {}),
      // Without its address there is no standby block; the engine refuses one without its gateway.
      ...(standbyAddress ? { standby: { address: standbyAddress, gateway: standbyGateway.trim() } } : {}),
      // Kept while off, so the port and password choice come back with it.
      ...(ssh.enabled || keys.length > 0 || sshChosen.length > 0 || initial?.value.ssh ? { ssh: sshPayload } : {}),
    };
    try {
      await api.saveManagement(payload, initial?.version ?? '0');
      onSaved();
      if (open.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && error.status === 412) {
        onRefresh?.();
      }
      if (!open.current) {
        onAbandoned(saveFailure(error, new Map(), t('management.what')));
        return;
      }
      const fields = fieldErrors(error, fieldPattern);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('management.what')));
      if (advancedFields.some((field) => fields.has(field))) setAdvancedOpen(true);
      if (fields.size > 0) setErrorFocusTick((t) => t + 1);
    } finally {
      submitting.current = false;
      if (open.current) setBusy(false);
    }
  }

  return (
    <Drawer
      opened
      onClose={() => { if (!submitting.current) onClose(); }}
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      position="right"
      size="md"
      title={initial ? t('management.edit') : t('management.configure')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} title={t('management.saveFailed')}>{failure}</SaveAlert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <Select
                data-autofocus
                openOnFocus={false} // the drawer focuses it as it opens: the menu would cover the next field
                label={t('management.segment.label')}
                description={t('management.segment.description')}
                placeholder={t('management.segment.placeholder')}
                required
                searchable
                allowDeselect={false}
                data={segmentOptions}
                nothingFoundMessage={segmentOptions.length === 0 ? t('management.segment.noneStatic') : t('management.segment.noMatch')}
                value={segmentId || null}
                error={errors.get('segment')}
                onChange={(value) => {
                  setSegmentId(value ?? '');
                  setRecoverySegments((ids) => ids.filter((id) => id !== value));
                }}
              />
              {movingSegment && (
                <Alert color="yellow" role="status" title={t('management.moving.title')}>
                  {t('management.moving.text')}
                </Alert>
              )}
              {disabledSegment && (
                <Alert color="orange" role="status" title={t('management.linkDisabled.title')}>
                  {t('management.linkDisabled.text')}
                </Alert>
              )}
              <AliasMultiSelect
                api={api}
                aliasType="addresses"
                excludeDynamic
                label={t('management.sources.label')}
                description={t('management.sources.description')}
                placeholder={t('management.sources.placeholder')}
                initialOptions={addressOptions}
                value={allowedSources}
                error={errors.get('allowedSources')}
                clearable
                onSessionLost={onSessionLost}
                onChange={(next) => setAllowedSources(Array.from(new Set(next)))}
              />
              {allowedSources.length > 0 && (
                <Alert color="yellow" role="status" title={t('management.sources.verify.title')}>
                  {t('management.sources.verify.text')}
                </Alert>
              )}
              <Text size="xs" c="dimmed">
                {t('management.sources.newAlias')}{' '}
                <Anchor href="/firewall/aliases" target="_blank" rel="noopener noreferrer" size="xs">{t('management.sources.newAliasLink')}</Anchor>.
              </Text>
              <CertificateSelect
                label={t('management.certificate.label')}
                description={t('management.certificate.description')}
                placeholder={t('management.certificate.builtIn')}
                clearable
                canManage={canManageCertificates}
                certificates={snapshot.value.pki?.certificates ?? []}
                value={certificateId}
                error={errors.get('certificate')}
                onChange={setCertificateId}
              />
              <Fieldset legend={t('management.ssh.label')} variant="filled">
                <Stack gap="xs">
                  <Text size="xs" c="dimmed">{t('management.ssh.description')}</Text>
                  <Switch label={t('management.ssh.enable')} checked={ssh.enabled}
                    onChange={(event) => { const enabled = event.currentTarget.checked; setSsh((s) => ({ ...s, enabled })); }} />
                  <NumberInput
                    label={t('management.ssh.port')}
                    min={1}
                    max={65535}
                    allowDecimal={false}
                    allowNegative={false}
                    disabled={!ssh.enabled}
                    value={ssh.port}
                    error={errors.get('ssh/port')}
                    onChange={(value) => setSsh((s) => ({ ...s, port: typeof value === 'number' ? value : Number(value) || 0 }))}
                  />
                  <Switch label={t('management.ssh.passwords')} description={t('management.ssh.passwordsHelp')} checked={ssh.passwords} disabled={!ssh.enabled}
                    onChange={(event) => { const passwords = event.currentTarget.checked; setSsh((s) => ({ ...s, passwords })); }} />
                  <SegmentCheckboxes label={t('management.ssh.segments')} description={t('management.ssh.segmentsHelp')}
                    segments={segments.filter((seg) => seg.id !== segmentId)} zones={zones} value={sshSegments}
                    missing={sshExtras([...(initial?.value.ssh?.segments ?? []), ...sshSegments], segmentId).filter((id) => !segments.some((seg) => seg.id === id))}
                    empty={<Text size="sm" c="dimmed">{t('management.ssh.segmentsEmpty')}</Text>} error={errors.get('ssh/segments')} onChange={setSshSegments} />
                  <Textarea label={t('management.ssh.keys')} description={t('management.ssh.keysHelp')} placeholder={t('management.ssh.keysPlaceholder')} autosize minRows={2} maxRows={8}
                    classNames={{ input: 'mono-input' }} spellCheck={false} value={sshKeys} error={errors.get('ssh/keys')} onChange={(event) => setSshKeys(event.currentTarget.value)} />
                </Stack>
              </Fieldset>
              <Paper component="section" withBorder p="md" aria-labelledby="management-advanced">
                <Title order={3} size="h5" id="management-advanced">
                  <UnstyledButton className="section-toggle" aria-expanded={advancedOpen} aria-controls="management-advanced-body" onClick={() => setAdvancedOpen((open) => !open)}>
                    <AccordionChevron aria-hidden />
                    <span>{t('management.advanced')}</span>
                  </UnstyledButton>
                </Title>
                {/* Not Collapse: a refused field in here takes the focus, which needs it shown at once. */}
                <div id="management-advanced-body" hidden={!advancedOpen}>
                  <Stack pt="sm">
                    <MultiSelect
                      label={t('management.zones.label')}
                      description={t('management.zones.description')}
                      placeholder={managementZones.length === 0 ? t('management.zones.placeholder') : undefined}
                      searchable
                      clearable
                      clearButtonProps={{ 'aria-label': t('management.zones.clear') }}
                      data={zoneOptions}
                      value={managementZones}
                      error={errors.get('zones')}
                      nothingFoundMessage={zoneOptions.length === 0 ? t('management.zones.noneEligible') : t('management.zones.noMatch')}
                      renderOption={({ option }) => (option.label === t('management.missing', { id: option.value })
                        ? <Text size="sm" className="error-text">{option.label}</Text>
                        : <ZonePill name={option.label} color={zoneColors.get(option.value)} />)}
                      renderPill={(input) => <ZoneSelectionPill {...input} colors={zoneColors} />}
                      onChange={(next) => setManagementZones(Array.from(new Set(next)))}
                    />
                    <MultiSelect
                      label={t('management.recovery.label')}
                      description={t('management.recovery.description')}
                      placeholder={recoverySegments.length === 0 ? t('management.recovery.placeholder') : undefined}
                      searchable
                      clearable
                      data={recoveryOptions}
                      value={recoverySegments}
                      error={errors.get('recoverySegments')}
                      onChange={setRecoverySegments}
                    />
                    <Fieldset legend={t('management.standby.label')} variant="filled">
                      <Stack gap="xs">
                        <Text size="xs" c="dimmed">{t('management.standby.description')}</Text>
                        <Select
                          label={t('management.standby.address')}
                          placeholder={t('management.standby.none')}
                          clearable
                          data={standbyOptions}
                          value={standbyAddress || null}
                          error={errors.get('standby/address')}
                          onChange={(value) => setStandbyAddress(value ?? '')}
                        />
                        <TextInput
                          label={t('management.standby.gateway')}
                          placeholder="192.168.1.1"
                          value={standbyGateway}
                          error={errors.get('standby/gateway')}
                          onChange={(event) => setStandbyGateway(event.currentTarget.value)}
                        />
                      </Stack>
                    </Fieldset>
                  </Stack>
                </div>
              </Paper>
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{t('management.save')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

export function ManagementPanel({ api, snapshot, webCertificateSha256, canWrite, canManageCertificates, onSaved, onRefresh, onSessionLost }: ManagementPanelProps) {
  const [opening, setOpening] = useState(false);
  const [openError, setOpenError] = useState('');
  const [editing, setEditing] = useState<{ current: SavedObject<ManagementConfig> | null; freshSnapshot: Snapshot } | null>(null);
  const openingRef = useRef(false);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  const mgmt = snapshot?.value.management;
  const segmentsById = new Map((snapshot?.value.segments ?? []).map((s) => [s.id, s]));
  const zonesById = new Map((snapshot?.value.zones ?? []).map((z) => [z.id, z]));
  const aliasesById = new Map((snapshot?.value.aliases?.addresses ?? []).map((a) => [a.id, a.name]));
  const certificatesById = new Map((snapshot?.value.pki?.certificates ?? []).map((c) => [c.id, c]));

  const mgmtSegment = mgmt ? segmentsById.get(mgmt.segment) : undefined;
  const mgmtZone = mgmtSegment ? zonesById.get(mgmtSegment.zone) : undefined;
  const mgmtCert = mgmt?.certificate ? certificatesById.get(mgmt.certificate) : undefined;
  const sources = mgmt?.allowedSources ?? [];
  const recovery = mgmt?.recoverySegments ?? [];
  const sshSegments = mgmt?.ssh?.enabled ? sshExtras(mgmt.ssh.segments, mgmt.segment) : [];
  const extraZones = Array.from(new Set(mgmt?.zones ?? []));

  const segmentBadge = (id: string) => {
    const seg = segmentsById.get(id);
    return seg
      ? <Badge key={id} variant="default" tt="none">{seg.name}</Badge>
      : <Badge key={id} variant="light" color="red" className="error-text" tt="none">{t('management.missing', { id })}</Badge>;
  };

  async function openEditor() {
    if (openingRef.current) return;
    openingRef.current = true;
    setOpening(true);
    setOpenError('');
    try {
      let current: SavedObject<ManagementConfig> | null = null;
      let freshSnapshot!: Snapshot;
      for (let attempt = 0; attempt < 2; attempt++) {
        [current, freshSnapshot] = await Promise.all([api.management(), api.config()]);
        if (JSON.stringify(current?.value ?? null) === JSON.stringify(freshSnapshot.value.management ?? null)) break;
      }
      if (!mountedRef.current) return;
      setEditing({ current, freshSnapshot });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (!mountedRef.current) return;
      reportError(error, onSessionLost, setOpenError);
    } finally {
      openingRef.current = false;
      if (mountedRef.current) setOpening(false);
    }
  }

  const canConfigure = Boolean(snapshot && canWrite && (segmentsById.size > 0 || Boolean(mgmt)));

  return (
    <>
      {snapshot && (
        <Paper withBorder p="md">
          <Stack gap="sm">
            <Group justify="space-between" align="flex-end" wrap="wrap">
              <div>
                <Title order={3} size="h4">{t('management.title')}</Title>
                <Text size="sm" c="dimmed">{t('management.intro')}</Text>
              </div>
              {canConfigure && (
                <Button size="xs" variant="default" loading={opening} onClick={() => void openEditor()}>
                  {mgmt ? t('management.edit') : t('management.configure')}
                </Button>
              )}
            </Group>

            {openError && <SaveAlert title={t('management.openFailed')} withCloseButton onClose={() => setOpenError('')}>{openError}</SaveAlert>}

            {!mgmt ? (
              <Alert color="orange" role="status" title={t('management.unset.title')}>
                {t('management.unset.text')}
              </Alert>
            ) : (
              <Stack gap="xs">
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" c="dimmed">{t('management.summary.segment')}</Text>
                  {mgmtSegment ? (
                    <>
                      <Text size="sm" fw={600}>{mgmtSegment.name}</Text>
                      <ZoneBadge name={mgmtZone?.name ?? mgmtSegment.zone} color={mgmtZone?.color} />
                    </>
                  ) : (
                    <Text size="sm" className="error-text" ff="monospace">{t('management.missing', { id: mgmt.segment })}</Text>
                  )}
                </Group>
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" c="dimmed">{t('management.summary.zones')}</Text>
                  {extraZones.length === 0 ? (
                    <Text size="sm">{t('management.summary.noZones')}</Text>
                  ) : extraZones.map((id) => {
                    const zone = zonesById.get(id);
                    return zone
                      ? <ZoneBadge key={id} name={zone.name} color={zone.color} />
                      : <Badge key={id} variant="light" color="red" className="error-text" tt="none">{t('management.missing', { id })}</Badge>;
                  })}
                </Group>
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" c="dimmed">{t('management.summary.sources')}</Text>
                  {sources.length === 0 ? (
                    <Text size="sm">{t(extraZones.length > 0 ? 'management.summary.anySourceOrZones' : 'management.summary.anySource')}</Text>
                  ) : (
                    <>
                      {sources.map((id, idx) => {
                        const name = aliasesById.get(id);
                        const literal = !name && isAddressLiteral(id);
                        return (
                          <Badge
                            key={`${id}-${idx}`}
                            variant={name || literal ? 'default' : 'light'}
                            color={name || literal ? undefined : 'red'}
                            ff={literal ? 'monospace' : undefined}
                            className={name ? 'alias' : literal ? undefined : 'alias error-text'}
                            tt="none"
                          >
                            {name ?? (literal ? id : t('management.missing', { id }))}
                          </Badge>
                        );
                      })}
                      <SectionLink to="/firewall/aliases">{t('management.summary.manageAliases')}</SectionLink>
                    </>
                  )}
                </Group>
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" c="dimmed">{t('management.summary.recovery')}</Text>
                  {recovery.length === 0 ? (
                    <Text size="sm">{t('management.summary.noRecovery')}</Text>
                  ) : recovery.map(segmentBadge)}
                </Group>
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" c="dimmed">{t('management.summary.certificate')}</Text>
                  {!mgmt.certificate ? (
                    <Text size="sm">{t('management.certificate.builtIn')}</Text>
                  ) : mgmtCert ? (
                    <Text size="sm" fw={600}>{mgmtCert.name}</Text>
                  ) : (
                    <Text size="sm" className="error-text" ff="monospace">{t('management.missing', { id: mgmt.certificate })}</Text>
                  )}
                  <SectionLink to="/system/certificates">{t('management.summary.manageCertificates')}</SectionLink>
                </Group>
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" c="dimmed">{t('management.summary.ssh')}</Text>
                  <Text size="sm">
                    {!mgmt.ssh?.enabled ? t('management.summary.sshOff')
                      : t(mgmt.ssh.passwords ? 'management.summary.sshPasswords' : 'management.summary.sshKeys', { port: mgmt.ssh.port ?? 22 })}
                  </Text>
                  {sshSegments.length > 0 && <Text size="sm" c="dimmed">{t('management.summary.sshAlso')}</Text>}
                  {sshSegments.map(segmentBadge)}
                </Group>
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" c="dimmed">{t('management.summary.standby')}</Text>
                  <Text size="sm" ff={mgmt.standby ? 'monospace' : undefined}>
                    {mgmt.standby ? t('management.summary.standbyVia', { address: mgmt.standby.address, gateway: mgmt.standby.gateway }) : t('management.summary.noStandby')}
                  </Text>
                </Group>
              </Stack>
            )}
            {webCertificateSha256 && (
              <Group gap="xs" wrap="wrap">
                <Text size="sm" c="dimmed">{t('management.summary.fingerprint')}</Text>
                <Text size="sm" ff="monospace" style={{ overflowWrap: 'anywhere' }}>{webCertificateSha256}</Text>
              </Group>
            )}
          </Stack>
        </Paper>
      )}

      {editing && (
        <ManagementEditor
          key={`${editing.current?.version ?? '0'}:${editing.freshSnapshot.savedVersion}`}
          api={api}
          initial={editing.current}
          snapshot={editing.freshSnapshot}
          canManageCertificates={canManageCertificates}
          onClose={() => setEditing(null)}
          onSaved={onSaved}
          onRefresh={onRefresh}
          onAbandoned={setOpenError}
          onSessionLost={onSessionLost}
        />
      )}
    </>
  );
}
