import { Alert, Anchor, Badge, Button, Group, Modal, Paper, Stack, Table, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router';
import { ApiClient, apiErrorMessage, reportError } from '../api';
import { bytes, duration, firmwareDate } from '../format';
import { t } from '../i18n';
import type { SafeModeReason, SafeModeStatus, SystemInfo, UpdateStatus } from '../types';
import { useVisiblePoll, type Resource } from '../useResource';
import { Loaded } from './Loaded';

const hostnamePattern = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const hostnameError = t('system.hostname.invalid');

type System = Resource<{ info: SystemInfo; loadedAt: number } | undefined>;

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <Table.Tr><Table.Th scope="row">{label}</Table.Th><Table.Td>{children}</Table.Td></Table.Tr>;
}

function Facts({ children }: { children: ReactNode }) {
  return <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0}><Table.Tbody>{children}</Table.Tbody></Table>;
}

const repository = 'https://github.com/andaru-project/andaru';

// Where the running version's source is, as the AGPL asks: a release's tag, a nightly's commit (v<date>.<N>.<commit>),
// and the repository for a build that names neither.
export function sourceUrl(version: string): string {
  if (/^\d+\.\d+\.\d+(-(a|b|rc)\.\d+)?$/.test(version)) return `${repository}/tree/v${version}`;
  const nightly = /^v\d{4}-\d{2}-\d{2}\.\d+\.([0-9a-f]{7,40})$/.exec(version);
  return nightly ? `${repository}/tree/${nightly[1]}` : repository;
}

function SourceLink({ version }: { version: string }) {
  return <Anchor href={sourceUrl(version)} target="_blank" rel="noopener noreferrer" size="xs">{t('system.source')}</Anchor>;
}

const list = (names: string[]) => (names.length > 0 ? names.join(', ') : t('system.none'));
const words = (...parts: string[]) => parts.filter(Boolean).join(' ');

// loadedAt is the browser's clock when the description arrived. The box's clock may differ from the browser's, so
// the box's time and uptime are its own at that moment plus the browser's time since: they move on a minute at a
// time, and when the tab is looked at again, without asking the box.
function useBoxClock(info: SystemInfo, loadedAt: number) {
  const [now, setNow] = useState(Date.now);
  useVisiblePoll(useCallback(() => setNow(Date.now()), []), 60_000);
  const clock = Date.parse(info.time) + Math.max(now - loadedAt, 0);
  const uptime = info.bootedAt ? (clock - Date.parse(info.bootedAt)) / 1000 : NaN;
  return (
    <>
      {/* The box's own clock, in UTC so it reads the same from anywhere: a firewall with a wrong clock misjudges certificates and logs. */}
      {Number.isFinite(clock) && <Row label={t('system.clock')}>{t('system.clockUtc', { time: new Date(clock).toISOString().slice(0, 16).replace('T', ' ') })}</Row>}
      {Number.isFinite(uptime) && uptime >= 0 && <Row label={t('system.uptime')}>{duration(uptime)}</Row>}
    </>
  );
}

export interface UpdateNotice {
  color: string;
  variant: 'filled' | 'light';
  pillLabel: string;
  navLabel?: string;
}

// eslint-disable-next-line react-refresh/only-export-components -- shared helper for SystemWidget and Shell
export function updateNotice(update?: UpdateStatus): UpdateNotice | null {
  if (!update || !update.supported) return null;
  if (update.rebootNeeded) {
    const version = update.staged?.version || (update.rollbackQueued ? update.rollback?.version : undefined) || t('system.update.fallbackName');
    return { color: 'teal', variant: 'filled', pillLabel: t('system.update.reboot', { version }), navLabel: t('system.update.rebootNav') };
  }
  if (update.state === 'available') {
    return {
      color: 'orange',
      variant: 'filled',
      pillLabel: t('system.update.available', { version: update.available?.version || t('system.update.newVersion') }),
      navLabel: t('system.update.availableNav'),
    };
  }
  if (update.state === 'up_to_date') {
    return { color: 'green', variant: 'light', pillLabel: t('system.update.upToDate') };
  }
  if (update.state === 'error') {
    return { color: 'red', variant: 'light', pillLabel: t('system.update.failed') };
  }
  return null;
}

const safeModeReasonLabel: Record<SafeModeReason, string> = {
  boot: t('system.safeMode.boot'),
  kernelArg: t('system.safeMode.kernelArg'),
  settingsHold: t('system.safeMode.settingsHold'),
};

// eslint-disable-next-line react-refresh/only-export-components -- shared helper for SystemWidget and Shell
export function formatSafeModeReasons(safeMode: SafeModeStatus): string {
  return safeMode.reasons.map((r) => safeModeReasonLabel[r] ?? r).join(', ');
}

function UpdatePill({ update }: { update?: UpdateStatus }) {
  const notice = updateNotice(update);
  if (!notice) return null;
  return (
    <Badge component={Link} to="/system/updates" size="xs" variant={notice.variant} color={notice.color} className="update-pill plain-badge">
      {notice.pillLabel}
    </Badge>
  );
}

// The dashboard's widget: what changes or says something is wrong, and a line each for the machine and its
// processor. The header names the box; the rest of what it is made of is looked up rarely, and is on the
// System details page.
export function SystemWidget({ info, loadedAt, update }: { info: SystemInfo; loadedAt: number; update?: UpdateStatus }) {
  const running = useBoxClock(info, loadedAt);
  // A guest that names no machine is still said to be one.
  const machine = words(info.hardware.vendor, info.hardware.product) || (info.guest ? t('system.virtualMachine') : '');
  return (
    <Facts>
      <Row label={t('system.version')}>
        <Group gap="xs" wrap="wrap">
          <span>{info.version}</span>
          <SourceLink version={info.version} />
          {info.safeMode?.active && <Badge size="xs" variant="filled" color="orange">{t('system.safeMode')}</Badge>}
          <UpdatePill update={update} />
        </Group>
      </Row>
      {running}
      {machine && <Row label={t('system.machine')}>{machine}</Row>}
      <Row label={t('system.cpu')}>{info.cpu.model || info.architecture}, {t('system.cores', { count: info.cpu.cores })}</Row>
    </Facts>
  );
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  const id = `system-${title.toLowerCase()}`;
  return <Paper component="section" withBorder p="md" aria-labelledby={id}><Title order={3} size="h5" mb="sm" id={id}>{title}</Title><Facts>{children}</Facts></Paper>;
}

// Everything the box says of itself, in three cards.
export function SystemFacts({ info, loadedAt }: { info: SystemInfo; loadedAt: number }) {
  const running = useBoxClock(info, loadedAt);
  const { cpu, hardware } = info;
  // Good news is only what the box calls so: a state this version does not know counts as unknown.
  const named = (states: string[]) => cpu.vulnerabilities.filter((item) => states.includes(item.state)).map((item) => item.name).join(', ');
  const vulnerable = named(['vulnerable']);
  const unknown = cpu.vulnerabilities.filter((item) => !['vulnerable', 'mitigated', 'not_affected'].includes(item.state)).map((item) => item.name).join(', ');
  const machine = words(hardware.vendor, hardware.product);
  const board = words(hardware.boardVendor, hardware.board);
  const firmware = words(hardware.biosVendor, hardware.biosVersion, firmwareDate(hardware.biosDate));
  return (
    <Stack className="details">
      <Card title={t('system.card.software')}>
        <Row label={t('system.hostname')}>{info.hostname || '—'}</Row>
        <Row label={t('system.version')}><Group gap="xs" wrap="wrap"><span>{info.version}</span><SourceLink version={info.version} /></Group></Row>
        {info.safeMode?.active && (() => {
          const reasons = formatSafeModeReasons(info.safeMode);
          return <Row label={t('system.safeMode')}>{reasons ? t('system.safeMode.activeReasons', { reasons }) : t('system.safeMode.active')}</Row>;
        })()}
        <Row label={t('system.kernel')}>{info.kernel}</Row>
        {running}
      </Card>
      <Card title={t('system.card.hardware')}>
        <Row label={t('system.machine')}>{[machine, info.guest && (info.guest !== 'unknown' ? t('system.virtualMachineKind', { kind: info.guest }) : t('system.virtualMachine'))].filter(Boolean).join(' · ') || '—'}</Row>
        {board && board !== machine && <Row label={t('system.board')}>{board}</Row>}
        {hardware.serial && <Row label={t('system.serial')}>{hardware.serial}</Row>}
        {firmware && <Row label={t('system.bios')}>{firmware}</Row>}
        {info.memoryBytes > 0 && <Row label={t('system.memory')}>{bytes(info.memoryBytes)}</Row>}
      </Card>
      <Card title={t('system.card.processor')}>
        <Row label={t('system.cpu')}>{cpu.model || info.architecture}, {t('system.cores', { count: cpu.cores })}{cpu.threads !== cpu.cores && `, ${t('system.threads', { count: cpu.threads })}`}</Row>
        {cpu.level && <Row label={t('system.level')}>{cpu.level}</Row>}
        {cpu.microcode && <Row label={t('system.microcode')}>{cpu.microcode}</Row>}
        <Row label={t('system.crypto')}>{list(cpu.features.cryptography)}</Row>
        <Row label={t('system.cpuSecurity')}>{list(cpu.features.security)}</Row>
        <Row label={t('system.virtualisation')}>{list([...cpu.features.virtualization, ...(info.iommu ? [t('system.iommuActive')] : [])])}</Row>
        <Row label={t('system.vulnerabilities')}>
          {cpu.vulnerabilities.length === 0 ? t('system.vulnerabilities.noReport') : !vulnerable && !unknown ? t('system.vulnerabilities.allMitigated') : (
            <>
              {vulnerable && <Text span inherit className="error-text">{t('system.vulnerabilities.notMitigated', { names: vulnerable })}</Text>}
              {vulnerable && unknown && '; '}
              {unknown && t('system.vulnerabilities.unknown', { names: unknown })}
            </>
          )}
        </Row>
      </Card>
    </Stack>
  );
}

export function SystemDetailsScreen({
  system,
  api,
  canRename = false,
  onSessionLost,
}: {
  system: System;
  api?: ApiClient;
  canRename?: boolean;
  onSessionLost?: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const [fieldError, setFieldError] = useState('');
  const [submitError, setSubmitError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const submittingRef = useRef(false);

  const currentHostname = system.data?.info.hostname ?? '';
  const normalizedDraft = draft.trim().toLowerCase();
  const liveInvalid = normalizedDraft !== '' && !hostnamePattern.test(normalizedDraft);
  const unchanged = normalizedDraft !== '' && normalizedDraft === currentHostname;

  function openRename() {
    setDraft(currentHostname);
    setFieldError('');
    setSubmitError('');
    setNotice('');
    setEditing(true);
  }

  function closeRename() {
    if (submittingRef.current) return;
    setEditing(false);
    setFieldError('');
    setSubmitError('');
  }

  async function saveHostname(event: FormEvent) {
    event.preventDefault();
    if (!api || submittingRef.current) return;
    if (!normalizedDraft || !hostnamePattern.test(normalizedDraft)) {
      setFieldError(hostnameError);
      return;
    }
    if (normalizedDraft === currentHostname) {
      setFieldError(t('system.hostname.unchanged'));
      return;
    }
    submittingRef.current = true;
    setBusy(true);
    setFieldError('');
    setSubmitError('');
    try {
      const updated = await api.setHostname(normalizedDraft);
      void system.reload();
      setEditing(false);
      setNotice(t('system.hostname.updated', { hostname: updated.hostname }));
    } catch (error) {
      if (onSessionLost) reportError(error, onSessionLost, setSubmitError);
      else setSubmitError(apiErrorMessage(error));
    } finally {
      submittingRef.current = false;
      setBusy(false);
    }
  }

  return (
    <Stack className="details">
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('page.system.details')}</Title>
          <Text c="dimmed">{t('system.description')}</Text>
        </div>
        {api && canRename && system.data && (
          <Button size="xs" variant="default" onClick={openRename}>{t('system.hostname.change')}</Button>
        )}
      </Group>
      {notice && <Alert color="green" role="status">{notice}</Alert>}
      <Loaded resource={system} what={t('system.what')}>{(loaded) => loaded && <SystemFacts info={loaded.info} loadedAt={loaded.loadedAt} />}</Loaded>
      <Modal
        opened={editing}
        onClose={closeRename}
        closeOnClickOutside={!busy}
        closeOnEscape={!busy}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
        lockScroll={false}
        title={t('system.hostname.change')}
      >
        <form onSubmit={saveHostname} noValidate>
          <Stack>
            {submitError && <Alert color="red" role="alert" title={t('system.hostname.notChanged')}>{submitError}</Alert>}
            <TextInput
              data-autofocus
              label={t('system.hostname')}
              description={t('system.hostname.description')}
              value={draft}
              disabled={busy}
              required
              error={fieldError || (liveInvalid ? hostnameError : undefined)}
              onChange={(event) => {
                setDraft(event.currentTarget.value);
                setFieldError('');
                setSubmitError('');
              }}
            />
            <Group justify="flex-end" gap="xs">
              <Button variant="default" disabled={busy} onClick={closeRename}>{t('common.cancel')}</Button>
              <Button type="submit" loading={busy} disabled={unchanged}>{t('system.hostname.save')}</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
