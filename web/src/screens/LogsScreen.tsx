import { Alert, Anchor, Badge, Button, Checkbox, Group, Loader, NumberInput, Paper, ScrollArea, Select, Stack, Switch, Table, Text, TextInput, Title } from '@mantine/core';
import { type FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { LogEntry, LogForwarding, LogSource, LogTransport, PKICA, SavedObject, LogSettings, Session } from '../types';

// The image keeps 30 days while no setting says otherwise.
const defaultRetentionDays = 30;

const sources: LogSource[] = ['firewall', 'dhcp', 'dns', 'andaru'];
const periods = { hour: 3600, day: 86400, week: 7 * 86400, all: 0 } as const;
type Period = keyof typeof periods;

// syslog priorities: 0 to 3 are errors, 4 a warning, 5 to 7 notices, information and debugging.
const priorityColor = (priority: number) => (priority <= 3 ? 'red' : priority === 4 ? 'yellow' : 'gray');
const sourceLabel = (source: LogSource) => ({ firewall: t('logs.source.firewall'), dhcp: t('logs.source.dhcp'), dns: t('logs.source.dns'), andaru: t('logs.source.andaru') })[source];
const priorityLabel = (priority: number) => (priority <= 3 ? t('logs.priority.error') : priority === 4 ? t('logs.priority.warning') : priority === 7 ? t('logs.priority.debug') : t('logs.priority.info'));

interface LogsScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

export function LogsScreen({ api, session, onSaved, onSessionLost }: LogsScreenProps) {
  const canRead = session.capabilities.includes('logs.read');
  const canReadSettings = session.capabilities.includes('configuration.read');
  return (
    <Stack>
      <div><Title order={2}>{t('page.system.logs')}</Title><Text c="dimmed">{t('logs.description')}</Text></div>
      {canRead && <LogViewer api={api} onSessionLost={onSessionLost} />}
      {canReadSettings && <LogSettingsPanels api={api} canWrite={session.capabilities.includes('configuration.write')} onSaved={onSaved} onSessionLost={onSessionLost} />}
    </Stack>
  );
}

function LogViewer({ api, onSessionLost }: { api: ApiClient; onSessionLost(): void }) {
  const timeZone = useTimeZone();
  const [source, setSource] = useState<LogSource>('andaru');
  const [period, setPeriod] = useState<Period>('day');
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [nextCursor, setNextCursor] = useState('');
  const [since, setSince] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const requestId = useRef(0);
  useEffect(() => () => { requestId.current += 1; }, []);

  const read = useCallback(async (cursor: string, from: string | undefined) => {
    const id = ++requestId.current;
    setLoading(true);
    setError('');
    try {
      const page = await api.logs(source, from, cursor);
      if (id !== requestId.current) return;
      setEntries((current) => (cursor ? [...current, ...page.items] : page.items));
      setNextCursor(page.nextCursor ?? '');
    } catch (requestError) {
      if (id !== requestId.current) return;
      // A first page that fails leaves nothing of the last source or period on screen.
      if (!cursor) {
        setEntries([]);
        setNextCursor('');
      }
      reportError(requestError, onSessionLost, setError);
    } finally {
      if (id === requestId.current) setLoading(false);
    }
  }, [api, onSessionLost, source]);

  // A refresh reads the period up to now; older pages keep the start it was read with.
  const load = useCallback(() => {
    const from = periods[period] ? new Date(Date.now() - periods[period] * 1000).toISOString() : undefined;
    setSince(from);
    return read('', from);
  }, [period, read]);

  // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount and on a new filter, not derived state
  useEffect(() => { void load(); }, [load]);

  const periodLabels: Record<Period, string> = { hour: t('logs.period.hour'), day: t('logs.period.day'), week: t('logs.period.week'), all: t('logs.period.all') };
  return (
    <Stack>
      <Group align="flex-end" wrap="wrap">
        <Select label={t('logs.source.label')} allowDeselect={false} value={source} data={sources.map((value) => ({ value, label: sourceLabel(value) }))} onChange={(value) => value && setSource(value as LogSource)} />
        <Select label={t('logs.period.label')} allowDeselect={false} value={period} data={(Object.keys(periods) as Period[]).map((value) => ({ value, label: periodLabels[value] }))} onChange={(value) => value && setPeriod(value as Period)} />
        <Button variant="default" loading={loading && entries.length > 0} onClick={() => void load()}>{t('common.refresh')}</Button>
      </Group>
      {source === 'firewall' && <Text c="dimmed" size="sm">{t('logs.source.firewallHelp')}</Text>}
      {error && <Alert color="red" role="alert" title={t('logs.failed')}>{error}</Alert>}
      {loading && entries.length === 0 ? <Loader aria-label={t('logs.loading')} /> : entries.length === 0 ? (!error && <Alert role="status">{t('logs.empty')}</Alert>) : (
        <ScrollArea>
          <Table className="data-table" striped>
            <Table.Thead><Table.Tr><Table.Th>{t('logs.column.time')}</Table.Th><Table.Th>{t('logs.column.priority')}</Table.Th><Table.Th>{t('logs.column.program')}</Table.Th><Table.Th>{t('logs.column.message')}</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {entries.map((entry, index) => (
                <Table.Tr key={`${entry.time}-${index}`}>
                  <Table.Td data-label={t('logs.column.time')} className="tabular">{formatTimestamp(entry.time, timeZone)}</Table.Td>
                  <Table.Td data-label={t('logs.column.priority')}><Badge size="sm" className="plain-badge" variant="light" color={priorityColor(entry.priority)}>{priorityLabel(entry.priority)}</Badge></Table.Td>
                  <Table.Td data-label={t('logs.column.program')}>{entry.identifier || '—'}</Table.Td>
                  <Table.Td data-label={t('logs.column.message')}><Text size="sm" ff="monospace" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{entry.message}</Text></Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      )}
      {nextCursor && <Button loading={loading} variant="default" onClick={() => void read(nextCursor, since)}>{t('logs.loadMore')}</Button>}
    </Stack>
  );
}

interface SettingsProps { api: ApiClient; canWrite: boolean; onSaved(): void; onSessionLost(): void }

// The retention and forwarding panels save one settings object, each its own fields, on the version either last saw.
function LogSettingsPanels({ api, canWrite, onSaved, onSessionLost }: SettingsProps) {
  const [saved, setSaved] = useState<SavedObject<LogSettings> | null>();
  const [failure, setFailure] = useState('');

  useEffect(() => {
    let live = true;
    api.logSettings().then((result) => { if (live) setSaved(result); }, (error) => { if (live) reportError(error, onSessionLost, setFailure); });
    return () => { live = false; };
  }, [api, onSessionLost]);

  const panel = { api, canWrite, onSessionLost, saved, failure, onSaved: (result: SavedObject<LogSettings>) => { setSaved(result); onSaved(); } };
  return (
    <>
      <RetentionSettings {...panel} />
      <ForwardingSettings {...panel} />
    </>
  );
}

interface PanelProps {
  api: ApiClient;
  canWrite: boolean;
  saved: SavedObject<LogSettings> | null | undefined;
  failure: string;
  onSaved(result: SavedObject<LogSettings>): void;
  onSessionLost(): void;
}

function RetentionSettings({ api, canWrite, saved, failure: readFailure, onSaved, onSessionLost }: PanelProps) {
  const current = saved?.value.retentionDays ?? defaultRetentionDays;
  const [days, setDays] = useState<number | string>(current);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [notice, setNotice] = useState('');
  // A newly read or saved retention replaces what is typed; the forwarding panel's save leaves it.
  const [shown, setShown] = useState(current);
  if (shown !== current) {
    setShown(current);
    setDays(current);
  }

  const valid = typeof days === 'number' && Number.isInteger(days) && days >= 1 && days <= 90;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy || !valid || saved === undefined) return;
    setBusy(true);
    setFailure('');
    setNotice('');
    try {
      const result = await api.saveLogSettings({ ...saved?.value, retentionDays: Number(days) }, saved?.version ?? '0');
      onSaved(result);
      setNotice(t('logs.retention.saved'));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      setFailure(saveFailure(error, new Map(), t('logs.retention.what')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="logs-retention">
      <form onSubmit={(event) => void submit(event)}>
        <Stack gap="xs">
          <Title order={3} size="h5" id="logs-retention">{t('logs.retention.title')}</Title>
          {saved === undefined ? (!readFailure && <Loader size="sm" aria-label={t('logs.retention.loading')} />) : (
            <Group align="flex-end" wrap="wrap">
              <NumberInput label={t('logs.retention.label')} description={t('logs.retention.help')} min={1} max={90} allowDecimal={false} clampBehavior="strict"
                disabled={!canWrite || busy} value={days} onChange={setDays} error={valid ? undefined : t('logs.retention.range')} />
              {canWrite && <Button type="submit" loading={busy} disabled={!valid || days === current}>{t('common.save')}</Button>}
            </Group>
          )}
          {(failure || readFailure) && <Alert color="red" role="alert">{failure || readFailure}</Alert>}
          {notice && <Alert role="status">{notice}</Alert>}
        </Stack>
      </form>
    </Paper>
  );
}

const transports: LogTransport[] = ['udp', 'tcp', 'tls'];
const defaultPorts: Record<LogTransport, number> = { udp: 514, tcp: 514, tls: 6514 };

interface ForwardingDraft { enabled: boolean; host: string; port: string; transport: LogTransport; sources: LogSource[]; caId: string }

function forwardingDraft(f: LogForwarding | undefined): ForwardingDraft {
  if (!f) return { enabled: false, host: '', port: '', transport: 'udp', sources: [...sources], caId: '' };
  return { enabled: f.enabled, host: f.host ?? '', port: f.port ? String(f.port) : '', transport: f.transport ?? 'udp', sources: f.sources ?? [], caId: f.caId ?? '' };
}

// forwardingPayload is what a draft saves: the sources in the screen's order, and a CA over TLS only.
function forwardingPayload(d: ForwardingDraft): LogForwarding {
  const out: LogForwarding = { enabled: d.enabled, host: d.host.trim(), transport: d.transport, sources: sources.filter((s) => d.sources.includes(s)) };
  if (d.port.trim()) out.port = Number(d.port.trim());
  if (d.transport === 'tls' && d.caId) out.caId = d.caId;
  return out;
}

// forwardingErrors sorts a refusal by field: a singleton's own write answers paths below it (/forwarding/host), the
// validator names it (/logs/forwarding/host).
function forwardingErrors(error: unknown) {
  return fieldErrors(error, (path) => /^(?:\/logs)?\/forwarding\/(host|port|transport|sources|caId)/.exec(path)?.[1] ?? '');
}

function ForwardingSettings({ api, canWrite, saved, onSaved, onSessionLost }: PanelProps) {
  const [draft, setDraft] = useState(() => forwardingDraft(saved?.value.forwarding));
  const [cas, setCAs] = useState<Array<SavedObject<PKICA>> | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [notice, setNotice] = useState('');
  const [errors, setErrors] = useState(new Map<string, string>());
  // A newly read or saved forwarding replaces what is typed; the retention panel's save leaves it.
  const savedPayload = JSON.stringify(forwardingPayload(forwardingDraft(saved?.value.forwarding)));
  const [shown, setShown] = useState(savedPayload);
  if (shown !== savedPayload) {
    setShown(savedPayload);
    setDraft(forwardingDraft(saved?.value.forwarding));
  }

  // Without the CAs the picker offers the system trust store only; the save still checks a stored reference.
  useEffect(() => {
    let live = true;
    api.pkiCAs().then((list) => { if (live) setCAs(list.items); }, (error) => { if (live && error instanceof ApiError && error.status === 401) onSessionLost(); });
    return () => { live = false; };
  }, [api, onSessionLost]);

  if (saved === undefined) return null;
  const patch = (p: Partial<ForwardingDraft>) => setDraft((d) => ({ ...d, ...p }));
  const portText = draft.port.trim();
  const portValid = portText === '' || (/^\d+$/.test(portText) && Number(portText) >= 1 && Number(portText) <= 65535);
  const valid = draft.host.trim() !== '' && draft.sources.length > 0 && portValid;
  const payload = forwardingPayload(draft);
  const changed = JSON.stringify(payload) !== savedPayload;
  const caOptions = (cas ?? []).map((c) => ({ value: c.value.id, label: c.value.subject ? `${c.value.name} (${c.value.subject})` : c.value.name }));
  // Only a CA list that was read can say a CA is missing from it.
  if (draft.caId && !caOptions.some((o) => o.value === draft.caId)) caOptions.push({ value: draft.caId, label: cas ? t('logs.forwarding.caMissing', { id: draft.caId }) : draft.caId });
  const transportLabels: Record<LogTransport, string> = { udp: t('logs.forwarding.transport.udp'), tcp: t('logs.forwarding.transport.tcp'), tls: t('logs.forwarding.transport.tls') };
  const disabled = !canWrite || busy;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy || !valid) return;
    setBusy(true);
    setFailure('');
    setNotice('');
    setErrors(new Map());
    try {
      const result = await api.saveLogSettings({ ...saved?.value, forwarding: payload }, saved?.version ?? '0');
      onSaved(result);
      setNotice(t('logs.forwarding.saved'));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      const fields = forwardingErrors(error);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('logs.forwarding.what')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="logs-forwarding">
      <form onSubmit={(event) => void submit(event)}>
        <Stack gap="sm">
          <div>
            <Title order={3} size="h5" id="logs-forwarding">{t('logs.forwarding.title')}</Title>
            <Text c="dimmed" size="sm">{t('logs.forwarding.description')}</Text>
          </div>
          <Switch label={t('logs.forwarding.enable')} checked={draft.enabled} disabled={disabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
          <Group align="flex-start" wrap="wrap">
            <TextInput label={t('logs.forwarding.host')} description={t('logs.forwarding.hostHelp')} required disabled={disabled} value={draft.host}
              error={errors.get('host')} onChange={(e) => patch({ host: e.currentTarget.value })} />
            <Select label={t('logs.forwarding.transport.label')} allowDeselect={false} disabled={disabled} value={draft.transport}
              data={transports.map((value) => ({ value, label: transportLabels[value] }))} error={errors.get('transport')}
              onChange={(value) => value && patch({ transport: value as LogTransport })} />
            <TextInput label={t('logs.forwarding.port')} inputMode="numeric" styles={{ wrapper: { maxWidth: '8rem' } }} disabled={disabled} value={draft.port}
              placeholder={String(defaultPorts[draft.transport])} error={errors.get('port') ?? (portValid ? undefined : t('logs.forwarding.portRange'))}
              onChange={(e) => patch({ port: e.currentTarget.value })} />
          </Group>
          <Checkbox.Group label={t('logs.forwarding.sources')} value={draft.sources} error={errors.get('sources') ?? (draft.sources.length === 0 ? t('logs.forwarding.sourcesRequired') : undefined)}
            onChange={(value) => patch({ sources: value as LogSource[] })}>
            <Group mt="xs">
              {sources.map((s) => <Checkbox key={s} value={s} label={sourceLabel(s)} disabled={disabled} />)}
            </Group>
          </Checkbox.Group>
          {draft.transport === 'tls' ? (
            <Stack gap={4}>
              <Select label={t('logs.forwarding.ca')} description={t('logs.forwarding.caHelp')} placeholder={t('logs.forwarding.systemTrust')} searchable clearable disabled={disabled}
                nothingFoundMessage={t('logs.forwarding.noCa')} data={caOptions} value={draft.caId || null} error={errors.get('caId')}
                onChange={(value) => patch({ caId: value ?? '' })} />
              <Text size="xs">
                <Anchor component={Link} to="/system/certificates" size="xs">{canWrite ? t('logs.forwarding.manageCertificates') : t('logs.forwarding.viewCertificates')}</Anchor>
              </Text>
            </Stack>
          ) : draft.enabled && (
            <Alert color="yellow" role="status" title={t('logs.forwarding.cleartextTitle')}>{t('logs.forwarding.cleartextBody')}</Alert>
          )}
          {canWrite && <Group><Button type="submit" loading={busy} disabled={!valid || !changed}>{t('common.save')}</Button></Group>}
          {failure && <Alert color="red" role="alert">{failure}</Alert>}
          {notice && <Alert role="status">{notice}</Alert>}
        </Stack>
      </form>
    </Paper>
  );
}
