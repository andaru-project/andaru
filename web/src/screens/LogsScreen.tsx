import { Alert, Badge, Button, Checkbox, Group, Loader, NumberInput, Paper, ScrollArea, Select, Stack, Switch, Table, Tabs, Text, TextInput, Title } from '@mantine/core';
import { type FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { groupOfSet, logFilterNames, type LogFilters } from '../firewallLog';
import { t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import { useAddressBox } from '../pfblockerng/useAddressBox';
import { useFeedNames } from '../pfblockerng/feedNames';
import { familyName } from '../pfblockerng';
import { parseIp } from '../networkHelpers';
import { CertificateSelect } from './CertificateSelect';
import { ReloadButton } from './ReloadButton';
import type { FirewallLogSettings, LogEntry, LogForwarding, LogSource, LogTransport, PKICA, SavedObject, LogSettings, Session } from '../types';
import { useResource } from '../useResource';
import { trustableCertificates } from '../x509';
import { namesByInterface } from '../zones';
import { DnsLogRow } from './DnsLogRow';
import { FirewallLogFilters } from './FirewallLogFilters';
import { FirewallLogRow } from './FirewallLogRow';

// The image keeps 30 days while no setting says otherwise.
const defaultRetentionDays = 30;
// The firewall log's journal has limits of its own: 30 days too, and this size.
const defaultMaxSizeMB = 1024;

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
  const [tab, setTab] = useState<'logs' | 'settings'>('logs');
  const viewer = canRead && <LogViewer api={api} canReadConfig={canReadSettings} onSessionLost={onSessionLost} />;
  const settings = canReadSettings && <LogSettingsPanels api={api} canWrite={session.capabilities.includes('configuration.write')} canManageCertificates={session.capabilities.includes('certificates.manage')} onSaved={onSaved} onSessionLost={onSessionLost} />;
  return (
    <Stack>
      <div><Title order={2}>{t('page.system.logs')}</Title><Text c="dimmed">{t('logs.description')}</Text></div>
      {/* Both panels stay mounted and running (display-none, not Activity, which reruns their reads when shown), so a
          draft in the settings and the pages of the log survive a look at the other tab. */}
      {canRead && canReadSettings ? (
        <Tabs keepMountedMode="display-none" value={tab} onChange={(value) => setTab(value === 'settings' ? 'settings' : 'logs')}>
          <Tabs.List mb="md">
            <Tabs.Tab value="logs">{t('logs.tab.logs')}</Tabs.Tab>
            <Tabs.Tab value="settings">{t('logs.tab.settings')}</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="logs">{viewer}</Tabs.Panel>
          <Tabs.Panel value="settings"><Stack>{settings}</Stack></Tabs.Panel>
        </Tabs>
      ) : (viewer || settings)}
    </Stack>
  );
}

// What the filter calls a group that only an entry names, by its set: deleted, if the account may read the configuration.
function seenGroup(set: string, canReadConfig: boolean) {
  const name = t('logs.filter.group', { name: groupOfSet(set), family: familyName[set.endsWith('_v6') ? 'ipv6' : 'ipv4'] });
  return canReadConfig ? t('logs.filter.deletedGroup', { name }) : name;
}

const noNames = new Map<string, string>();
const noGroups = new Set<string>();
// The names the user gave the interfaces, by the kernel's, those of pfBlockerNG's feeds, by Core's, and those of the rules, port forwards and pfBlockerNG groups, by ID; for the DNS log, those of its feeds and groups. Until they are
// read, and if they cannot be, there are none.
function useSavedNames(api: ApiClient, source: 'firewall' | 'dns' | undefined, onSessionLost: () => void) {
  const load = useCallback(async () => {
    if (!source) return undefined;
    const snapshot = await api.config();
    const { rules = [], nat, pfblockerng } = snapshot.value;
    return {
      source,
      interfaces: source === 'firewall' ? namesByInterface(snapshot, await api.previewNetwork(snapshot.savedVersion)) : noNames,
      loggedFeeds: source === 'firewall' ? pfblockerng?.ipFeeds : pfblockerng?.dnsFeeds?.map((feed) => ({ ...feed, family: 'dns' as const })),
      dnsGroups: new Set(pfblockerng?.dnsLists?.map((list) => list.name)),
      groups: Boolean(pfblockerng?.ipLists?.some((list) => list.enabled)),
      rules: new Map([
        ...[...rules, ...(nat?.portForwards ?? [])].map((rule) => [rule.id, rule.name] as const),
        // An IPv4 and an IPv6 group may have the same name.
        ...(pfblockerng?.ipLists ?? []).map((list) => [list.id, t('logs.filter.group', { name: list.name, family: familyName[list.family] })] as const),
      ]),
    };
  }, [api, source]);
  const read = useResource(load, onSessionLost).data;
  // Those of the other log stay until this one's are read.
  const names = read?.source === source ? read : undefined;
  const feeds = useFeedNames(api, names?.loggedFeeds, onSessionLost);
  return names && { ...names, feeds };
}

function LogViewer({ api, canReadConfig, onSessionLost }: { api: ApiClient; canReadConfig: boolean; onSessionLost(): void }) {
  const timeZone = useTimeZone();
  // What to read is in the page's address, so that a reload and a link keep it.
  const [search, setSearch] = useSearchParams();
  const source = sources.find((value) => value === search.get('source')) ?? 'andaru';
  const period = (Object.keys(periods) as Period[]).find((value) => value === search.get('period')) ?? 'day';
  const filters: LogFilters = source === 'firewall' ? Object.fromEntries(logFilterNames.flatMap((name) => (search.get(name) ? [[name, search.get(name)]] : []))) : {};
  const filterText = new URLSearchParams(filters).toString();
  const show = (next: { source: LogSource; period: Period } & LogFilters) => setSearch(
    Object.entries({ ...next, source: next.source === 'andaru' ? '' : next.source, period: next.period === 'day' ? '' : next.period }).filter(([, value]) => value), { replace: true });
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [nextCursor, setNextCursor] = useState('');
  const [since, setSince] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const requestId = useRef(0);
  useEffect(() => () => { requestId.current += 1; }, []);
  const names = useSavedNames(api, canReadConfig && (source === 'firewall' || source === 'dns') ? source : undefined, onSessionLost);
  // An address can be asked about while an IP group is on: a saved one, as a reader of the log may not read the status.
  const { ask, box } = useAddressBox(api, Boolean(names?.groups), onSessionLost);

  const read = useCallback(async (cursor: string, from: string | undefined) => {
    const id = ++requestId.current;
    setLoading(true);
    setError('');
    try {
      const page = await api.logs(source, from, cursor, filterText);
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
  }, [api, filterText, onSessionLost, source]);

  // A refresh reads the period up to now; older pages keep the start it was read with.
  const load = useCallback(() => {
    const from = periods[period] ? new Date(Date.now() - periods[period] * 1000).toISOString() : undefined;
    setSince(from);
    return read('', from);
  }, [period, read]);

  // eslint-disable-next-line react/set-state-in-effect -- fetch on mount and on a new filter, not derived state
  useEffect(() => { void load(); }, [load]);

  const periodLabels: Record<Period, string> = { hour: t('logs.period.hour'), day: t('logs.period.day'), week: t('logs.period.week'), all: t('logs.period.all') };
  return (
    <Stack>
      <Group align="flex-end" wrap="wrap">
        <Select label={t('logs.source.label')} allowDeselect={false} value={source} data={sources.map((value) => ({ value, label: sourceLabel(value) }))} onChange={(value) => value && show({ source: value as LogSource, period })} />
        <Select label={t('logs.period.label')} allowDeselect={false} value={period} data={(Object.keys(periods) as Period[]).map((value) => ({ value, label: periodLabels[value] }))} onChange={(value) => value && show({ source, period: value as Period, ...filters })} />
        <Button variant="default" loading={loading && entries.length > 0} onClick={() => void load()}>{t('common.refresh')}</Button>
      </Group>
      {source === 'firewall' && <FirewallLogFilters filters={filters} names={names?.rules} seen={new Map(entries.flatMap(({ firewall }) => (firewall?.rule ? [[firewall.rule, firewall.ruleName ?? (firewall.list && seenGroup(firewall.list, canReadConfig))]] : [])))} onChange={(next) => show({ source, period, ...next })} />}
      {source === 'firewall' && <Text c="dimmed" size="sm">{t('logs.source.firewallHelp')}{canReadConfig && ` ${t('logs.source.firewallNames')}`}</Text>}
      {error && <Alert color="red" role="alert" title={t('logs.failed')}>{error}</Alert>}
      {loading && entries.length === 0 ? <Loader aria-label={t('logs.loading')} /> : entries.length === 0 ? (!error && <Alert role="status">{filterText ? t('logs.filter.none') : t('logs.empty')}</Alert>) : source === 'firewall' || source === 'dns' ? (
        <ScrollArea>
          <Table className="data-table compact" striped>
            <Table.Thead><Table.Tr><Table.Th>{t('logs.column.time')}</Table.Th><Table.Th>{t('logs.column.happened')}</Table.Th><Table.Th>{t('common.actions')}</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {entries.map((entry, index) => source === 'dns'
                ? <DnsLogRow key={`${entry.time}-${index}`} entry={entry} time={formatTimestamp(entry.time, timeZone)} groups={names?.dnsGroups ?? noGroups} feeds={names?.feeds ?? noNames} canReadConfig={canReadConfig} ask={ask} />
                : <FirewallLogRow key={`${entry.time}-${index}`} entry={entry} time={formatTimestamp(entry.time, timeZone)} interfaces={names?.interfaces ?? noNames} feeds={names?.feeds ?? noNames} canReadConfig={canReadConfig} ask={ask} />)}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      ) : (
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
      {box}
      {nextCursor && <Button loading={loading} variant="default" onClick={() => void read(nextCursor, since)}>{t('logs.loadMore')}</Button>}
    </Stack>
  );
}

interface SettingsProps { api: ApiClient; canWrite: boolean; onSaved(): void; onSessionLost(): void }

// The panels save one settings object, each its own fields, on the version either last saw.
function LogSettingsPanels({ api, canWrite, canManageCertificates, onSaved, onSessionLost }: SettingsProps & { canManageCertificates: boolean }) {
  const [saved, setSaved] = useState<SavedObject<LogSettings> | null>();
  const [readFailure, setReadFailure] = useState('');
  const [reading, setReading] = useState(true);
  const [cas, setCAs] = useState<PKICA[] | null>(null);
  const [casFailed, setCAsFailed] = useState(false);
  const readId = useRef(0);
  useEffect(() => () => { readId.current += 1; }, []);

  const casId = useRef(0);
  useEffect(() => () => { casId.current += 1; }, []);
  const [readingCAs, setReadingCAs] = useState(false);
  // Without the CAs the picker offers the system trust store only, and says why; the save still checks a reference.
  // Reading them alone leaves the settings and a draft as they are.
  const readCAs = useCallback(() => {
    const id = ++casId.current;
    setReadingCAs(true);
    api.pkiCAs().then((list) => {
      if (id !== casId.current) return;
      setCAs(list.items.map((item) => item.value));
      setCAsFailed(false);
    }, (error) => {
      if (id !== casId.current) return;
      if (error instanceof ApiError && error.status === 401) onSessionLost();
      else setCAsFailed(true);
    }).finally(() => { if (id === casId.current) setReadingCAs(false); });
  }, [api, onSessionLost]);
  // A reload reads the CAs again too, so a list that failed once comes back.
  const read = useCallback(() => {
    const id = ++readId.current;
    setReading(true);
    // What failed stays said until the answer, with its button and the focus on it.
    api.logSettings().then((result) => { if (id === readId.current) { setSaved(result); setReadFailure(''); } },
      (error) => { if (id === readId.current) reportError(error, onSessionLost, setReadFailure); })
      .finally(() => { if (id === readId.current) setReading(false); });
    readCAs();
  }, [api, onSessionLost, readCAs]);
  // eslint-disable-next-line react/set-state-in-effect -- read on mount, not derived state
  useEffect(() => { read(); }, [read]);

  const panel = { api, canWrite, onSessionLost, saved, reading, onReload: read, onSaved: (result: SavedObject<LogSettings>) => { setSaved(result); onSaved(); } };
  return (
    <>
      {readFailure && (
        <Alert color="red" role="alert" title={t('logs.settings.readFailed')}>
          <Stack gap="xs"><Text size="sm">{readFailure}</Text><Group><ReloadButton resource={{ loading: reading, reload: read }} /></Group></Stack>
        </Alert>
      )}
      <RetentionSettings {...panel} />
      <FirewallLog {...panel} />
      <DnsLog {...panel} />
      <ForwardingSettings {...panel} cas={casFailed ? null : cas} casFailed={casFailed} readingCAs={readingCAs} onRetryCAs={readCAs} canManageCertificates={canManageCertificates} />
    </>
  );
}

interface PanelProps {
  api: ApiClient;
  canWrite: boolean;
  saved: SavedObject<LogSettings> | null | undefined;
  reading: boolean;
  onReload(): void;
  onSaved(result: SavedObject<LogSettings>): void;
  onSessionLost(): void;
}

// ChangedElsewhere says another session saved the settings since this page read them, and reads them again.
function ChangedElsewhere({ reading, onReload }: Pick<PanelProps, 'reading' | 'onReload'>) {
  return (
    <Alert color="yellow" role="alert" title={t('logs.settings.changedTitle')}>
      <Stack gap="xs"><Text size="sm">{t('logs.settings.changedBody')}</Text><Group><ReloadButton resource={{ loading: reading, reload: onReload }} /></Group></Stack>
    </Alert>
  );
}

function RetentionSettings({ api, canWrite, saved, reading, onReload, onSaved, onSessionLost }: PanelProps) {
  const current = saved?.value.retentionDays ?? defaultRetentionDays;
  const [days, setDays] = useState<number | string>(current);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [stale, setStale] = useState(false);
  const [notice, setNotice] = useState('');
  // A newly read or saved retention replaces what is typed; another panel's save leaves it.
  const [shown, setShown] = useState(current);
  if (shown !== current) {
    setShown(current);
    setDays(current);
  }
  const [shownSaved, setShownSaved] = useState(saved);
  if (shownSaved !== saved) {
    setShownSaved(saved);
    setStale(false);
  }

  const valid = validDays(days);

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
      if (error instanceof ApiError && error.status === 412) setStale(true);
      else setFailure(saveFailure(error, new Map(), t('logs.retention.what')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="logs-retention">
      <form onSubmit={(event) => void submit(event)} noValidate>
        <Stack gap="xs">
          <Title order={3} size="h5" id="logs-retention">{t('logs.retention.title')}</Title>
          {failure && <Alert color="red" role="alert">{failure}</Alert>}
          {stale && <ChangedElsewhere reading={reading} onReload={onReload} />}
          {saved === undefined ? (reading && <Loader size="sm" aria-label={t('logs.retention.loading')} />) : (
            <NumberInput label={t('logs.retention.label')} description={t('logs.retention.help')} min={1} max={90} allowDecimal={false} clampBehavior="strict"
              disabled={!canWrite || busy} value={days} onChange={(value) => { setDays(value); setNotice(''); setFailure(''); }} error={valid ? undefined : t('logs.retention.range')}
              // The button sits beside the input box itself, so an error below it does not misalign it.
              inputContainer={(input) => (
                <Group gap="xs" wrap="nowrap" align="center">
                  <div style={{ maxWidth: '10rem' }}>{input}</div>
                  {canWrite && <Button type="submit" className="no-shrink" loading={busy} disabled={!valid || days === current}>{t('common.save')}</Button>}
                </Group>
              )} />
          )}
          {notice && <Alert role="status">{notice}</Alert>}
        </Stack>
      </form>
    </Paper>
  );
}

const within = (value: unknown, min: number, max: number) => typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
const validDays = (value: unknown) => within(value, 1, 90);
const validSize = (value: unknown) => within(value, 100, 10240);

interface FirewallLogDraft { retentionDays: number | string; maxSizeMB: number | string; defaultPolicy: boolean }

// firewallLogDraft reads the saved settings, guarding values the engine should never send.
const firewallLogDraft = (f: FirewallLogSettings | undefined): FirewallLogDraft => ({
  retentionDays: f && validDays(f.retentionDays) ? f.retentionDays! : defaultRetentionDays,
  maxSizeMB: f && validSize(f.maxSizeMB) ? f.maxSizeMB! : defaultMaxSizeMB,
  defaultPolicy: f?.defaultPolicy === true,
});

function FirewallLog({ api, canWrite, saved, reading, onReload, onSaved, onSessionLost }: PanelProps) {
  const current = firewallLogDraft(saved?.value.firewall);
  const [draft, setDraft] = useState(current);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [stale, setStale] = useState(false);
  const [notice, setNotice] = useState('');
  // Newly read or saved settings replace what is typed; another panel's save leaves it.
  const currentText = JSON.stringify(current);
  const [shown, setShown] = useState(currentText);
  if (shown !== currentText) {
    setShown(currentText);
    setDraft(current);
  }
  const [shownSaved, setShownSaved] = useState(saved);
  if (shownSaved !== saved) {
    setShownSaved(saved);
    setStale(false);
  }

  const valid = validDays(draft.retentionDays) && validSize(draft.maxSizeMB);
  const disabled = !canWrite || busy;
  const patch = (change: Partial<FirewallLogDraft>) => {
    setDraft((d) => ({ ...d, ...change }));
    setNotice('');
    setFailure('');
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (disabled || !valid || saved === undefined) return;
    setBusy(true);
    setFailure('');
    setNotice('');
    try {
      const firewall = { retentionDays: Number(draft.retentionDays), maxSizeMB: Number(draft.maxSizeMB), defaultPolicy: draft.defaultPolicy };
      onSaved(await api.saveLogSettings({ ...saved?.value, firewall }, saved?.version ?? '0'));
      setNotice(t('logs.firewall.saved'));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (error instanceof ApiError && error.status === 412) setStale(true);
      else setFailure(saveFailure(error, new Map(), t('logs.firewall.what')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="logs-firewall">
      <form onSubmit={(event) => void submit(event)} noValidate>
        <Stack gap="sm">
          <Title order={3} size="h5" id="logs-firewall">{t('logs.firewall.title')}</Title>
          {failure && <Alert color="red" role="alert">{failure}</Alert>}
          {stale && <ChangedElsewhere reading={reading} onReload={onReload} />}
          {saved === undefined ? (reading && <Loader size="sm" aria-label={t('logs.firewall.loading')} />) : (
            <>
              <Switch label={t('logs.firewall.defaultPolicy')} description={t('logs.firewall.defaultPolicyHelp')} checked={draft.defaultPolicy} disabled={disabled}
                onChange={(event) => patch({ defaultPolicy: event.currentTarget.checked })} />
              <NumberInput label={t('logs.firewall.retention')} description={t('logs.firewall.retentionHelp')} min={1} max={90} allowDecimal={false} allowNegative={false} clampBehavior="strict" styles={{ wrapper: { maxWidth: '10rem' } }}
                disabled={disabled} value={draft.retentionDays} onChange={(retentionDays) => patch({ retentionDays })} error={validDays(draft.retentionDays) ? undefined : t('logs.retention.range')} />
              {/* Clamped as typed, a size could not be typed: its first digits are below the smallest. */}
              <NumberInput label={t('logs.firewall.maxSize')} description={t('logs.firewall.maxSizeHelp')} min={100} max={10240} step={100} allowDecimal={false} allowNegative={false} clampBehavior="none" styles={{ wrapper: { maxWidth: '10rem' } }}
                disabled={disabled} value={draft.maxSizeMB} onChange={(maxSizeMB) => patch({ maxSizeMB })} error={validSize(draft.maxSizeMB) ? undefined : t('logs.firewall.maxSizeRange')} />
              {canWrite && <Group><Button type="submit" loading={busy} disabled={!valid || JSON.stringify(draft) === currentText}>{t('common.save')}</Button></Group>}
            </>
          )}
          {notice && <Alert role="status">{notice}</Alert>}
        </Stack>
      </form>
    </Paper>
  );
}

function DnsLog({ api, canWrite, saved, reading, onReload, onSaved, onSessionLost }: PanelProps) {
  const current = saved?.value.dns?.enabled !== false;
  const [enabled, setEnabled] = useState(current);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [stale, setStale] = useState(false);
  const [notice, setNotice] = useState('');
  const [shownSaved, setShownSaved] = useState(saved);
  if (shownSaved !== saved) {
    setShownSaved(saved);
    setStale(false);
    // Another panel's save leaves a switch that is not saved yet.
    if ((shownSaved?.value.dns?.enabled !== false) !== current) setEnabled(current);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy || saved === undefined) return;
    setBusy(true);
    setFailure('');
    setNotice('');
    try {
      onSaved(await api.saveLogSettings({ ...saved?.value, dns: { enabled } }, saved?.version ?? '0'));
      setNotice(t('logs.dns.saved'));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (error instanceof ApiError && error.status === 412) setStale(true);
      else setFailure(saveFailure(error, new Map(), t('logs.dns.what')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="logs-dns">
      <form onSubmit={(event) => void submit(event)} noValidate>
        <Stack gap="sm">
          <Title order={3} size="h5" id="logs-dns">{t('logs.dns.title')}</Title>
          {failure && <Alert color="red" role="alert">{failure}</Alert>}
          {stale && <ChangedElsewhere reading={reading} onReload={onReload} />}
          {saved === undefined ? (reading && <Loader size="sm" aria-label={t('logs.dns.loading')} />) : (
            <>
              <Switch label={t('logs.dns.enabled')} description={t('logs.dns.enabledHelp')} checked={enabled} disabled={!canWrite || busy}
                onChange={(event) => { setEnabled(event.currentTarget.checked); setNotice(''); setFailure(''); }} />
              {canWrite && <Group><Button type="submit" loading={busy} disabled={enabled === current}>{t('common.save')}</Button></Group>}
            </>
          )}
          {notice && <Alert role="status">{notice}</Alert>}
        </Stack>
      </form>
    </Paper>
  );
}

const transports: LogTransport[] = ['udp', 'tcp', 'tls'];
const defaultPorts: Record<LogTransport, number> = { udp: 514, tcp: 514, tls: 6514 };
// A new destination starts on TLS: plain syslog carries the logs in the clear.
const defaultTransport: LogTransport = 'tls';
const mono = { input: 'mono-input' };

interface ForwardingDraft { enabled: boolean; host: string; port: string; transport: LogTransport; sources: LogSource[]; caId: string }

// forwardingDraft reads a saved forwarding, guarding values the engine should never send.
function forwardingDraft(f: LogForwarding | undefined): ForwardingDraft {
  if (!f) return { enabled: false, host: '', port: '', transport: defaultTransport, sources: [...sources], caId: '' };
  const listed = Array.isArray(f.sources) ? f.sources : [];
  return {
    enabled: f.enabled === true,
    host: typeof f.host === 'string' ? f.host : '',
    port: typeof f.port === 'number' && f.port > 0 ? String(f.port) : '',
    transport: transports.includes(f.transport) ? f.transport : defaultTransport,
    sources: sources.filter((s) => listed.includes(s)),
    caId: typeof f.caId === 'string' ? f.caId : '',
  };
}

// forwardingPayload is what a draft saves: the sources in the screen's order, and a CA over TLS only.
function forwardingPayload(d: ForwardingDraft): LogForwarding {
  const out: LogForwarding = { enabled: d.enabled, host: d.host.trim(), transport: d.transport, sources: sources.filter((s) => d.sources.includes(s)) };
  if (d.port.trim()) out.port = Number(d.port.trim());
  if (d.transport === 'tls' && d.caId) out.caId = d.caId;
  return out;
}

// An IP address, which a TLS server's certificate cannot be checked against; the engine judges the rest.
const isAddress = (host: string) => parseIp(host) !== null;

// checkForwarding catches what the browser can before the engine judges the rest.
function checkForwarding(d: ForwardingDraft): Map<string, string> {
  const found = new Map<string, string>();
  const host = d.host.trim();
  if (!host) found.set('host', t('logs.forwarding.hostRequired'));
  else if (d.transport === 'tls' && isAddress(host)) found.set('host', t('logs.forwarding.tlsAddress'));
  const port = d.port.trim();
  if (port && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535)) found.set('port', t('logs.forwarding.portRange'));
  if (d.sources.length === 0) found.set('sources', t('logs.forwarding.sourcesRequired'));
  return found;
}

// forwardingErrors sorts a refusal by field: a singleton's own write answers paths below it (/forwarding/host), the
// validator names it (/logs/forwarding/host).
function forwardingErrors(error: unknown) {
  return fieldErrors(error, (path) => /^(?:\/logs)?\/forwarding\/(host|port|transport|sources|caId)/.exec(path)?.[1] ?? '');
}

function ForwardingSettings({ canWrite, saved, reading, onReload, onSaved, onSessionLost, api, cas, casFailed, readingCAs, onRetryCAs, canManageCertificates }: PanelProps & { cas: PKICA[] | null; casFailed: boolean; readingCAs: boolean; onRetryCAs: () => void; canManageCertificates: boolean }) {
  const savedForwarding = saved?.value.forwarding ? forwardingDraft(saved.value.forwarding) : undefined;
  const [draft, setDraft] = useState(() => forwardingDraft(saved?.value.forwarding));
  const [configuring, setConfiguring] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [stale, setStale] = useState(false);
  const [notice, setNotice] = useState('');
  const [errors, setErrors] = useState(new Map<string, string>());
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);
  const hostRef = useRef<HTMLInputElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  // Settings refused while forwarding is off unfold until it is switched or reset.
  const [unfolded, setUnfolded] = useState(false);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  // Set up replaces its button with the form: focus goes to the form's first field.
  useEffect(() => { if (configuring) hostRef.current?.focus(); }, [configuring]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const form = formRef.current;
    // A field marks itself invalid; the sources' group shows its error as an alert after it.
    const first = form?.querySelector<HTMLElement>('[aria-invalid="true"], [role="group"] ~ [role="alert"]');
    first?.scrollIntoView?.({ block: 'center' });
    const field = first?.matches('[role="alert"]') ? first.parentElement?.querySelector<HTMLElement>('[role="group"] input:not(:disabled)') : first;
    field?.focus();
  }, [errorFocusTick]);

  // A newly read or saved forwarding replaces what is typed; another panel's save leaves it.
  const savedPayload = JSON.stringify(forwardingPayload(forwardingDraft(saved?.value.forwarding)));
  const [shown, setShown] = useState(savedPayload);
  if (shown !== savedPayload) {
    setShown(savedPayload);
    setDraft(forwardingDraft(saved?.value.forwarding));
    setConfiguring(false);
    setErrors(new Map());
  }
  const [shownSaved, setShownSaved] = useState(saved);
  if (shownSaved !== saved) {
    setShownSaved(saved);
    setStale(false);
  }

  const payload = forwardingPayload(draft);
  const changed = JSON.stringify(payload) !== savedPayload;
  const showForm = Boolean(savedForwarding) || configuring;
  const disabled = !canWrite || busy;
  const transportLabels: Record<LogTransport, string> = { udp: t('logs.forwarding.transport.udp'), tcp: t('logs.forwarding.transport.tcp'), tls: t('logs.forwarding.transport.tls') };

  const patch = (change: Partial<ForwardingDraft>) => {
    setDraft((d) => {
      const next = { ...d, ...change };
      // A port left at the old transport's default follows the new transport's.
      if (change.transport && change.transport !== d.transport && d.port.trim() === String(defaultPorts[d.transport])) next.port = '';
      return next;
    });
    setErrors((current) => {
      const cleared = new Map(current);
      for (const field of Object.keys(change)) cleared.delete(field);
      // The transport decides what the server and the CA may be.
      if ('transport' in change) { cleared.delete('host'); cleared.delete('caId'); cleared.delete('port'); }
      cleared.delete('');
      return cleared;
    });
    setFailure('');
    setNotice('');
    if ('enabled' in change) setUnfolded(false);
  };

  function reset() {
    setDraft(forwardingDraft(saved?.value.forwarding));
    setConfiguring(false);
    setErrors(new Map());
    setUnfolded(false);
    setFailure('');
    setNotice('');
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy || saved === undefined) return;
    setFailure('');
    setNotice('');
    const found = checkForwarding(draft);
    setErrors(found);
    if (found.size > 0) {
      setUnfolded(true);
      setErrorFocusTick((n) => n + 1);
      return;
    }
    setBusy(true);
    try {
      const result = await api.saveLogSettings({ ...saved?.value, forwarding: payload }, saved?.version ?? '0');
      onSaved(result);
      setNotice(t('logs.forwarding.saved'));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (error instanceof ApiError && error.status === 412) {
        setStale(true);
        return;
      }
      const fields = forwardingErrors(error);
      setErrors(fields);
      if (fields.size > 0) {
        setUnfolded(true);
        setErrorFocusTick((n) => n + 1);
      }
      setFailure(saveFailure(error, fields, t('logs.forwarding.what')));
    } finally {
      setBusy(false);
    }
  }

  const state = savedForwarding?.enabled ? <Badge variant="dot" color="green">{t('logs.forwarding.state.enabled')}</Badge>
    : savedForwarding ? <Badge variant="dot" color="gray">{t('logs.forwarding.state.disabled')}</Badge>
      : configuring ? <Badge variant="dot" color="blue">{t('logs.forwarding.state.configuring')}</Badge>
        : <Badge variant="dot" color="gray">{t('logs.forwarding.state.off')}</Badge>;

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="logs-forwarding">
      <form ref={formRef} onSubmit={(event) => void submit(event)} noValidate>
        <Stack gap="sm">
          <div>
            <Group gap="xs" align="center">
              <Title order={3} size="h5" id="logs-forwarding">{t('logs.forwarding.title')}</Title>
              {saved !== undefined && state}
            </Group>
            <Text c="dimmed" size="sm">{t('logs.forwarding.description')}</Text>
          </div>
          {failure && <Alert ref={failureRef} color="red" role="alert" title={t('logs.forwarding.saveFailed')}>{failure}</Alert>}
          {stale && <ChangedElsewhere reading={reading} onReload={onReload} />}
          {saved === undefined ? (reading && <Loader size="sm" aria-label={t('logs.forwarding.loading')} />) : !showForm ? (
            canWrite && <Group><Button onClick={() => { setConfiguring(true); setDraft({ ...forwardingDraft(undefined), enabled: true }); setNotice(''); }}>{t('logs.forwarding.setUp')}</Button></Group>
          ) : (
            <>
              {savedForwarding && <Switch label={t('logs.forwarding.enable')} checked={draft.enabled} disabled={disabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />}
              {/* Off, the settings stay folded away unless one of them was refused. */}
              {(draft.enabled || unfolded) && (
                <Stack gap="sm">
                  <TextInput label={t('logs.forwarding.host')} description={draft.transport === 'tls' ? t('logs.forwarding.hostHelpTls') : t('logs.forwarding.hostHelp')}
                    ref={hostRef} classNames={mono} autoComplete="off" required disabled={disabled} value={draft.host} error={errors.get('host')}
                    onChange={(e) => patch({ host: e.currentTarget.value })} />
                  <Group align="flex-start" wrap="wrap">
                    <Select label={t('logs.forwarding.transport.label')} allowDeselect={false} disabled={disabled} value={draft.transport}
                      data={transports.map((value) => ({ value, label: transportLabels[value] }))} error={errors.get('transport')}
                      onChange={(value) => value && patch({ transport: value as LogTransport })} />
                    <TextInput label={t('logs.forwarding.port')} description={t('logs.forwarding.portHelp', { port: defaultPorts[draft.transport] })} classNames={mono} inputMode="numeric"
                      styles={{ wrapper: { maxWidth: '8rem' } }} disabled={disabled} value={draft.port} placeholder={String(defaultPorts[draft.transport])} error={errors.get('port')}
                      onChange={(e) => patch({ port: e.currentTarget.value })} />
                  </Group>
                  <Checkbox.Group label={t('logs.forwarding.sources')} value={draft.sources} error={errors.get('sources')} errorProps={{ role: 'alert' }}
                    onChange={(value) => patch({ sources: value as LogSource[] })}>
                    <Group mt="xs">
                      {sources.map((s) => <Checkbox key={s} value={s} label={sourceLabel(s)} disabled={disabled} />)}
                    </Group>
                  </Checkbox.Group>
                  {draft.transport === 'tls' ? (
                    <Stack gap={4}>
                      <CertificateSelect label={t('logs.forwarding.ca')} description={t('logs.forwarding.caHelp')} placeholder={t('logs.forwarding.systemTrust')} clearable disabled={disabled}
                        needsKey={false} linkToCAs canManage={canManageCertificates} certificates={cas && trustableCertificates(cas)} value={draft.caId} error={errors.get('caId')}
                        onChange={(caId) => patch({ caId })} />
                      {casFailed && (
                        <Group gap="xs" wrap="nowrap">
                          <Text size="xs" c="dimmed" role="status">{t('logs.forwarding.casUnavailable')}</Text>
                          <ReloadButton size="compact-xs" resource={{ loading: readingCAs, reload: onRetryCAs }}>{t('logs.forwarding.casRetry')}</ReloadButton>
                        </Group>
                      )}
                    </Stack>
                  ) : (
                    <Alert color="yellow" role="status" title={t('logs.forwarding.cleartextTitle')}>{t('logs.forwarding.cleartextBody')}</Alert>
                  )}
                </Stack>
              )}
              {canWrite && (
                <Group justify="flex-end" gap="xs">
                  {(changed || configuring) && <Button variant="default" disabled={busy} onClick={reset}>{savedForwarding ? t('common.reset') : t('common.cancel')}</Button>}
                  <Button type="submit" loading={busy} disabled={!changed && !configuring}>{t('common.save')}</Button>
                </Group>
              )}
            </>
          )}
          {notice && <Alert role="status">{notice}</Alert>}
        </Stack>
      </form>
    </Paper>
  );
}
