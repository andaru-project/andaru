import { Alert, Badge, Button, Group, Loader, NumberInput, Paper, ScrollArea, Select, Stack, Table, Text, Title } from '@mantine/core';
import { type FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { ApiClient, ApiError, reportError, saveFailure } from '../api';
import { t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { LogEntry, LogSource, SavedObject, LogSettings, Session } from '../types';

// The image keeps 30 days while no setting says otherwise.
const defaultRetentionDays = 30;

const sources: LogSource[] = ['firewall', 'dhcp', 'dns', 'andaru'];
const periods = { hour: 3600, day: 86400, week: 7 * 86400, all: 0 } as const;
type Period = keyof typeof periods;

// syslog priorities: 0 to 3 are errors, 4 a warning, 5 to 7 notices, information and debugging.
const priorityColor = (priority: number) => (priority <= 3 ? 'red' : priority === 4 ? 'yellow' : 'gray');
const priorityLabel = (priority: number) => (priority <= 3 ? t('logs.priority.error') : priority === 4 ? t('logs.priority.warning') : priority === 7 ? t('logs.priority.debug') : t('logs.priority.info'));

interface LogsScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

export function LogsScreen({ api, session, onSaved, onSessionLost }: LogsScreenProps) {
  const canRead = session.capabilities.includes('logs.read');
  const canReadSettings = session.capabilities.includes('configuration.read');
  return (
    <Stack>
      <div><Title order={2}>{t('page.system.logs')}</Title><Text c="dimmed">{t('logs.description')}</Text></div>
      {canRead && <LogViewer api={api} onSessionLost={onSessionLost} />}
      {canReadSettings && <RetentionSettings api={api} canWrite={session.capabilities.includes('configuration.write')} onSaved={onSaved} onSessionLost={onSessionLost} />}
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
  const sourceLabels: Record<LogSource, string> = { firewall: t('logs.source.firewall'), dhcp: t('logs.source.dhcp'), dns: t('logs.source.dns'), andaru: t('logs.source.andaru') };
  return (
    <Stack>
      <Group align="flex-end" wrap="wrap">
        <Select label={t('logs.source.label')} allowDeselect={false} value={source} data={sources.map((value) => ({ value, label: sourceLabels[value] }))} onChange={(value) => value && setSource(value as LogSource)} />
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

function RetentionSettings({ api, canWrite, onSaved, onSessionLost }: { api: ApiClient; canWrite: boolean; onSaved(): void; onSessionLost(): void }) {
  const [saved, setSaved] = useState<SavedObject<LogSettings> | null>();
  const [days, setDays] = useState<number | string>(defaultRetentionDays);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    let live = true;
    api.logSettings().then((result) => {
      if (!live) return;
      setSaved(result);
      setDays(result?.value.retentionDays ?? defaultRetentionDays);
    }, (error) => { if (live) reportError(error, onSessionLost, setFailure); });
    return () => { live = false; };
  }, [api, onSessionLost]);

  const current = saved?.value.retentionDays ?? defaultRetentionDays;
  const valid = typeof days === 'number' && Number.isInteger(days) && days >= 1 && days <= 90;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy || !valid || saved === undefined) return;
    setBusy(true);
    setFailure('');
    setNotice('');
    try {
      const result = await api.saveLogSettings({ retentionDays: Number(days) }, saved?.version ?? '0');
      setSaved(result);
      setNotice(t('logs.retention.saved'));
      onSaved();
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
          {saved === undefined ? (!failure && <Loader size="sm" aria-label={t('logs.retention.loading')} />) : (
            <Group align="flex-end" wrap="wrap">
              <NumberInput label={t('logs.retention.label')} description={t('logs.retention.help')} min={1} max={90} allowDecimal={false} clampBehavior="strict"
                disabled={!canWrite || busy} value={days} onChange={setDays} error={valid ? undefined : t('logs.retention.range')} />
              {canWrite && <Button type="submit" loading={busy} disabled={!valid || days === current}>{t('common.save')}</Button>}
            </Group>
          )}
          {failure && <Alert color="red" role="alert">{failure}</Alert>}
          {notice && <Alert role="status">{notice}</Alert>}
        </Stack>
      </form>
    </Paper>
  );
}
