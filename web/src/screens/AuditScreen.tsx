import { Alert, Badge, Button, Group, Loader, ScrollArea, Stack, Table, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiClient, reportError } from '../api';
import { auditActionLabel, auditActorLabel } from '../audit';
import { triggerDownload } from '../download';
import { t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { AuditEvent } from '../types';

// source is where an event came from; an event without one is local.
const source = (event: AuditEvent) => event.source || t('audit.localSource');

// repeated says how often an event happened, and when it last did when the engine sent a time after its first.
function repeated(event: AuditEvent, timeZone: string) {
  const last = Date.parse(event.latestAt ?? '');
  return last > Date.parse(event.at)
    ? t('audit.repeatedLast', { count: event.count, time: formatTimestamp(last, timeZone) })
    : t('audit.repeated', { count: event.count });
}

interface AuditScreenProps { api: ApiClient; onSessionLost(): void }

export function AuditScreen({ api, onSessionLost }: AuditScreenProps) {
  const timeZone = useTimeZone();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [nextCursor, setNextCursor] = useState('');
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState('');
  const [error, setError] = useState('');
  const requestId = useRef(0);
  const exportingRef = useRef(false);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestId.current += 1;
    };
  }, []);

  const handleError = useCallback((requestError: unknown) => {
    reportError(requestError, onSessionLost, setError);
  }, [onSessionLost]);

  const load = useCallback(async () => {
    const id = ++requestId.current;
    setLoading(true);
    setError('');
    try {
      const page = await api.listAudit();
      if (id !== requestId.current) return;
      setEvents(page.items);
      setNextCursor(page.nextCursor ?? '');
    } catch (requestError) {
      if (id !== requestId.current) return;
      handleError(requestError);
    } finally {
      if (id === requestId.current) setLoading(false);
    }
  }, [api, handleError]);

  // eslint-disable-next-line react/set-state-in-effect -- fetch on mount, not derived state
  useEffect(() => { void load(); }, [load]);

  async function loadMore() {
    const id = ++requestId.current;
    setLoading(true);
    try {
      const page = await api.listAudit(nextCursor);
      if (id !== requestId.current) return;
      setEvents((current) => [...current, ...page.items]);
      setNextCursor(page.nextCursor ?? '');
    } catch (requestError) {
      if (id !== requestId.current) return;
      handleError(requestError);
    } finally {
      if (id === requestId.current) setLoading(false);
    }
  }

  const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (event: AuditEvent) => {
    if (words.length === 0) return true;
    const text = [
      event.action,
      auditActionLabel(event.action, event.actor),
      `${event.actor.kind}:${event.actor.id}`,
      auditActorLabel(event.actor),
      event.target ?? '',
      event.result,
      source(event),
      ...Object.entries(event.metadata).map(([key, value]) => `${key}: ${value}`),
    ].join(' ').toLowerCase();
    return words.every((word) => text.includes(word));
  };
  const shown = events.filter(matches);

  async function exportJson() {
    if (exportingRef.current) return;
    exportingRef.current = true;
    setExporting(true);
    setExportNotice('');
    setError('');
    try {
      const result = await api.exportAudit();
      if (!mountedRef.current) return;
      triggerDownload(result.blob, result.filename);
      setExportNotice(t('audit.exported', { filename: result.filename }));
    } catch (requestError) {
      if (!mountedRef.current) return;
      handleError(requestError);
    } finally {
      exportingRef.current = false;
      if (mountedRef.current) setExporting(false);
    }
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div><Title order={2}>{t('page.system.audit')}</Title><Text c="dimmed">{t('audit.description')}</Text></div>
        <Group gap="xs">
          <Button size="xs" variant="default" loading={exporting} title={t('audit.export.title')} onClick={() => void exportJson()}>{t('audit.export.button')}</Button>
          <Button size="xs" variant="default" loading={loading && events.length > 0} onClick={() => void load()}>{t('common.refresh')}</Button>
        </Group>
      </Group>
      {error && <Alert color="red" role="alert" title={t('audit.failed')}>{error}</Alert>}
      {exportNotice && <Alert role="status">{exportNotice}</Alert>}
      {events.length > 0 && <TextInput label={t('audit.filter.label')} placeholder={t('audit.filter.placeholder')} value={filter} onChange={(event) => setFilter(event.currentTarget.value)} />}
      {loading && events.length === 0 ? <Loader aria-label={t('audit.loading')} /> : events.length === 0 ? <Alert role="status">{t('audit.empty')}</Alert> : shown.length === 0 ? <Text c="dimmed" size="sm">{t('audit.noMatch')}</Text> : (
        <ScrollArea><Table className="data-table compact" striped highlightOnHover><Table.Thead><Table.Tr><Table.Th>{t('audit.column.time')}</Table.Th><Table.Th>{t('audit.column.action')}</Table.Th><Table.Th>{t('audit.column.actor')}</Table.Th><Table.Th>{t('audit.column.target')}</Table.Th><Table.Th>{t('audit.column.result')}</Table.Th><Table.Th>{t('audit.column.source')}</Table.Th><Table.Th>{t('audit.column.details')}</Table.Th></Table.Tr></Table.Thead><Table.Tbody>{shown.map((event) => <Table.Tr key={event.id}><Table.Td data-label={t('audit.column.time')} className="tabular">{formatTimestamp(event.at, timeZone)}</Table.Td><Table.Td data-label={t('audit.column.action')}><Text fw={600}>{auditActionLabel(event.action, event.actor)}</Text>{event.count > 1 && <Text size="xs">{repeated(event, timeZone)}</Text>}</Table.Td><Table.Td data-label={t('audit.column.actor')} title={(event.actor.kind === 'account' || event.actor.kind === 'token') && event.actor.id ? event.actor.id : undefined}>{auditActorLabel(event.actor)}</Table.Td><Table.Td data-label={t('audit.column.target')} className={event.target ? 'labelled' : 'no-value'}>{event.target || '—'}</Table.Td><Table.Td data-label={t('audit.column.result')} className="corner"><Badge size="sm" className="plain-badge" color={event.result === 'success' ? 'green' : 'red'} variant="light">{event.result}</Badge></Table.Td><Table.Td data-label={t('audit.column.source')} className="labelled">{source(event)}</Table.Td><Table.Td data-label={t('audit.column.details')} className={Object.keys(event.metadata).length > 0 ? undefined : 'no-value'}>{Object.entries(event.metadata).map(([key, value]) => `${key}: ${value}`).join(', ') || '—'}</Table.Td></Table.Tr>)}</Table.Tbody></Table></ScrollArea>
      )}
      {nextCursor && <Button loading={loading} variant="default" onClick={() => void loadMore()}>{t('audit.loadMore')}</Button>}
    </Stack>
  );
}
