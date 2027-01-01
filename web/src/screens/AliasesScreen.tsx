import { Alert, Anchor, Badge, Button, Group, Modal, ScrollArea, SegmentedControl, Stack, Table, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiError, apiErrorMessage, reportError, type ApiClient } from '../api';
import { formatRefreshInterval, isInsecureHttpUrl } from '../dynamicAlias';
import { formatAddressAlias, formatPortAlias } from '../format';
import { engineText, t } from '../i18n';
import { useAddressBox } from '../pfblockerng/useAddressBox';
import { formatTimestamp, useTimeZone } from '../timezone';
import { isDynamicAddressAlias, type AddressAlias, type AliasKinds, type DynamicAliasStatus, type PortAlias, type SavedObject, type Session, type Snapshot } from '../types';
import { useResource } from '../useResource';
import { Address } from './Address';
import { AliasEditor } from './AliasEditor';
import { Loaded } from './Loaded';

interface AliasesScreenProps { api: ApiClient; session: Session; appliedVersion?: string; onSaved(): void; onSessionLost(): void }

type Kind = keyof AliasKinds;
// One row of the page: an alias of either kind, with the version that guards it.
export type Row = { kind: 'addresses'; item: SavedObject<AddressAlias> } | { kind: 'ports'; item: SavedObject<PortAlias> };

const kindLabel = (row: Row) => t(row.kind === 'addresses' ? `aliases.kind.${row.item.value.kind}` : row.item.value.protocol === 'group' ? 'aliases.kind.portGroup' : 'aliases.kind.port');
const formatEntryCount = (count: number) => t('aliases.status.entries', { count });

function DynamicStatus({ status, timeZone }: { status: DynamicAliasStatus; timeZone: string }) {
  const cleanError = (status.lastError ? engineText(status.lastError) : '').trim().replace(/\.+$/, '').trim();
  const hasFailure = Boolean(cleanError) || status.failures > 0;
  const summary = status.lastSuccess
    ? t('aliases.status.updated', { entries: formatEntryCount(status.entries), time: formatTimestamp(status.lastSuccess, timeZone) })
    : status.lastAttempt
      ? t(hasFailure ? 'aliases.status.attempted' : 'aliases.status.requested', { entries: formatEntryCount(status.entries), time: formatTimestamp(status.lastAttempt, timeZone) })
      : t('aliases.status.notFetched');

  let failureLine = '';
  if (hasFailure) {
    // Each part wraps the sentence so far, so a translation can order them as its language needs.
    let failure = status.lastSuccess && status.lastAttempt
      ? t('aliases.status.failedAt', { time: formatTimestamp(status.lastAttempt, timeZone) })
      : t('aliases.status.failed');
    if (status.failures > 0) failure = t('aliases.status.streak', { failure, count: status.failures });
    const punctuated = cleanError ? (/[!?]$/.test(cleanError) ? cleanError : `${cleanError}.`) : '';
    failure = punctuated ? t('aliases.status.failedDetail', { failure, error: punctuated }) : t('aliases.status.failedEnd', { failure });
    failureLine = status.lastSuccess ? t('aliases.status.kept', { failure }) : failure;
  }

  const nameEntries = Array.isArray(status.names) ? status.names : [];
  const resolvedCount = nameEntries.filter((entry) => Array.isArray(entry.addresses) && entry.addresses.length > 0).length;
  const failedCount = nameEntries.filter((entry) => Boolean(entry.error && engineText(entry.error).trim())).length;

  return (
    <>
      <Text size="xs" c="dimmed" className="tabular">{summary}</Text>
      {failureLine && (
        <Text size="xs" className={status.failures >= 3 ? 'error-text' : 'warning-text'}>{failureLine}</Text>
      )}
      {status.kind === 'hostnames' && nameEntries.length > 0 && (
        <details>
          <summary>
            <Text component="span" size="xs" className={failedCount > 0 ? 'warning-text' : undefined}>
              {failedCount > 0
                ? t('aliases.status.resolvedErrors', { resolved: resolvedCount, total: nameEntries.length, count: failedCount })
                : t('aliases.status.resolved', { resolved: resolvedCount, total: nameEntries.length })}
            </Text>
          </summary>
          <ul className="fixed-rules">
            {nameEntries.map((entry) => {
              const addresses = Array.isArray(entry.addresses) ? entry.addresses : [];
              const entryError = entry.error ? engineText(entry.error).trim() : '';
              return (
                <li key={entry.name}>
                  <strong>{entry.name}</strong>
                  {': '}
                  {addresses.length > 0 && (
                    <span className="channel-target">{addresses.join(', ')}</span>
                  )}
                  {entryError && (
                    <span className="error-text">{addresses.length > 0 ? ` (${entryError})` : entryError}</span>
                  )}
                  {addresses.length === 0 && !entryError && t('aliases.status.notResolved')}
                  {entry.resolvedAt && (
                    <span className="tabular"> · {formatTimestamp(entry.resolvedAt, timeZone)}</span>
                  )}
                </li>
              );
            })}
          </ul>
        </details>
      )}
    </>
  );
}

// What an address alias holds, with addresses in their own type so they break only where they may.
function Holds({ row, names, status, timeZone, ask }: { row: Row; names: Map<string, string>; status?: DynamicAliasStatus; timeZone: string; ask: ReturnType<typeof useAddressBox>['ask'] }) {
  if (row.kind === 'addresses') {
    const alias = row.item.value;
    if (alias.kind === 'host' && alias.address) {
      const { address } = alias;
      return ask(address, <Address value={address} span />, t('aliases.row.lookup', { address }));
    }
    if (alias.kind === 'network' && alias.prefix) return <Address value={alias.prefix} />;
    if (alias.kind === 'range' && alias.first && alias.last) return <Group gap={4} wrap="wrap"><Address value={alias.first} />{' '}<Text size="sm">{t('aliases.holds.rangeTo')}</Text>{' '}<Address value={alias.last} /></Group>;
    if (alias.kind === 'url') {
      return (
        <Stack gap={2} align="flex-start">
          {alias.url && <Text size="sm" className="channel-target">{alias.url}</Text>}
          {alias.refreshSeconds !== undefined && (
            <Text size="xs" c="dimmed">{t('aliases.holds.refreshes', { interval: formatRefreshInterval(alias.refreshSeconds) })}</Text>
          )}
          {alias.url && isInsecureHttpUrl(alias.url) && (
            <Text size="xs" className="warning-text">{t('aliases.holds.insecure')}</Text>
          )}
          {status && <DynamicStatus status={status} timeZone={timeZone} />}
        </Stack>
      );
    }
    if (alias.kind === 'hostnames') {
      return (
        <Stack gap={2} align="flex-start">
          <Text size="sm" className="channel-target">{(alias.names ?? []).join(', ')}</Text>
          {alias.refreshSeconds !== undefined && (
            <Text size="xs" c="dimmed">{t('aliases.holds.refreshes', { interval: formatRefreshInterval(alias.refreshSeconds) })}</Text>
          )}
          {status && <DynamicStatus status={status} timeZone={timeZone} />}
        </Stack>
      );
    }
  }
  return <Text size="sm">{holds(row, names)}</Text>;
}

// What an alias holds, as words for the filter to search.
function holds(row: Row, names: Map<string, string>) {
  return row.kind === 'addresses' ? formatAddressAlias(row.item.value, names) : formatPortAlias(row.item.value, names);
}

interface Usage { label: string; to?: string }

// uses says what still names an alias, in the words of the pages those things are on. The engine refuses to
// delete an alias in use; the page says by what, so the refusal is never the first the user hears of it.
function uses(id: string, rows: Row[], snapshot: Snapshot): Usage[] {
  const found: Usage[] = [];
  (snapshot.value.rules ?? []).forEach((rule, index) => {
    if ([...rule.from.addresses, ...rule.to.addresses, ...rule.ports].includes(id)) found.push({ label: t('aliases.use.rule', { position: index + 1, name: rule.name }), to: '/firewall/rules' });
  });
  for (const row of rows) if (row.item.value.members?.includes(id)) found.push({ label: t('aliases.use.alias', { name: row.item.value.name }) });
  if (snapshot.value.management?.allowedSources?.includes(id)) found.push({ label: t('aliases.use.management'), to: '/network/interfaces' });
  for (const forward of snapshot.value.nat?.portForwards ?? []) if (forward.from?.includes(id) || forward.to?.address === id) found.push({ label: t('aliases.use.portForward', { name: forward.name }) });
  for (const entry of snapshot.value.nat?.oneToOne ?? []) if (entry.destination?.includes(id)) found.push({ label: t('aliases.use.oneToOne', { name: entry.name }) });
  for (const list of snapshot.value.pfblockerng?.ipLists ?? []) if ([list.inbound, list.outbound].some((rule) => rule?.addresses?.includes(id) || rule?.ports?.includes(id))) found.push({ label: t('aliases.use.ipList', { name: list.name }) });
  for (const group of snapshot.value.pfblockerng?.userGroups ?? []) if (group.aliases?.includes(id)) found.push({ label: t('aliases.use.userGroup', { name: group.name }) });
  return found;
}

export function AliasesScreen({ api, session, appliedVersion, onSaved, onSessionLost }: AliasesScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const canRead = session.capabilities.includes('configuration.read');
  const timeZone = useTimeZone();
  // The aliases with their versions, and the configuration that names them. They are three reads: when a save
  // landed between them they are read again, twice at most, so "nothing names it" is seldom said of an alias
  // something just began to name.
  const resource = useResource(useCallback(async () => {
    for (let tries = 0; ; tries++) {
      const [addresses, ports, snapshot] = await Promise.all([api.aliases('addresses'), api.aliases('ports'), api.config()]);
      if ((addresses.savedVersion === snapshot.savedVersion && ports.savedVersion === snapshot.savedVersion) || tries === 2) {
        let statusById = new Map<string, DynamicAliasStatus>();
        let statusError = '';
        if (addresses.items.some((item) => isDynamicAddressAlias(item.value))) {
          try {
            const status = await api.dynamicAliasStatus();
            statusById = new Map((status?.items ?? []).map((item) => [item.id, item]));
          } catch (requestError) {
            if (requestError instanceof ApiError && requestError.status === 401) throw requestError;
            statusError = apiErrorMessage(requestError);
          }
        }
        return { addresses, ports, snapshot, statusById, statusError };
      }
    }
  }, [api]), onSessionLost);
  const snapshot = resource.data?.snapshot;
  const groups = useResource(useCallback(async () => {
    if (!canRead || !snapshot || !appliedVersion) return;
    // A configuration reader can see which IP groups are applied without requesting status.read.
    const liveConfig = appliedVersion === snapshot.savedVersion
      ? snapshot.value
      : (await api.version(appliedVersion)).value as Snapshot['value'];
    return { version: appliedVersion, present: liveConfig.pfblockerng?.ipLists?.some(({ enabled }) => enabled) ?? false };
  }, [api, appliedVersion, canRead, snapshot]), onSessionLost).data;
  const { ask, box } = useAddressBox(api, canRead && Boolean(groups?.present && groups.version === appliedVersion), onSessionLost);
  const [show, setShow] = useState<'all' | Kind>('all');
  const [filter, setFilter] = useState('');
  const [editing, setEditing] = useState<Row | Kind>();
  const [deleting, setDeleting] = useState<Row>();
  const [busy, setBusy] = useState(false);
  const [refreshingId, setRefreshingId] = useState<string>();
  const [reloadingStatus, setReloadingStatus] = useState(false);
  const [error, setError] = useState<{ title: string; message: string }>();
  const [notice, setNotice] = useState('');
  const setAliasError = (message: string) => { setNotice(''); setError({ title: t('aliases.notChanged'), message }); };
  const setRefreshError = (message: string) => { setNotice(''); setError({ title: t('aliases.refreshFailed'), message }); };
  const actionInFlight = useRef(false);
  const reloadInFlight = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function remove(row: Row) {
    if (actionInFlight.current) return;
    actionInFlight.current = true;
    setBusy(true);
    setError(undefined);
    setNotice('');
    try {
      try {
        await api.deleteAlias(row.kind, row.item.value.id, row.item.version);
        onSaved();
      } catch (requestError) {
        if (requestError instanceof ApiError && requestError.status === 401) {
          onSessionLost();
          return;
        }
        if (!mounted.current) return;
        if (requestError instanceof ApiError && requestError.status === 412) setAliasError(t('aliases.delete.conflict'));
        // Refused as in use: something began to name it after this page read the configuration.
        else if (requestError instanceof ApiError && requestError.status === 422) setAliasError(t('aliases.delete.inUse'));
        else if (requestError instanceof ApiError && requestError.status === 404) setAliasError(t('aliases.delete.gone'));
        else reportError(requestError, onSessionLost, setAliasError);
      }
      if (!mounted.current) return;
      await resource.reload();
      if (!mounted.current) return;
      // The dialog may have been closed and another opened meanwhile: that one stays.
      setDeleting((current) => (current === row ? undefined : current));
    } finally {
      actionInFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  async function refresh(row: Row) {
    if (actionInFlight.current) return;
    actionInFlight.current = true;
    setRefreshingId(row.item.value.id);
    setError(undefined);
    setNotice('');
    try {
      await api.refreshDynamicAlias(row.item.value.id);
      if (!mounted.current) return;
      setNotice(t('aliases.refresh.requested', { name: row.item.value.name }));
      await resource.reload();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 401) {
        onSessionLost();
        return;
      }
      if (!mounted.current) return;
      if (requestError instanceof ApiError && requestError.status === 404) {
        setRefreshError(t('aliases.refresh.gone'));
        await resource.reload();
      } else {
        reportError(requestError, onSessionLost, setRefreshError);
      }
    } finally {
      actionInFlight.current = false;
      if (mounted.current) setRefreshingId(undefined);
    }
  }

  async function reloadStatus() {
    if (actionInFlight.current || reloadInFlight.current) return;
    reloadInFlight.current = true;
    setError(undefined);
    setNotice('');
    setReloadingStatus(true);
    try {
      await resource.reload();
    } finally {
      reloadInFlight.current = false;
      if (mounted.current) setReloadingStatus(false);
    }
  }

  const hasDynamic = Boolean(resource.data?.addresses.items.some((item) => isDynamicAddressAlias(item.value)));
  const actionBusy = busy || refreshingId !== undefined;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div><Title order={2}>{t('aliases.title')}</Title><Text c="dimmed">{t('aliases.intro')}</Text></div>
        {resource.data && (hasDynamic || canWrite) && (
          <Group gap="xs">
            {hasDynamic && (
              <Button size="xs" variant="default" loading={reloadingStatus} disabled={actionBusy} onClick={() => void reloadStatus()}>{t('aliases.reloadStatus')}</Button>
            )}
            {canWrite && (
              <>
                <Button size="xs" onClick={() => setEditing('addresses')}>{t('aliases.addAddresses')}</Button>
                <Button size="xs" onClick={() => setEditing('ports')}>{t('aliases.addPorts')}</Button>
              </>
            )}
          </Group>
        )}
      </Group>
      {error && <Alert color="red" role="alert" title={error.title} withCloseButton closeButtonLabel={t('aliases.dismissError')} onClose={() => setError(undefined)}>{error.message}</Alert>}
      {notice && <Alert color="blue" role="status" title={t('aliases.refresh.requestedTitle')} withCloseButton closeButtonLabel={t('aliases.dismissNotice')} onClose={() => setNotice('')}>{notice}</Alert>}
      <Loaded resource={resource} what={t('aliases.what')}>
        {({ addresses, ports, snapshot, statusById, statusError }) => {
          const rows: Row[] = [
            ...addresses.items.map((item): Row => ({ kind: 'addresses', item })),
            ...ports.items.map((item): Row => ({ kind: 'ports', item })),
          ].sort((a, b) => a.item.value.name.localeCompare(b.item.value.name));
          const names = new Map(rows.map((row) => [row.item.value.id, row.item.value.name]));
          const statusFor = (row: Row): DynamicAliasStatus | undefined => {
            if (row.kind !== 'addresses' || !isDynamicAddressAlias(row.item.value)) return undefined;
            const raw = statusById.get(row.item.value.id);
            return raw && raw.kind === row.item.value.kind ? raw : undefined;
          };
          // Every word of the filter must be somewhere in what the row shows.
          const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
          const matches = (row: Row) => {
            const status = statusFor(row);
            const nameStatusWords = (Array.isArray(status?.names) ? status.names : [])
              .flatMap((entry) => [...(Array.isArray(entry.addresses) ? entry.addresses : []), entry.error ? engineText(entry.error) : '']);
            const text = [row.item.value.name, row.item.value.description ?? '', kindLabel(row), holds(row, names) ?? '', status?.lastError ? engineText(status.lastError) : '', ...nameStatusWords].join(' ').toLowerCase();
            return words.every((word) => text.includes(word));
          };
          const shown = rows.filter((row) => (show === 'all' || row.kind === show) && matches(row));
          const usedBy = (row: Row) => uses(row.item.value.id, rows, snapshot);
          const blockers = deleting ? usedBy(deleting) : [];
                    return (
            <Stack>
              {statusError && (
                <Alert color="orange" role="alert" title={t('aliases.statusUnavailable')}>{statusError}</Alert>
              )}
              {rows.length > 0 && (
                <Group align="flex-end" gap="sm">
                  <TextInput className="grow" label={t('aliases.filter.label')} placeholder={t('aliases.filter.placeholder')} value={filter} onChange={(event) => setFilter(event.currentTarget.value)} />
                  <SegmentedControl aria-label={t('aliases.filter.kind')} value={show} onChange={(next) => setShow(next as typeof show)}
                    data={[{ value: 'all', label: t('aliases.filter.all') }, { value: 'addresses', label: t('aliases.filter.addresses') }, { value: 'ports', label: t('aliases.filter.ports') }]} />
                </Group>
              )}
              {shown.length === 0 ? <Alert role="status" title={t('aliases.empty.title')}>{t(rows.length === 0 ? 'aliases.empty.none' : words.length > 0 ? 'aliases.empty.noMatch' : 'aliases.empty.kind')}</Alert> : (
                <ScrollArea>
                  <Table className="data-table aliases" verticalSpacing="xs">
                    <Table.Thead><Table.Tr><Table.Th>{t('aliases.column.name')}</Table.Th><Table.Th>{t('aliases.column.kind')}</Table.Th><Table.Th>{t('aliases.column.holds')}</Table.Th><Table.Th>{t('aliases.column.usedBy')}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
                    <Table.Tbody>
                      {shown.map((row) => {
                        const alias = row.item.value;
                        const used = usedBy(row);
                        const dynamic = row.kind === 'addresses' && isDynamicAddressAlias(row.item.value);
                        const status = statusFor(row);
                        return (
                          <Table.Tr key={alias.id}>
                            <Table.Td data-label={t('aliases.column.name')}><Text size="sm" fw={600}>{alias.name}</Text>{alias.description && <Text size="sm" c="dimmed">{alias.description}</Text>}</Table.Td>
                            <Table.Td data-label={t('aliases.column.kind')} data-column="kind"><Badge variant={row.kind === 'addresses' ? 'default' : 'light'} color="gray" className="alias">{kindLabel(row)}</Badge></Table.Td>
                            <Table.Td data-label={t('aliases.column.holds')}><Holds row={row} names={names} status={status} timeZone={timeZone} ask={ask} /></Table.Td>
                            <Table.Td data-label={t('aliases.column.usedBy')}>
                              {used.length === 0 ? <Text size="sm" c="dimmed">{t('aliases.usedBy.nothing')}</Text> : (
                                <details><summary>{t('aliases.usedBy.count', { count: used.length })}</summary><ul className="fixed-rules">{used.map((use) => <li key={use.label}>{use.to ? <Anchor component={Link} to={use.to} size="sm">{use.label}</Anchor> : use.label}</li>)}</ul></details>
                              )}
                            </Table.Td>
                            {canWrite && (
                              <Table.Td>
                                <Group gap="xs" wrap="wrap">
                                  {dynamic && (
                                    <Button size="compact-xs" variant="default" loading={refreshingId === alias.id} disabled={actionBusy} aria-label={t(`aliases.row.refresh.${row.kind}`, { name: alias.name })} onClick={() => void refresh(row)}>{t('common.refresh')}</Button>
                                  )}
                                  <Button size="compact-xs" variant="default" disabled={actionBusy} aria-label={t(`aliases.row.edit.${row.kind}`, { name: alias.name })} onClick={() => setEditing(row)}>{t('common.edit')}</Button>
                                  <Button size="compact-xs" variant="subtle" color="red" disabled={actionBusy} aria-label={t(`aliases.row.delete.${row.kind}`, { name: alias.name })} onClick={() => setDeleting(row)}>{t('common.delete')}</Button>
                                </Group>
                              </Table.Td>
                            )}
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              )}
              {editing && (
                <AliasEditor key={typeof editing === 'string' ? editing : editing.item.value.id} api={api} editing={editing} rows={rows} snapshot={snapshot} onClose={() => setEditing(undefined)} onSessionLost={onSessionLost} onAbandoned={setAliasError} onRefused={() => void resource.reload()}
                  onSave={async (kind, alias, saved) => {
                    try {
                      await api.saveAlias(kind, alias, saved);
                    } catch (requestError) {
                      // The alias may have changed underneath, or been saved with the answer lost.
                      if (!(requestError instanceof ApiError && requestError.status === 401)) await resource.reload();
                      throw requestError;
                    }
                    setError(undefined);
                    setNotice('');
                    onSaved();
                    // An alias just added is not hidden by the kind the table was narrowed to.
                    if (!saved && show !== kind) setShow('all');
                    if (!saved) setFilter('');
                    await resource.reload();
                  }} />
              )}
              <Modal opened={Boolean(deleting)} onClose={() => setDeleting(undefined)} title={t('aliases.delete.title')} centered lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
                {deleting && (blockers.length > 0 ? (
                  <Stack>
                    <Text><strong>{deleting.item.value.name}</strong> {t('aliases.delete.blocked')}</Text>
                    <ul className="fixed-rules">{blockers.map((use) => <li key={use.label}>{use.to ? <Anchor component={Link} to={use.to} size="sm" onClick={() => setDeleting(undefined)}>{use.label}</Anchor> : use.label}</li>)}</ul>
                    <Group justify="flex-end"><Button variant="default" onClick={() => setDeleting(undefined)}>{t('aliases.delete.keep')}</Button></Group>
                  </Stack>
                ) : (
                  <Stack>
                    <Text>{t('aliases.delete.before')} <strong>{deleting.item.value.name}</strong>{t('aliases.delete.after')}</Text>
                    <Group justify="flex-end">
                      <Button variant="default" onClick={() => setDeleting(undefined)}>{t('common.cancel')}</Button>
                      <Button color="red" loading={busy} onClick={() => void remove(deleting)}>{t('aliases.delete.title')}</Button>
                    </Group>
                  </Stack>
                ))}
              </Modal>
            </Stack>
          );
        }}
      </Loaded>
      {box}
    </Stack>
  );
}
