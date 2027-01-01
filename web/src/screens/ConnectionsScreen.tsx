import { ScrollArea, Stack, Table, Text, TextInput, Title } from '@mantine/core';
import { useDebouncedValue } from '@mantine/hooks';
import { useCallback, useState } from 'react';
import type { ApiClient } from '../api';
import { endpoint, protocolLabel } from '../endpoint';
import { bytes } from '../format';
import { locale, t } from '../i18n';
import { useAddressBox } from '../pfblockerng/useAddressBox';
import type { Connection } from '../types';
import { usePolledResource, useResource } from '../useResource';
import { Breakable } from './Address';
import { Loaded } from './Loaded';
import { SimulateLink } from './SimulateLink';

const number = new Intl.NumberFormat(locale);

interface ConnectionsScreenProps { api: ApiClient; canReadConfig: boolean; onSessionLost(): void }

const byteCount = (value: number | null) => (typeof value === 'number' && Number.isFinite(value) ? bytes(value) : '—');

// Keep a focused action with its tuple across polls. Identical tuples, such as two pings, can open the same probe.
function connectionRows(items: Connection[]) {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const { protocol, source, sourcePort, destination, destinationPort } = item;
    const tuple = JSON.stringify([protocol, source, sourcePort, destination, destinationPort]);
    const count = counts.get(tuple) ?? 0;
    counts.set(tuple, count + 1);
    return { key: `${tuple}:${count}`, item };
  });
}

export function ConnectionsScreen({ api, canReadConfig, onSessionLost }: ConnectionsScreenProps) {
  const [filter, setFilter] = useState('');
  const [applied] = useDebouncedValue(filter.trim(), 300);
  // The answer keeps the filter it was read with: until the next one comes, the screen still shows that one's.
  const load = useCallback(() => api.connections(applied).then((list) => ({ filter: applied, list })), [api, applied]);
  const connections = usePolledResource(load, onSessionLost, 5_000);
  // An address can be asked about while an IP group is on.
  const groups = useResource(useCallback(async () => canReadConfig && (await api.pfbStatus()).lists.length > 0, [api, canReadConfig]), onSessionLost).data;
  const { ask, box } = useAddressBox(api, Boolean(groups), onSessionLost);
  const column = {
    protocol: t('connections.column.protocol'),
    source: t('connections.column.source'),
    destination: t('connections.column.destination'),
    state: t('connections.column.state'),
    sent: t('connections.column.sent'),
    received: t('connections.column.received'),
  };
  return (
    <Stack>
      <div><Title order={2}>{t('page.diagnostics.connections')}</Title><Text c="dimmed">{t('connections.description')}</Text></div>
      <TextInput label={t('connections.filter.label')} placeholder={t('connections.filter.placeholder')} maxLength={200} value={filter} onChange={(event) => setFilter(event.currentTarget.value)} />
      <Loaded resource={connections} what={t('connections.what')}>
        {({ filter: readWith, list }) => list.matched === 0 ? <Text c="dimmed" size="sm">{readWith ? t('connections.noMatch') : t('connections.empty')}</Text> : (
          <>
            <Text size="sm" className="tabular">{t('connections.shown', { shown: number.format(list.items.length), matched: number.format(list.matched) })}</Text>
            <ScrollArea>
              <Table className="data-table" striped highlightOnHover>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>{column.protocol}</Table.Th>
                    <Table.Th>{column.source}</Table.Th>
                    <Table.Th>{column.destination}</Table.Th>
                    <Table.Th>{column.state}</Table.Th>
                    <Table.Th style={{ whiteSpace: 'nowrap' }}><span aria-hidden="true">↑</span> {column.sent}</Table.Th>
                    <Table.Th style={{ whiteSpace: 'nowrap' }}><span aria-hidden="true">↓</span> {column.received}</Table.Th>
                    {canReadConfig && <Table.Th>{t('common.actions')}</Table.Th>}
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {connectionRows(list.items).map(({ key, item: c }) => (
                    <Table.Tr key={key}>
                      <Table.Td data-label={column.protocol}>{protocolLabel(c.protocol)}</Table.Td>
                      <Table.Td data-label={column.source} ff="monospace" className="address">{ask(c.source, <Breakable text={endpoint(c.source, c.sourcePort)} />)}</Table.Td>
                      <Table.Td data-label={column.destination} ff="monospace" className="address">{ask(c.destination, <Breakable text={endpoint(c.destination, c.destinationPort)} />)}</Table.Td>
                      <Table.Td data-label={column.state}>{c.state || '—'}</Table.Td>
                      <Table.Td data-label={column.sent} className="tabular" style={{ whiteSpace: 'nowrap' }}>{byteCount(c.sentBytes)}</Table.Td>
                      <Table.Td data-label={column.received} className="tabular" style={{ whiteSpace: 'nowrap' }}>{byteCount(c.receivedBytes)}</Table.Td>
                      {canReadConfig && <Table.Td><SimulateLink source={c.source} sourcePort={c.sourcePort} destination={c.destination} protocol={c.protocol} port={c.destinationPort} requireSourcePort /></Table.Td>}
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          </>
        )}
      </Loaded>
      {box}
    </Stack>
  );
}
