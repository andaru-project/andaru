import { Group, Table, Text } from '@mantine/core';
import { useCallback } from 'react';
import type { ApiClient } from '../api';
import { bytes } from '../format';
import { locale, t } from '../i18n';
import type { RuleCount } from '../types';
import { usePolledResource } from '../useResource';
import { Loaded } from './Loaded';

const number = new Intl.NumberFormat(locale);

// An allow rule's traffic is the packets that opened its connections and the rest of those connections.
const traffic = (count: RuleCount) => ({
  packets: count.packets + (count.connectionPackets ?? 0),
  bytes: count.bytes + (count.connectionBytes ?? 0),
});

// Figures are labelled numbers on one line: what was matched and, for a refusal, how many connection attempts.
export function CounterFigures({ count, blocked }: { count: RuleCount; blocked: boolean }) {
  const shown = blocked ? count : traffic(count);
  const figure = (label: string, value: string) => <Text span size="sm" className="tabular" style={{ whiteSpace: 'nowrap' }}><Text span size="sm" c="dimmed">{label}</Text> {value}</Text>;
  return (
    <Group gap="xs" wrap="wrap">
      {blocked && figure(t('firewall.counters.attempts'), number.format(count.attempts ?? 0))}
      {figure(t('firewall.counters.packets'), number.format(shown.packets))}
      {figure(t('firewall.counters.bytes'), bytes(shown.bytes))}
    </Group>
  );
}

// The dashboard's totals: what the rules and the default policies blocked, and what the rules allowed.
export function FirewallWidget({ api, onSessionLost }: { api: ApiClient; onSessionLost(): void }) {
  // Each read runs the realizer, and totals move slowly: once a minute is enough.
  const resource = usePolledResource(useCallback(() => api.ruleCounters(), [api]), onSessionLost, 60_000);
  return (
    <Loaded resource={resource} what={t('dashboard.firewall.what')}>
      {({ totals }) => {
        const allowed = traffic(totals.allowed);
        return (
          <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Td />
                <Table.Th ta="right">{t('firewall.counters.attempts')}</Table.Th>
                <Table.Th ta="right">{t('firewall.counters.packets')}</Table.Th>
                <Table.Th ta="right">{t('firewall.counters.bytes')}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody className="tabular">
              <Table.Tr>
                <Table.Th scope="row">{t('dashboard.firewall.blocked')}</Table.Th>
                <Table.Td ta="right">{number.format(totals.blocked.attempts ?? 0)}</Table.Td>
                <Table.Td ta="right">{number.format(totals.blocked.packets)}</Table.Td>
                <Table.Td ta="right">{bytes(totals.blocked.bytes)}</Table.Td>
              </Table.Tr>
              <Table.Tr>
                <Table.Th scope="row">{t('dashboard.firewall.allowed')}</Table.Th>
                {/* Allowed connections are not counted as attempts. */}
                <Table.Td ta="right" aria-label={t('dashboard.firewall.notCounted')}>—</Table.Td>
                <Table.Td ta="right">{number.format(allowed.packets)}</Table.Td>
                <Table.Td ta="right">{bytes(allowed.bytes)}</Table.Td>
              </Table.Tr>
            </Table.Tbody>
          </Table>
        );
      }}
    </Loaded>
  );
}

const none: RuleCount = { packets: 0, bytes: 0 };

// What each default policy dropped: what no rule decided on, to this firewall and between networks.
export function PolicyFigures({ policies }: { policies: Record<string, RuleCount> }) {
  return (
    <section aria-labelledby="policy-counters">
      <Text size="sm" fw={600} id="policy-counters">{t('rules.policy.title')}</Text>
      <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing="xs">
        <Table.Tbody>
          {(['input', 'forward'] as const).map((chain) => (
            <Table.Tr key={chain}>
              <Table.Th scope="row"><Text size="sm" c="dimmed">{t(`rules.policy.${chain}`)}</Text></Table.Th>
              <Table.Td><CounterFigures count={policies[chain] ?? none} blocked /></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </section>
  );
}
