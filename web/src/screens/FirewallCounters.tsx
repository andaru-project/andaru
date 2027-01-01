import { Group, Table, Text } from '@mantine/core';
import { useCallback } from 'react';
import type { ApiClient } from '../api';
import { bytes } from '../format';
import { locale, t } from '../i18n';
import type { RuleCount } from '../types';
import { usePolledResource } from '../useResource';
import { Loaded } from './Loaded';
import { LoggedPackets } from './LoggedPackets';

const number = new Intl.NumberFormat(locale);
const none: RuleCount = { packets: 0, bytes: 0 };

// An allow rule's traffic is the packets that opened its connections and the rest of those connections.
// A count the engine left out or sent as something other than a number counts as none.
const finite = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);
const traffic = (count: RuleCount) => ({
  packets: finite(count.packets) + finite(count.connectionPackets),
  bytes: finite(count.bytes) + finite(count.connectionBytes),
});

// Figures are labelled numbers on one line: what was matched and, for a refusal, how many connection attempts. No
// count is nothing matched.
export function CounterFigures({ count: given, blocked }: { count?: RuleCount | null; blocked: boolean }) {
  const count = given ?? none;
  // A rule that changed action keeps what it counted before; its connections' traffic is traffic all the same.
  const shown = traffic(count);
  const figure = (label: string, value: string) => <Text span size="sm" className="tabular" style={{ whiteSpace: 'nowrap' }}><Text span size="sm" c="dimmed">{label}</Text> {value}</Text>;
  return (
    <Group gap="xs" wrap="wrap">
      {blocked && figure(t('firewall.counters.attempts'), number.format(finite(count.attempts)))}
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
      {({ totals }) => (
          <Table.ScrollContainer minWidth={0} type="native">
            <Table className="traffic-figures firewall-figures" withRowBorders={false} verticalSpacing={2} horizontalSpacing={4}>
              <Table.Thead>
                <Table.Tr>
                  <Table.Td />
                  <Table.Th ta="right">{t('firewall.counters.attempts')}</Table.Th>
                  <Table.Th ta="right">{t('firewall.counters.packets')}</Table.Th>
                  <Table.Th ta="right">{t('firewall.counters.bytes')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody className="tabular">
                {([['blocked', totals?.blocked ?? none], ['allowed', totals?.allowed ?? none]] as const).map(([kind, count]) => {
                  // Only an allow total adds its connections' traffic; a blocked total is what was dropped.
                  const shown = kind === 'allowed' ? traffic(count) : { packets: finite(count.packets), bytes: finite(count.bytes) };
                  return (
                    <Table.Tr key={kind}>
                      <Table.Th scope="row">{t(`dashboard.firewall.${kind}`)}</Table.Th>
                      {/* Allowed connections are not counted as attempts. */}
                      {kind === 'blocked' ? <Table.Td ta="right">{number.format(finite(count.attempts))}</Table.Td> : <Table.Td ta="right" aria-label={t('dashboard.firewall.notCounted')}>—</Table.Td>}
                      <Table.Td ta="right">{number.format(shown.packets)}</Table.Td>
                      <Table.Td ta="right">{bytes(shown.bytes)}</Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
      )}
    </Loaded>
  );
}

// What each default policy dropped: what no rule decided on, to this firewall and between networks. logged: with a link to its packets in the log.
export function PolicyFigures({ policies, logged }: { policies: Record<string, RuleCount>; logged?: boolean }) {
  return (
    <section aria-labelledby="policy-counters">
      <Text size="sm" fw={600} id="policy-counters">{t('rules.policy.title')}</Text>
      <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing="xs">
        <Table.Tbody>
          {(['input', 'forward'] as const).map((chain) => (
            <Table.Tr key={chain}>
              <Table.Th scope="row"><Text size="sm" c="dimmed">{t(`rules.policy.${chain}`)}</Text></Table.Th>
              <Table.Td><CounterFigures count={policies?.[chain]} blocked />{logged && <LoggedPackets id={`policy:${chain}`} name={t(chain === 'input' ? 'logs.filter.policyInput' : 'logs.filter.policyForward')} />}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </section>
  );
}
