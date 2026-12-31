import { Badge, Button, Table, Text } from '@mantine/core';
import { Fragment, type ReactNode, useId, useState } from 'react';
import { t } from '../i18n';
import type { FirewallLogEntry, LogEntry } from '../types';
import { Linked } from './PfbSettingsForm';

const actions: Record<string, { label(): string; color: string; variant?: string }> = {
  drop: { label: () => t('logs.packet.blocked'), color: 'gray' },
  reject: { label: () => t('logs.packet.rejected'), color: 'gray', variant: 'outline' },
  accept: { label: () => t('logs.packet.allowed'), color: 'green' },
  translate: { label: () => t('logs.packet.redirected'), color: 'blue' },
};

function place({ direction, interfaceIn, interfaceOut }: FirewallLogEntry, interfaces: Map<string, string>) {
  const from = interfaceIn && (interfaces.get(interfaceIn) ?? interfaceIn);
  const to = interfaceOut && (interfaces.get(interfaceOut) ?? interfaceOut);
  if (!from) return undefined;
  if (direction === 'input') return t('logs.packet.toFirewall', { from });
  return to ? t('logs.packet.between', { from, to }) : t('logs.packet.from', { from });
}

// What decided. A rule without a name is deleted, if the account may read the configuration.
function decided({ rule, ruleName }: FirewallLogEntry, canReadConfig: boolean): ReactNode {
  if (!rule) return undefined;
  if (rule.startsWith('policy:')) return t('logs.packet.defaultPolicy');
  const portForward = rule.startsWith('pfw_');
  if (ruleName) return portForward
    ? <Linked text={(name) => t('logs.packet.portForward', { name })} to="/firewall/nat" place={ruleName} />
    : <Linked text={(name) => t('logs.packet.rule', { name })} to="/firewall/rules" place={ruleName} />;
  if (canReadConfig) return portForward ? t('logs.packet.deletedPortForward', { id: rule }) : t('logs.packet.deletedRule', { id: rule });
  return portForward ? t('logs.packet.portForward', { name: rule }) : t('logs.packet.rule', { name: rule });
}

function Packet({ packet, interfaces, canReadConfig }: { packet: FirewallLogEntry; interfaces: Map<string, string>; canReadConfig: boolean }) {
  const { action = '', source, destination, protocol, destinationPort } = packet;
  const known = actions[action];
  const parts = [
    source && destination && t('logs.packet.addresses', { source, destination }),
    protocol && [/^\d/.test(protocol) ? t('logs.packet.protocol', { number: protocol }) : protocol, destinationPort].filter((part) => part !== undefined).join(' '),
    place(packet, interfaces),
    decided(packet, canReadConfig),
  ].filter(Boolean);
  return (
    <Text size="sm" component="div">
      {action && <Badge size="sm" className="plain-badge" variant={known?.variant ?? 'light'} color={known?.color ?? 'gray'} mr="xs">{known?.label() ?? action}</Badge>}
      {parts.map((part, index) => <Fragment key={index}>{index > 0 && ' · '}{part}</Fragment>)}
    </Text>
  );
}

// An entry of the firewall log: what happened in words, with the raw line behind a button.
export function FirewallLogRow({ entry, time, interfaces, canReadConfig }: { entry: LogEntry; time: string; interfaces: Map<string, string>; canReadConfig: boolean }) {
  const [open, setOpen] = useState(false);
  const rawId = useId();
  const raw = <Text size="sm" ff="monospace" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{entry.message}</Text>;
  const { firewall } = entry;
  return (
    <Table.Tr>
      <Table.Td data-label={t('logs.column.time')} className="tabular">{time}</Table.Td>
      <Table.Td data-label={t('logs.column.happened')}>
        {!firewall ? raw : firewall.lost ? (
          <Text size="sm" component="div"><Badge size="sm" className="plain-badge" variant="light" color="yellow" mr="xs">{t('logs.priority.warning')}</Badge>{t('logs.packet.lost', { count: firewall.lost })}</Text>
        ) : <Packet packet={firewall} interfaces={interfaces} canReadConfig={canReadConfig} />}
        {open && <div id={rawId}>{raw}</div>}
      </Table.Td>
      <Table.Td className="row-actions">
        {firewall && !firewall.lost && <Button size="compact-xs" variant="default" aria-expanded={open} aria-controls={open ? rawId : undefined} aria-label={t('logs.packet.rawOf', { time })} onClick={() => setOpen(!open)}>{t('logs.packet.raw')}</Button>}
      </Table.Td>
    </Table.Tr>
  );
}
