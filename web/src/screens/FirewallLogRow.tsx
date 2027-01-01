import { Badge, Button, Table, Text } from '@mantine/core';
import { Fragment, type ReactNode, useId, useState } from 'react';
import { groupOfSet, packetActions, withoutFamily } from '../firewallLog';
import { t } from '../i18n';
import { countryName } from '../pfbCountries';
import type { FirewallLogEntry, LogEntry } from '../types';
import { Linked } from './PfbSettingsForm';

function place({ direction, interfaceIn, interfaceOut, interface: on }: FirewallLogEntry, interfaces: Map<string, string>) {
  if (on) return t('logs.packet.on', { interface: interfaces.get(on) ?? on });
  const from = interfaceIn && (interfaces.get(interfaceIn) ?? interfaceIn);
  const to = interfaceOut && (interfaces.get(interfaceOut) ?? interfaceOut);
  if (!from) return undefined;
  if (direction === 'input') return t('logs.packet.toFirewall', { from });
  return to ? t('logs.packet.between', { from, to }) : t('logs.packet.from', { from });
}

// What decided. A rule without a name is deleted, if the account may read the configuration.
function decided({ rule, ruleName, list }: FirewallLogEntry, canReadConfig: boolean): ReactNode {
  if (!rule) return undefined;
  if (rule.startsWith('ipl_')) {
    if (ruleName) return <Linked text={(name) => t('logs.packet.group', { name })} to={`/pfblockerng/ip?family=${list?.endsWith('_v6') ? 'ipv6' : 'ipv4'}&list=${rule}`} place={ruleName} />;
    const name = list ? groupOfSet(list) : rule;
    return canReadConfig ? t('logs.packet.deletedGroup', { name }) : t('logs.packet.group', { name });
  }
  if (rule.startsWith('policy:')) return t('logs.packet.defaultPolicy');
  const portForward = rule.startsWith('pfw_');
  if (!ruleName && canReadConfig) return portForward ? t('logs.packet.deletedPortForward', { id: rule }) : t('logs.packet.deletedRule', { id: rule });
  const text = (name: string) => (portForward ? t('logs.packet.portForward', { name }) : t('logs.packet.rule', { name }));
  return ruleName ? <Linked text={text} to={portForward ? '/firewall/nat' : '/firewall/rules'} place={ruleName} /> : text(rule);
}

// What of the group held the address: a feed, or a country or an AS number, which the engine names country_NL and asn_AS64496
// for Core, with _ after it where a feed has that name.
function holder(name: string, feeds: Map<string, string>) {
  const own = withoutFamily(name);
  const [, kind, ref] = (!feeds.has(name) && /^(country|asn)_([A-Z0-9]+)_*$/.exec(own)) || [];
  if (kind) return kind === 'asn' ? ref : t('logs.packet.country', { country: countryName(ref) });
  return t('logs.packet.feed', { feed: feeds.get(name) ?? own });
}

function Packet({ packet, interfaces, feeds, canReadConfig }: { packet: FirewallLogEntry; interfaces: Map<string, string>; feeds: Map<string, string>; canReadConfig: boolean }) {
  const { action = '', source, destination, protocol, destinationPort, feed, entry, client } = packet;
  const held = feed && holder(feed, feeds);
  const known = packetActions[action];
  const parts = [
    source && destination && t('logs.packet.addresses', { source, destination }),
    protocol && [/^\d/.test(protocol) ? t('logs.packet.protocol', { number: protocol }) : protocol, destinationPort].filter((part) => part !== undefined).join(' '),
    place(packet, interfaces),
    decided(packet, canReadConfig),
    held && (entry ? t('logs.packet.entry', { held, entry }) : held),
    client && t('logs.packet.device', { name: client }),
  ].filter(Boolean);
  return (
    <Text size="sm" component="div">
      {action && <Badge size="sm" className="plain-badge" variant="light" color={known?.color ?? 'gray'} mr="xs">{known?.label() ?? action}</Badge>}
      {parts.map((part, index) => <Fragment key={index}>{index > 0 && ' · '}{part}</Fragment>)}
    </Text>
  );
}

// An entry of the firewall log: what happened in words, with the raw line behind a button.
// interfaces and feeds are their names now, by the kernel's and Core's.
export function FirewallLogRow({ entry, time, interfaces, feeds, canReadConfig }: { entry: LogEntry; time: string; interfaces: Map<string, string>; feeds: Map<string, string>; canReadConfig: boolean }) {
  const [open, setOpen] = useState(false);
  const rawId = useId();
  const raw = <Text size="sm" ff="monospace" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{entry.message}</Text>;
  const { firewall } = entry;
  return (
    <Table.Tr>
      <Table.Td data-label={t('logs.column.time')} className="tabular" style={{ whiteSpace: 'nowrap' }}>{time}</Table.Td>
      <Table.Td data-label={t('logs.column.happened')}>
        {!firewall ? raw : firewall.lost ? (
          <Text size="sm" component="div"><Badge size="sm" className="plain-badge" variant="light" color="yellow" mr="xs">{t('logs.priority.warning')}</Badge>{t('logs.packet.lost', { count: firewall.lost })}</Text>
        ) : <Packet packet={firewall} interfaces={interfaces} feeds={feeds} canReadConfig={canReadConfig} />}
        {open && <div id={rawId}>{raw}</div>}
      </Table.Td>
      <Table.Td className="row-actions">
        {firewall && !firewall.lost && <Button size="compact-xs" variant="default" aria-expanded={open} aria-controls={open ? rawId : undefined} aria-label={t('logs.packet.rawOf', { time })} onClick={() => setOpen(!open)}>{t('logs.packet.raw')}</Button>}
      </Table.Td>
    </Table.Tr>
  );
}
