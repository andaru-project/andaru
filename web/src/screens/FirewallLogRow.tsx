import { Fragment, type ReactNode } from 'react';
import { groupOfSet, packetActions } from '../firewallLog';
import { t } from '../i18n';
import { holderText } from '../pfblockerng/feedNames';
import { crowdsecID } from '../pfblockerng';
import type { FirewallLogEntry, LogEntry } from '../types';
import { LogRow, LogWords } from './LogRow';
import { Linked } from './PfbSettingsForm';
import { SimulateLink } from './SimulateLink';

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
  if (rule === crowdsecID) return canReadConfig ? <Linked text={(name) => name} to="/pfblockerng/ip?tab=crowdsec" place={t('pfb.crowdsec.title')} /> : t('pfb.crowdsec.title');
  if (rule.startsWith('policy:')) return t('logs.packet.defaultPolicy');
  const portForward = rule.startsWith('pfw_');
  if (!ruleName && canReadConfig) return portForward ? t('logs.packet.deletedPortForward', { id: rule }) : t('logs.packet.deletedRule', { id: rule });
  const text = (name: string) => (portForward ? t('logs.packet.portForward', { name }) : t('logs.packet.rule', { name }));
  return ruleName ? <Linked text={text} to={portForward ? '/firewall/nat' : '/firewall/rules'} place={ruleName} /> : text(rule);
}

// The two addresses of a packet, each what ask makes of it, in the order the language has them.
function addresses(source: string, destination: string, ask: (address: string) => ReactNode) {
  return t('logs.packet.addresses', { source: '\u0000s\u0000', destination: '\u0000d\u0000' }).split('\u0000')
    .map((part, index) => <Fragment key={index}>{part === 's' ? ask(source) : part === 'd' ? ask(destination) : part}</Fragment>);
}

function Packet({ packet, interfaces, feeds, canReadConfig, ask }: { packet: FirewallLogEntry; interfaces: Map<string, string>; feeds: Map<string, string>; canReadConfig: boolean; ask(address: string): ReactNode }) {
  const { action = '', source, destination, protocol, destinationPort, feed, entry, client } = packet;
  const known = packetActions[action];
  const parts = [
    source && destination && addresses(source, destination, ask),
    protocol && [/^\d/.test(protocol) ? t('logs.packet.protocol', { number: protocol }) : protocol, destinationPort].filter((part) => part !== undefined).join(' '),
    place(packet, interfaces),
    decided(packet, canReadConfig),
    // CrowdSec's rules go by no feed: the one Core names for them is CrowdSec again.
    feed && packet.rule !== crowdsecID && holderText(feed, entry, feeds),
    client && t('logs.packet.device', { name: client }),
  ];
  return <LogWords badge={known?.label() ?? action} color={known?.color ?? 'gray'} parts={parts} />;
}

// An entry of the firewall log: what happened in words, with the raw line behind a button.
// interfaces and feeds are their names now, by the kernel's and Core's. ask makes an address one that can be asked about.
export function FirewallLogRow({ entry, time, interfaces, feeds, canReadConfig, ask }: { entry: LogEntry; time: string; interfaces: Map<string, string>; feeds: Map<string, string>; canReadConfig: boolean; ask(address: string): ReactNode }) {
  const { firewall, message } = entry;
  if (!firewall) return <LogRow time={time} message={message} />;
  // The simulator matches the recorded interface against the configuration it is evaluating.
  const ingressInterface = firewall.interfaceIn ?? (firewall.action === 'drop' ? firewall.interface : undefined);
  return firewall.lost
    ? <LogRow time={time} message={message} offerRaw={false} words={<LogWords badge={t('logs.priority.warning')} color="yellow" parts={[t('logs.packet.lost', { count: firewall.lost })]} />} />
    : <LogRow time={time} message={message} words={<Packet packet={firewall} interfaces={interfaces} feeds={feeds} canReadConfig={canReadConfig} ask={ask} />}
      simulate={canReadConfig && <SimulateLink ingressInterface={ingressInterface} source={firewall.source} sourcePort={firewall.sourcePort} destination={firewall.destination} protocol={firewall.protocol} port={firewall.destinationPort} />} />;
}
