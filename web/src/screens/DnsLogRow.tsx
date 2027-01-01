import { Text } from '@mantine/core';
import type { ReactNode } from 'react';
import { validateAliasHostname } from '../dynamicAlias';
import { t } from '../i18n';
import { parseIp } from '../networkHelpers';
import { categoryName } from '../pfblockerng/categories';
import type { DNSLogEntry, LogEntry } from '../types';
import { LogRow, LogWords } from './LogRow';
import { Linked } from './PfbSettingsForm';
import { SimulateLink } from './SimulateLink';

const actions: Record<string, { label(): string; color: string }> = {
  answer: { label: () => t('logs.dns.answered'), color: 'green' },
  allow: { label: () => t('logs.packet.allowed'), color: 'green' },
  alert: { label: () => t('logs.dns.reported'), color: 'yellow' },
  fail: { label: () => t('logs.dns.failed'), color: 'red' },
  block: { label: () => t('logs.packet.blocked'), color: 'gray' },
};

// The settings that judge a name by themselves, by Core's words for them.
const settings = new Map([
  ['TLD_Allow', () => t('pfb.dns.settings.tldAllow')],
  ...['IDN', 'Homoglyph', 'Homoglyph_Suspect'].map((word) => [word, () => t('pfb.dns.settings.idn')] as const),
]);

const inQuotes = (text: string) => `"${text.replace(/^"|"$/g, '').replaceAll('"', "'")}"`;
// Who asks chooses the name, and a server its answer: one that could read as more of the sentence is in quotes.
const quoted = (text: string) => (/^[\p{L}\p{N}_.:/*-]+$/u.test(text) ? text : inQuotes(text));

function question({ name, type }: DNSLogEntry) {
  const asked = name ? quoted(name) : t('logs.dns.root');
  return type ? t('logs.packet.entry', { held: asked, entry: type }) : asked;
}

function answered(answer: string, type: string | undefined, ask: (address: string) => ReactNode): ReactNode {
  // Core writes NXDOMAIN also for a name that is there without a record of the type, and some types' own names for it.
  if (['NXDOMAIN', 'SOA', 'NSEC3'].includes(answer)) return t('logs.dns.nothing');
  if (answer === 'noAAAA') return t('logs.dns.noAaaa');
  // A text may look like an address or hold any sign.
  if (type === 'TXT') return inQuotes(answer);
  return parseIp(answer) ? ask(answer) : answer.split('|').map(quoted).join(', ');
}

// Which group or setting blocks the name, and with what. A policy is named on its own.
function blockedBy({ action, name, group, feed, entry }: DNSLogEntry, groups: Set<string>, feeds: Map<string, string>): ReactNode[] {
  const matched = (held: string, by = entry) => (by && by !== name?.toLowerCase() ? t('logs.packet.entry', { held, entry: by }) : held);
  const allowed = action === 'allow' || action === 'fail';
  if (!group) return [];
  // Core names the feed of a setting as its group, which a group of the user's with that name does not have.
  const setting = group === feed && settings.get(group)?.();
  if (setting) return [matched(allowed ? t('logs.dns.wouldSetting', { name: setting }) : t('logs.dns.setting', { name: setting }))];
  const text = (shown: string) => (allowed ? t('logs.dns.wouldGroup', { name: shown }) : t('logs.packet.group', { name: shown }));
  const groupPart = groups.has(group) ? <Linked text={text} to="/pfblockerng/dns" place={group} /> : text(group);
  // Core names a regular expression as its feed, # and its name, or its number in a downloaded feed, whose group it calls Regex.
  const [list = '', ...rule] = feed?.split('#') ?? [];
  if (rule.length > 0) {
    const held = t('logs.packet.feed', { feed: feeds.get(list) ?? list });
    if (group === 'Regex' && !groups.has(group)) return [matched(held, t('logs.dns.regex'))];
    return [groupPart, matched(held, rule.join('#'))];
  }
  const category = feed && !feeds.has(feed) && /^UT1_(.+)$/.exec(feed)?.[1];
  return [
    groupPart,
    feed && matched(category ? t('logs.dns.category', { name: categoryName(`ut1/${category}`) }) : t('logs.packet.feed', { feed: feeds.get(feed) ?? feed })),
  ];
}

function simulateQuery({ name, client, type }: DNSLogEntry) {
  if (!name || !client || (type !== 'A' && type !== 'AAAA' && type !== 'HTTPS')) return null;
  const ip = parseIp(client);
  // The simulator resolves a name in the source address's family.
  if (!ip || (type === 'A' && ip.family !== 4) || (type === 'AAAA' && ip.family !== 6)) return null;
  // HTTPS record owners carry a non-default origin port as _<port>._https.<hostname> (RFC 9460 §9.1).
  const service = type === 'HTTPS' ? /^_(\d{1,5})\._https\.(.+)$/i.exec(name) : null;
  const destination = (service?.[2] ?? name).replace(/\.$/, '');
  if (destination !== destination.trim() || validateAliasHostname(destination)) return null;
  return <SimulateLink source={client} destination={destination} protocol="tcp" port={service ? Number(service[1]) : 443} resolveUpstream={false} />;
}

// An entry of the DNS log: what pfB-DNS did with a query in words. Another program's entry, such as Unbound's, is its text.
// groups are the DNS groups there are now and feeds the titles of the DNS feeds, both by name. ask makes an address one that
// can be asked about. The simulator gets the connection that most often follows a query for an address: HTTPS to the name.
export function DnsLogRow({ entry: { dns, message, identifier, priority }, time, groups, feeds, canReadConfig, ask }: { entry: LogEntry; time: string; groups: Set<string>; feeds: Map<string, string>; canReadConfig: boolean; ask(address: string): ReactNode }) {
  if (!dns) {
    const text = identifier ? `${identifier}: ${message}` : message;
    return priority > 4 ? <LogRow time={time} message={text} /> : (
      <LogRow time={time} message={text} offerRaw={false} words={<LogWords badge={priority < 4 ? t('logs.priority.error') : t('logs.priority.warning')} color={priority < 4 ? 'red' : 'yellow'} parts={[<Text key="text" span size="sm" ff="monospace" style={{ whiteSpace: 'pre-wrap' }}>{text}</Text>]} />} />
    );
  }
  const { action, client, type, answer, allowedBy, policy, policyName } = dns;
  const asked = question(dns);
  return (
    <LogRow time={time} message={message} simulate={canReadConfig && simulateQuery(dns)}
      words={<LogWords badge={actions[action]?.label() ?? action} color={actions[action]?.color ?? 'gray'} parts={[
      client ? t('logs.dns.asked', { client, name: asked }) : asked,
      answer && (action === 'fail' ? answer : answered(answer, type, ask)),
      allowedBy && t('logs.dns.allowedBy', { rule: allowedBy }),
      ...blockedBy(dns, groups, feeds),
      policy && (policyName ? t('logs.dns.policy', { name: policyName }) : t('logs.dns.somePolicy')),
    ]} />} />
  );
}
