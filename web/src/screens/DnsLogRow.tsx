import { Text } from '@mantine/core';
import type { ReactNode } from 'react';
import { t } from '../i18n';
import { categoryName } from '../pfblockerng/categories';
import type { DNSLogEntry, LogEntry } from '../types';
import { LogRow, LogWords } from './LogRow';
import { Linked } from './PfbSettingsForm';

const actions: Record<string, { label(): string; color: string }> = {
  answer: { label: () => t('logs.dns.answered'), color: 'green' },
  allow: { label: () => t('logs.packet.allowed'), color: 'green' },
  alert: { label: () => t('logs.dns.reported'), color: 'yellow' },
  fail: { label: () => t('logs.dns.failed'), color: 'red' },
  block: { label: () => t('logs.packet.blocked'), color: 'gray' },
};

// The settings that judge a name by themselves, by Core's words for them.
const settings: Record<string, () => string> = {
  TLD_Allow: () => t('pfb.dns.settings.tldAllow'),
  IDN: () => t('pfb.dns.settings.idn'),
  Homoglyph: () => t('pfb.dns.settings.idn'),
  Homoglyph_Suspect: () => t('pfb.dns.settings.idn'),
};

function question({ name, type }: DNSLogEntry) {
  const asked = name ?? t('logs.dns.root');
  return type ? t('logs.packet.entry', { held: asked, entry: type }) : asked;
}

function answered(answer: string, ask: (address: string) => ReactNode): ReactNode {
  // Core writes NXDOMAIN also for a name that is there without a record of the type, and some types' own names for it.
  if (['NXDOMAIN', 'SOA', 'NSEC3'].includes(answer)) return t('logs.dns.nothing');
  if (answer === 'noAAAA') return t('logs.dns.noAaaa');
  return /^[\d.]+$|:/.test(answer) ? ask(answer) : answer.replaceAll('|', ', ');
}

// Which group or setting blocks the name, and with what. A policy is named on its own.
function blockedBy({ action, name, group, feed, entry }: DNSLogEntry, groups: Set<string>, feeds: Map<string, string>): ReactNode[] {
  const matched = (held: string) => (entry && entry !== name ? t('logs.packet.entry', { held, entry }) : held);
  if (!group || group === 'Policy') return [];
  const setting = settings[group]?.();
  if (setting) return [matched(t('logs.dns.setting', { name: setting }))];
  const text = (shown: string) => (action === 'allow' ? t('logs.dns.otherwise', { name: shown }) : t('logs.packet.group', { name: shown }));
  const category = feed && !feeds.has(feed) && /^UT1_(.+)$/.exec(feed)?.[1];
  return [
    groups.has(group) ? <Linked text={text} to="/pfblockerng/dns" place={group} /> : text(group),
    feed && matched(category ? t('logs.dns.category', { name: categoryName(`ut1/${category}`) }) : t('logs.packet.feed', { feed: feeds.get(feed) ?? feed })),
  ];
}

// An entry of the DNS log: what pfB-DNS did with a query in words. Another program's entry, such as Unbound's, is its text.
// groups are the DNS groups there are now and feeds the titles of the DNS feeds, both by name. ask makes an address one that
// can be asked about.
export function DnsLogRow({ entry: { dns, message, identifier, priority }, time, groups, feeds, ask }: { entry: LogEntry; time: string; groups: Set<string>; feeds: Map<string, string>; ask(address: string): ReactNode }) {
  if (!dns) {
    const text = identifier ? `${identifier}: ${message}` : message;
    return priority > 4 ? <LogRow time={time} message={text} /> : (
      <LogRow time={time} message={text} offerRaw={false} words={<LogWords badge={priority < 4 ? t('logs.priority.error') : t('logs.priority.warning')} color={priority < 4 ? 'red' : 'yellow'} parts={[<Text key="text" span size="sm" ff="monospace">{text}</Text>]} />} />
    );
  }
  const { action, client, answer, allowedBy, policy, policyName } = dns;
  const asked = question(dns);
  return (
    <LogRow time={time} message={message} words={<LogWords badge={actions[action]?.label() ?? action} color={actions[action]?.color ?? 'gray'} parts={[
      client ? t('logs.dns.asked', { client, name: asked }) : asked,
      answer && answered(answer, ask),
      allowedBy && t('logs.dns.allowedBy', { rule: allowedBy }),
      ...blockedBy(dns, groups, feeds),
      policy && (policyName ? t('logs.dns.policy', { name: policyName }) : t('logs.dns.somePolicy')),
    ]} />} />
  );
}
