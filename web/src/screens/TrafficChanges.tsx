import { Anchor, Popover, Stack, Text } from '@mantine/core';
import type { ReactNode } from 'react';
import { t } from '../i18n';
import { feedPath } from '../pfblockerng';
import { names } from '../pfblockerng/catalogText';
import type { TrafficChange, TrafficObjectRef, TrafficSimulateResponse } from '../types';
import { Linked } from './PfbSettingsForm';

// The settings that a change can turn off, by pfBlockerNG's names for them.
const features: Record<string, string> = {
  safeSearch: t('pfb.dns.settings.safeSearch'),
  safeSearchYoutube: t('pfb.dns.settings.youtube'),
  safeSearchDoh: t('pfb.dns.settings.blockDoh'),
};

const feedLink = (feed: TrafficObjectRef) => feedPath({ id: feed.id ?? '', family: feed.kind ?? '' });
const ipGroupLink = (family: string, group?: TrafficObjectRef) => `/pfblockerng/ip?family=${family}${group ? `&list=${encodeURIComponent(group.id ?? '')}` : ''}`;

function ruleLine({ action, entry = '', destination = '', above }: TrafficChange): ReactNode {
  const accept = action === 'accept';
  const args = { client: entry, destination };
  if (!above) return <Linked text={(place) => t(accept ? 'traffic.change.rule.accept' : 'traffic.change.rule.drop', { ...args, place })} to="/firewall/rules" place={t('pfb.page.rules')} />;
  return <Linked text={(place) => t(accept ? 'traffic.change.rule.acceptAbove' : 'traffic.change.rule.dropAbove', { ...args, place })} to={`/firewall/rules#${encodeURIComponent(above.id ?? '')}`} place={t('traffic.ref.rule', { number: above.number ?? 0, name: above.name ?? '' })} />;
}

// lineOf is the sentence of a change with its link; undefined for one that this page does not know.
function lineOf(change: TrafficChange): ReactNode {
  const { code, action, entry = '', feed, group, policy, feature = '' } = change;
  if (code === 'add_rule') return ruleLine(change);
  const who = change.policies?.length
    ? t('traffic.change.who.policies', { count: change.policies.length, names: names(change.policies.map((p) => p.name ?? '')) })
    : t('traffic.change.who.everyone');
  if (code === 'turn_off') {
    if (!Object.hasOwn(features, feature)) return undefined;
    const args = { who, feature: features[feature] };
    return policy
      ? <Linked text={(place) => t('traffic.change.turnOff.policy', { ...args, place })} to={`/pfblockerng/policies#${encodeURIComponent(policy.id ?? '')}`} place={policy.name ?? ''} />
      : <Linked text={(place) => t('traffic.change.turnOff', { ...args, place })} to="/pfblockerng/dns?tab=settings" place={t('page.pfblockerng.dns')} />;
  }
  if (code === 'remove_entry') return feed && <Linked text={(place) => t('traffic.change.remove', { who, entry, place })} to={feedLink(feed)} place={feed.name ?? ''} />;
  if (feed) return <Linked text={(place) => t('traffic.change.add', { who, entry, place })} to={feedLink(feed)} place={feed.name ?? ''} />;
  if (group) {
    const to = change.layer === 'dns' ? `/pfblockerng/dns?list=${encodeURIComponent(group.id ?? '')}` : ipGroupLink(group.kind ?? 'ipv4', group);
    const key = action === 'permit' ? 'traffic.change.addPermit' : action === 'deny' && change.layer === 'dns' ? 'traffic.change.addDeny' : 'traffic.change.addToGroup';
    return <Linked text={(place) => t(key, { who, entry, place })} to={to} place={group.name ?? ''} />;
  }
  if (action !== 'exempt') return undefined;
  return <Linked text={(place) => t('traffic.change.exempt', { who, entry, place })} to={ipGroupLink(entry.includes(':') ? 'ipv6' : 'ipv4')} place={t('page.pfblockerng.ip')} />;
}

// TrafficChanges is the link below a result to a box that says how to turn the result around. It is there only when each layer
// that it takes a change of has one.
export function TrafficChanges({ result }: { result: TrafficSimulateResponse }) {
  const changes = result.changes ?? [];
  const blocked = result.verdict !== 'accept';
  const lines = changes.map((change) => ({ layer: change.layer, line: lineOf(change) })).filter(({ line }) => line !== undefined);
  // A target that is blocked by its name and by its address takes a change of each.
  const two = blocked && changes.some((c) => c.layer === 'dns') && changes.some((c) => c.layer !== 'dns');
  const dns = two ? lines.filter((l) => l.layer === 'dns') : [];
  const address = two ? lines.filter((l) => l.layer !== 'dns') : [];
  if (lines.length === 0 || (two && (dns.length === 0 || address.length === 0))) return null;
  const list = (part: typeof lines) => <ul className="fixed-rules">{part.map(({ line }, index) => <li key={index}><Text size="sm" span>{line}</Text></li>)}</ul>;
  const title = t(blocked ? 'traffic.change.allow' : 'traffic.change.block', { target: result.target });
  return (
    <Popover width={380} position="bottom-start" shadow="md" withinPortal trapFocus returnFocus>
      <Popover.Target>
        <Anchor component="button" type="button" size="sm" style={{ alignSelf: 'flex-start' }}>{t('traffic.change.open')}</Anchor>
      </Popover.Target>
      <Popover.Dropdown maw="calc(100vw - 1rem)" aria-label={title}>
        <Stack gap="xs" style={{ overflowWrap: 'anywhere' }}>
          <Text size="sm" fw={600}>{title}</Text>
          {two ? (
            <>
              <Text size="sm">{t('traffic.change.both')}</Text>
              <div><Text size="sm" fw={600}>{t('traffic.change.part.name')}</Text>{list(dns)}</div>
              <div><Text size="sm" fw={600}>{t('traffic.change.part.address')}</Text>{list(address)}</div>
            </>
          ) : list(lines)}
          <Text size="sm" c="dimmed">{t(changes.some((c) => c.layer !== 'rules') ? 'traffic.change.waitsForUpdate' : 'traffic.change.waits')}</Text>
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
