import { Anchor, Badge, Button, Group, Paper, Stack, Text, Title } from '@mantine/core';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { pendingNotice, type ChangeState } from '../changes';
import { t } from '../i18n';
import { isIpv6Uplink, isUplink } from '../trafficFlow';
import type { Snapshot } from '../types';

// What a freshly installed box still needs, read from its saved settings and its applies: nothing is kept but the
// user's dismissal. It says what the settings are and leads through save, apply and confirm. It is for accounts
// that can act on it, and gone once an uplink is saved and every apply is confirmed.
export function GettingStartedCard({ snapshot, changes, capabilities, onDismiss }: { snapshot: Snapshot; changes: ChangeState; capabilities: string[]; onDismiss(): void }) {
  const can = (capability: string) => capabilities.includes(capability);
  const notice = pendingNotice(changes);
  const { segments = [], links = [], dhcp = [], dhcp6 = [], dns, rules = [], nat, virtualAddresses = [] } = snapshot.value;
  const linksById = new Map(links.map((link) => [link.id, link]));
  const uplinks = segments.filter((segment) => isUplink(segment, linksById) || isIpv6Uplink(segment));
  const saved = uplinks.length > 0;
  if (!['configuration.write', 'configuration.apply', 'configuration.confirm'].some(can)) return null;
  if (saved && notice === null) return null;

  const names = (list: Array<{ name: string }>) => list.map((item) => item.name).join(', ');
  const segmentNames = (ids: string[]) => names(segments.filter((segment) => ids.includes(segment.id)));
  const dhcpOn = segmentNames([...dhcp, ...dhcp6].map((entry) => entry.segment));
  const dnsSegments = segmentNames(dns?.segments ?? []);
  const dnsVirtual = names(virtualAddresses.filter((address) => dns?.virtualAddresses?.includes(address.id)));
  const allowRules = rules.filter((rule) => rule.enabled && rule.action === 'accept').length;
  const notApplied = notice?.kind === 'failed' || notice?.kind === 'rolled_back';
  const changesLink: Array<[string, string]> = [['/changes', t('page.changes')]];

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="getting-started">
      <Group justify="space-between" align="flex-start" wrap="nowrap" mb="sm">
        <Title order={3} size="h5" id="getting-started">{t('dashboard.gettingStarted.title')}</Title>
        <Button size="compact-xs" variant="default" aria-label={t('dashboard.gettingStarted.dismissLabel')} onClick={onDismiss}>{t('dashboard.gettingStarted.dismiss')}</Button>
      </Group>
      <ul className="plain-list">
        {notice?.kind === 'unapplied' && (
          <Item title={t('dashboard.gettingStarted.apply.title')} status={<State color="orange" label={t('dashboard.gettingStarted.status.waiting')} />} links={changesLink}>
            {can('configuration.apply') ? t('dashboard.gettingStarted.apply.text') : t('dashboard.gettingStarted.apply.ask')}
          </Item>
        )}
        {notice?.kind === 'awaiting' && (
          <Item title={t('dashboard.gettingStarted.confirm.title')} status={<State color="orange" label={t('dashboard.gettingStarted.status.waiting')} />} links={changesLink}>
            {can('configuration.confirm') ? t('dashboard.gettingStarted.confirm.text') : t('dashboard.gettingStarted.confirm.ask')}
          </Item>
        )}
        <Item
          title={t('dashboard.gettingStarted.uplink.title')}
          status={!saved ? <State color="gray" label={t('dashboard.gettingStarted.status.notYet')} /> : notApplied ? <State color="red" label={t('dashboard.gettingStarted.status.notApplied')} /> : <State color="yellow" label={t('dashboard.gettingStarted.status.saved')} />}
          // The interfaces page is routed for accounts that may read the box's status.
          links={[...(can('status.read') ? [['/network/interfaces', t('page.network.interfaces')] as [string, string]] : []), ...(notApplied ? changesLink : [])]}
        >
          {saved ? t('dashboard.gettingStarted.uplink.done', { names: names(uplinks) }) : t('dashboard.gettingStarted.uplink.todo')}
        </Item>
        <Item title={t('dashboard.gettingStarted.dhcp.title')} status={<OnOff on={Boolean(dhcpOn)} />} links={[['/network/dhcp', t('page.network.dhcp')]]}>
          {dhcpOn ? t('dashboard.gettingStarted.dhcp.on', { names: dhcpOn }) : t('dashboard.gettingStarted.dhcp.off')}
        </Item>
        <Item title={t('dashboard.gettingStarted.dns.title')} status={<OnOff on={Boolean(dns)} />} links={[['/network/dns', t('page.network.dns')]]}>
          {!dns ? t('dashboard.gettingStarted.dns.off')
            : dnsSegments ? t('dashboard.gettingStarted.dns.on', { names: dnsSegments })
              : dnsVirtual ? t('dashboard.gettingStarted.dns.onVirtual', { names: dnsVirtual })
                : t('dashboard.gettingStarted.dns.onNoSegment')}
        </Item>
        <Item title={t('dashboard.gettingStarted.firewall.title')} links={[['/firewall/rules', t('page.firewall.rules')], ['/firewall/nat', t('page.firewall.nat')]]}>
          {allowRules > 0 ? t('dashboard.gettingStarted.firewall.rules', { count: allowRules }) : t('dashboard.gettingStarted.firewall.noRules')}
          {' '}
          {nat?.outbound?.mode === 'automatic' ? t('dashboard.gettingStarted.firewall.natOn') : t('dashboard.gettingStarted.firewall.natOff')}
        </Item>
      </ul>
    </Paper>
  );
}

function State({ color, label }: { color: string; label: string }) {
  return <Badge variant="light" color={color}>{label}</Badge>;
}

function OnOff({ on }: { on: boolean }) {
  return on ? <State color="green" label={t('dashboard.gettingStarted.status.on')} /> : <State color="gray" label={t('dashboard.gettingStarted.status.off')} />;
}

// What and why on the left, where to do it on the right; the links wrap below on a narrow screen.
function Item({ title, status, links, children }: { title: string; status?: ReactNode; links: Array<[string, string]>; children: ReactNode }) {
  return (
    <li>
      <Group justify="space-between" align="flex-start" gap="xs" wrap="wrap">
        <Stack gap={2} style={{ flex: '1 1 20rem' }}>
          <Group gap="xs"><Text fw={500}>{title}</Text>{status}</Group>
          <Text size="sm" c="dimmed">{children}</Text>
        </Stack>
        {links.length > 0 && <Group gap="sm">{links.map(([to, label]) => <Anchor key={to} component={Link} to={to} size="sm" aria-label={`${title}: ${label}`}>{label} <span aria-hidden="true">→</span></Anchor>)}</Group>}
      </Group>
    </li>
  );
}
