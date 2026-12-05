import { Anchor, Badge, Button, Group, Paper, Stack, Text, Title } from '@mantine/core';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { pendingNotice, type ChangeState } from '../changes';
import { t } from '../i18n';
import { isIpv6Uplink, isLinkUsable, isUplink } from '../trafficFlow';
import type { Snapshot } from '../types';

// What a freshly installed box still needs, read from its saved settings and its applies: nothing is kept but the
// user's dismissal. It says what the settings are, not whether they run: the shell's notice says that. It is gone once
// an uplink is saved and every apply is confirmed.
export function GettingStartedCard({ snapshot, changes, canConfirm, onDismiss }: { snapshot: Snapshot; changes: ChangeState; canConfirm: boolean; onDismiss(): void }) {
  const notice = pendingNotice(changes);
  const { segments = [], links = [], dhcp = [], dhcp6 = [], dns, rules = [], nat } = snapshot.value;
  const linksById = new Map(links.map((link) => [link.id, link]));
  const uplinks = segments.filter((segment) => isLinkUsable(segment.link, linksById) && (isUplink(segment, linksById) || isIpv6Uplink(segment)));
  const connected = uplinks.length > 0;
  if (connected && notice === null) return null;

  const names = (list: typeof segments) => list.map((segment) => segment.name).join(', ');
  const segmentNames = (ids: string[]) => names(segments.filter((segment) => ids.includes(segment.id)));
  const dhcpOn = segmentNames([...dhcp, ...dhcp6].map((entry) => entry.segment));
  const dnsOn = segmentNames(dns?.segments ?? []);
  const allowRules = rules.filter((rule) => rule.enabled && rule.action === 'accept').length;

  return (
    <Paper component="section" withBorder p="md" aria-labelledby="getting-started">
      <Group justify="space-between" align="flex-start" wrap="nowrap" mb="sm">
        <Title order={3} size="h5" id="getting-started">{t('dashboard.gettingStarted.title')}</Title>
        <Button size="compact-xs" variant="default" aria-label={t('dashboard.gettingStarted.dismissLabel')} onClick={onDismiss}>{t('dashboard.gettingStarted.dismiss')}</Button>
      </Group>
      <ul className="plain-list">
        {notice?.kind === 'awaiting' && (
          <Item title={t('dashboard.gettingStarted.confirm.title')} status={<Badge color="orange">{t('dashboard.gettingStarted.status.waiting')}</Badge>} links={[['/changes', t('dashboard.gettingStarted.confirm.link')]]}>
            {canConfirm ? t('dashboard.gettingStarted.confirm.text') : t('dashboard.gettingStarted.confirm.ask')}
          </Item>
        )}
        <Item title={t('dashboard.gettingStarted.uplink.title')} status={<Status on={connected} yes={t('dashboard.gettingStarted.status.done')} no={t('dashboard.gettingStarted.status.notYet')} />} links={[['/network/interfaces', t('page.network.interfaces')]]}>
          {connected ? t('dashboard.gettingStarted.uplink.done', { names: names(uplinks) }) : t('dashboard.gettingStarted.uplink.todo')}
        </Item>
        <Item title={t('dashboard.gettingStarted.dhcp.title')} status={<Status on={Boolean(dhcpOn)} />} links={[['/network/dhcp', t('page.network.dhcp')]]}>
          {dhcpOn ? t('dashboard.gettingStarted.dhcp.on', { names: dhcpOn }) : t('dashboard.gettingStarted.dhcp.off')}
        </Item>
        <Item title={t('dashboard.gettingStarted.dns.title')} status={<Status on={Boolean(dnsOn)} />} links={[['/network/dns', t('page.network.dns')]]}>
          {dnsOn ? t('dashboard.gettingStarted.dns.on', { names: dnsOn }) : t('dashboard.gettingStarted.dns.off')}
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

function Status({ on, yes = t('dashboard.gettingStarted.status.on'), no = t('dashboard.gettingStarted.status.off') }: { on: boolean; yes?: string; no?: string }) {
  return <Badge color={on ? 'green' : 'gray'}>{on ? yes : no}</Badge>;
}

function Item({ title, status, links, children }: { title: string; status?: ReactNode; links: Array<[string, string]>; children: ReactNode }) {
  return (
    <li>
      <Stack gap={2}>
        <Group gap="xs"><Text fw={500}>{title}</Text>{status}</Group>
        <Text size="sm" c="dimmed">{children}</Text>
        <Group gap="sm">{links.map(([to, label]) => <Anchor key={to} component={Link} to={to} size="sm" aria-label={`${title}: ${label}`}>{label} <span aria-hidden="true">→</span></Anchor>)}</Group>
      </Stack>
    </li>
  );
}
