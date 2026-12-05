import { Anchor, Badge, Button, Group, Paper, Stack, Text, Title } from '@mantine/core';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { pendingNotice, type ChangeState } from '../changes';
import { t } from '../i18n';
import { isIpv6Uplink, isUplink } from '../trafficFlow';
import type { Snapshot } from '../types';

// What a freshly installed box still needs, read from its saved settings and its applies: nothing is kept but the
// user's dismissal. It is gone once an uplink is saved and every apply is confirmed.
export function GettingStartedCard({ snapshot, changes, onDismiss }: { snapshot: Snapshot; changes: ChangeState; onDismiss(): void }) {
  const notice = pendingNotice(changes);
  const { segments = [], links = [], dhcp = [], dns, rules = [], nat } = snapshot.value;
  const linksById = new Map(links.map((link) => [link.id, link]));
  const uplinks = segments.filter((segment) => isUplink(segment, linksById) || isIpv6Uplink(segment));
  if (uplinks.length > 0 && notice === null) return null;

  const segmentNames = (ids: string[]) => segments.filter((segment) => ids.includes(segment.id)).map((segment) => segment.name).join(', ');
  const dhcpOn = segmentNames(dhcp.map((entry) => entry.segment));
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
            {t('dashboard.gettingStarted.confirm.text')}
          </Item>
        )}
        <Item title={t('dashboard.gettingStarted.uplink.title')} status={uplinks.length > 0 ? <Badge color="green">{t('dashboard.gettingStarted.status.done')}</Badge> : <Badge color="gray">{t('dashboard.gettingStarted.status.notYet')}</Badge>} links={[['/network/interfaces', t('page.network.interfaces')]]}>
          {uplinks.length > 0 ? t('dashboard.gettingStarted.uplink.done', { names: uplinks.map((segment) => segment.name).join(', ') }) : t('dashboard.gettingStarted.uplink.todo')}
        </Item>
        <Item title={t('dashboard.gettingStarted.dhcp.title')} status={<OnOff on={Boolean(dhcpOn)} />} links={[['/network/dhcp', t('page.network.dhcp')]]}>
          {dhcpOn ? t('dashboard.gettingStarted.dhcp.on', { names: dhcpOn }) : t('dashboard.gettingStarted.dhcp.off')}
        </Item>
        <Item title={t('dashboard.gettingStarted.dns.title')} status={<OnOff on={Boolean(dnsOn)} />} links={[['/network/dns', t('page.network.dns')]]}>
          {dnsOn ? t('dashboard.gettingStarted.dns.on', { names: dnsOn }) : t('dashboard.gettingStarted.dns.off')}
        </Item>
        <Item title={t('dashboard.gettingStarted.firewall.title')} links={[['/firewall/rules', t('dashboard.firewall.more')], ['/firewall/nat', t('dashboard.gettingStarted.firewall.nat')]]}>
          {allowRules > 0 ? t('dashboard.gettingStarted.firewall.rules', { count: allowRules }) : t('dashboard.gettingStarted.firewall.noRules')}
          {' '}
          {nat?.outbound?.mode === 'automatic' ? t('dashboard.gettingStarted.firewall.natOn') : t('dashboard.gettingStarted.firewall.natOff')}
        </Item>
      </ul>
    </Paper>
  );
}

function OnOff({ on }: { on: boolean }) {
  return on ? <Badge color="green">{t('dashboard.gettingStarted.status.on')}</Badge> : <Badge color="gray">{t('dashboard.gettingStarted.status.off')}</Badge>;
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
