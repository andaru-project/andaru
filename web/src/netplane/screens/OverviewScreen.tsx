// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Anchor,
  Badge,
  Button,
  Card,
  Group,
  Progress,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core';
import { Link, useNavigate } from 'react-router';
import {
  type Device,
  type NetplaneEvent,
  type NetworkState,
  type TopologyGraph,
  type VLANFlow,
} from '../api';
import { engineText, locale, t } from '../../i18n';
import { DriverBadge, FindingBadge } from '../components/Badges';
import { AlertRow, CardHeader, FindingCounts } from '../components/ui';
import { PartNotice, ReadingBadge, ReadingMark } from '../components/Reading';
import { anyRead, deviceNames, emptyText, numberNote, readingOf, readingText, unreadForClients, unreadForDevices, unreadForLinks, unreadForVlans, unreadOf, unreadWhole, useUnread } from '../reading';
import { devicePath, netplanePath, vlanFlowPath } from '../routing';
import { formatTime, formatTimestamp, useTimeZone } from '../../timezone';
import {
  describeFinding,
  findingKey,
  findingsForDevice,
  getSfpAlerts,
  portLabel,
  isUnverified,
} from '../vlanUtils';

const number = new Intl.NumberFormat(locale);

interface Props {
  state: NetworkState | null;
  topology: TopologyGraph | null;
  flow: VLANFlow | null;
  events: NetplaneEvent[];
  sseConnected: boolean;
  devicesById: Map<string, Device>;
}

export function OverviewScreen({
  state,
  topology,
  flow,
  events,
  sseConnected,
  devicesById,
}: Props) {
  const navigate = useNavigate();
  const timeZone = useTimeZone();

  const devices = state?.devices ?? [];
  const links = state?.links ?? [];
  const clients = state?.clients ?? [];
  const gateways = state?.gateways ?? [];
  const firewalls = state?.firewalls ?? [];
  const findings = flow?.findings ?? [];
  // No report yet, or one over no devices as none was read so far: VLAN health is unknown, not clean.
  const flowLoaded = flow != null && devices.length > 0;
  const unverified = flowLoaded && flow.vlans.some(isUnverified);

  const unread = useUnread();
  // These have no device in the state to show as offline.
  const neverRead = unreadWhole(unread).filter((u) => u.failed && u.deviceIds.length === 0);
  const reading = readingOf(unread.filter((u) => u.part !== 'topology'));
  const vlanReading = readingOf(unreadForVlans(unread));
  const devicesNote = numberNote(unreadForDevices(unread), devices);
  const clientsNote = numberNote(unreadForClients(unread), devices);
  const vlansNote = numberNote(unreadForVlans(unread), devices);
  const linksNote = numberNote(unreadForLinks(unread), devices);
  const some = anyRead(unread, devices);

  const onlineDevices = devices.filter((d) => d.online).length;
  const offlineDevices = devices.filter((d) => !d.online);
  const offlineCount = offlineDevices.length + neverRead.length;
  const deviceCount = devices.length + neverRead.length;
  const drivers = Array.from(new Set(devices.map((d) => d.driver)));

  const onlineClients = clients.filter((c) => c.online);
  const wiredClients = onlineClients.filter((c) => c.connection_type === 'wired').length;
  const wifiClients = onlineClients.filter((c) => c.connection_type === 'wireless').length;

  const leakCount = findings.filter((f) => f.kind === 'leak').length;

  const sfpAlerts = getSfpAlerts(links);
  const totalAttention = offlineCount + findings.length + sfpAlerts.length;

  // WAN & PoE KPI: only render fields the API actually returned.
  const primaryGw = gateways.find((g) => g.is_default) ?? gateways[0] ?? null;
  const poeDevices = devices.filter((d) => d.poe_budget != null);
  const poeTotalBudget = poeDevices.reduce((s, d) => s + (d.poe_budget?.total_watts ?? 0), 0);
  const poeUsedBudget = poeDevices.reduce((s, d) => s + (d.poe_budget?.used_watts ?? 0), 0);
  const poeLinks = links.filter((l) => l.poe?.supported && l.poe.enabled && l.poe.watts != null);
  const poeLinksWatts = poeLinks.reduce((s, l) => s + (l.poe?.watts ?? 0), 0);
  const hasPoeData = poeDevices.length > 0 || poeLinks.length > 0;
  // The KPI shows budget usage when any device reports a budget, else the port draw sum.
  const poeCoverage = poeTotalBudget > 0 ? poeDevices.length : new Set(poeLinks.map((l) => l.device_id)).size;
  const poeCoverageText = t('netplane.overview.poe.coverage', { count: poeCoverage });
  const hasWanOrPoe = primaryGw != null || hasPoeData;

  // The oldest reading shown. The reports are made at each request, also from data of long ago.
  const updatedAt = devices.filter((d) => d.online).map((d) => d.last_seen).sort((a, b) => Date.parse(a) - Date.parse(b))[0];

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2} size="h3">{t('netplane.overview.title')}</Title>
          <Text size="sm" c="dimmed">
            {devices.length > 0 ? t('netplane.overview.subtitle.devices', { count: devices.length }) : emptyText(unreadForDevices(unread), devices, t('netplane.overview.subtitle.devices', { count: 0 }))}
            {drivers.length > 0 ? ` ${t('netplane.overview.subtitle.drivers', { count: drivers.length })}` : ''}
            {updatedAt ? ` · ${t('netplane.overview.subtitle.updated', { time: formatTimestamp(updatedAt, timeZone) })}` : ''}
          </Text>
        </div>
        <Group gap="xs">
          <Button size="xs" variant="default" component={Link} to={netplanePath('/topology')}>
            {t('netplane.overview.openTopology')}
          </Button>
          <Button size="xs" component={Link} to={vlanFlowPath()}>
            {t('netplane.overview.inspectVlanFlow')}{findings.length > 0 ? ` (${findings.length})` : ''}
          </Button>
        </Group>
      </Group>

      {/* Compact 4-KPI Strip */}
      <div className="np-grid-4-md">
        <button type="button" className="np-kpi-btn" onClick={() => void navigate(netplanePath('/devices'))}>
          <Text size="xs" fw={600} c="dimmed" tt="uppercase">{t('netplane.overview.kpi.devicesOnline')}</Text>
          <Text size="xl" fw={700} ff="monospace">{deviceCount === 0 && devicesNote ? '—' : `${onlineDevices} / ${deviceCount}`}</Text>
          <Group gap={6} wrap="wrap">
            {deviceCount > 0 && (offlineCount > 0 || unreadForDevices(unread).length === 0) && (
              <Badge size="xs" variant="dot" color={offlineCount === 0 ? 'green' : 'red'}>
                {offlineCount === 0 ? t('netplane.overview.kpi.allOnline') : t('netplane.overview.kpi.offline', { count: offlineCount })}
              </Badge>
            )}
            {devicesNote && (some || offlineCount === 0) && <Text size="xs" c="dimmed">{devicesNote}</Text>}
            {drivers.length > 0 && (
              <Text size="xs" c="dimmed">{t('netplane.overview.kpi.drivers', { count: drivers.length })}</Text>
            )}
          </Group>
        </button>

        <button type="button" className="np-kpi-btn" onClick={() => void navigate(vlanFlowPath())}>
          <Text size="xs" fw={600} c="dimmed" tt="uppercase">{t('netplane.overview.kpi.vlanHealth')}</Text>
          <Text
            size="xl"
            fw={700}
            c={leakCount > 0 ? 'red' : findings.length > 0 ? 'orange' : vlanReading === 'failed' ? undefined : vlanReading === 'reading' || !flowLoaded || unverified ? 'dimmed' : 'green'}
          >
            {findings.length > 0
              ? t('netplane.overview.kpi.issues', { count: findings.length })
              : vlanReading !== 'read'
                ? <><Text span inherit c={vlanReading === 'failed' ? 'orange' : undefined}><ReadingMark reading={vlanReading} /></Text> {readingText(vlanReading)}</>
                : t(unverified ? 'netplane.vlanFlow.inspector.unverified' : flowLoaded ? 'netplane.overview.kpi.clean' : 'netplane.overview.kpi.unavailable')}
          </Text>
          <FindingCounts
            findings={findings}
            gap={4}
            empty={flow && (flowLoaded ? some : vlanReading === 'read') &&
              <div>
                <Text size="xs" c="dimmed">
                  {flowLoaded ? t('netplane.overview.kpi.vlansTraced', { count: flow.vlans.length }) : t('netplane.overview.kpi.noFlowReport')}
                </Text>
                {vlansNote && <Text size="xs" c="dimmed">{vlansNote}</Text>}
              </div>
            }
          />
        </button>

        <button type="button" className="np-kpi-btn" onClick={() => void navigate(netplanePath('/clients'))}>
          <Text size="xs" fw={600} c="dimmed" tt="uppercase">{t('netplane.overview.kpi.activeClients')}</Text>
          <Text size="xl" fw={700} ff="monospace">{some || !clientsNote ? onlineClients.length : '—'}</Text>
          {(some || !clientsNote) && (
            <Text size="xs" c="dimmed">
              {t('netplane.overview.kpi.wiredWireless', { wired: wiredClients, wireless: wifiClients })}
            </Text>
          )}
          {clientsNote && <Text size="xs" c="dimmed">{clientsNote}</Text>}
        </button>

        {hasWanOrPoe ? (
          <button
            type="button"
            className="np-kpi-btn"
            onClick={() =>
              void navigate(
                primaryGw
                  ? devicePath(primaryGw.device_id)
                  : poeDevices[0]
                    ? devicePath(poeDevices[0].id)
                    : netplanePath('/devices'),
              )
            }
          >
            <Text size="xs" fw={600} c="dimmed" tt="uppercase">
              {primaryGw && hasPoeData ? t('netplane.overview.kpi.wanPoe') : primaryGw ? t('netplane.overview.kpi.wanGateway') : t('netplane.overview.kpi.poeDraw')}
            </Text>
            <Text size="xl" fw={700} ff="monospace">
              {primaryGw
                ? primaryGw.rtt_ms != null
                  ? t('netplane.overview.unit.ms', { value: primaryGw.rtt_ms.toFixed(1) })
                  : primaryGw.online
                    ? t('netplane.overview.online')
                    : t('netplane.overview.offline')
                : poeTotalBudget > 0
                  ? t('netplane.overview.unit.budget', { used: poeUsedBudget.toFixed(1), total: poeTotalBudget.toFixed(0) })
                  : t('netplane.overview.unit.watts', { value: poeLinksWatts.toFixed(1) })}
            </Text>
            <Group gap={6} wrap="wrap">
              {!primaryGw && <Text size="xs" c="dimmed">{poeCoverageText}</Text>}
              {primaryGw && (
                <Badge size="xs" variant="light" color={primaryGw.online ? 'green' : 'red'}>
                  {primaryGw.loss_pct != null ? t('netplane.overview.kpi.loss', { percent: primaryGw.loss_pct.toFixed(1) }) : primaryGw.name}
                </Badge>
              )}
              {primaryGw && hasPoeData && (
                <Text size="xs" c="dimmed" ff="monospace">
                  {t('netplane.overview.poe.label')} {poeTotalBudget > 0 ? t('netplane.overview.unit.budgetCompact', { used: poeUsedBudget.toFixed(1), total: poeTotalBudget.toFixed(0) }) : t('netplane.overview.unit.wattsCompact', { value: poeLinksWatts.toFixed(1) })}{' '}
                  {poeCoverageText}
                </Text>
              )}
            </Group>
          </button>
        ) : (
          <button type="button" className="np-kpi-btn" onClick={() => void navigate(netplanePath('/topology'))}>
            <Text size="xs" fw={600} c="dimmed" tt="uppercase">{t('netplane.overview.kpi.topologyLinks')}</Text>
            <Text size="xl" fw={700} ff="monospace">{topology && (some || !linksNote) ? topology.edges.length : '—'}</Text>
            {topology && (some || !linksNote) && (
              <Text size="xs" c="dimmed">
                {t('netplane.overview.kpi.nodesMapped', { count: topology.nodes.filter((n) => n.kind === 'device').length })}
              </Text>
            )}
            {linksNote && <Text size="xs" c="dimmed">{linksNote}</Text>}
          </button>
        )}
      </div>

      {!hasWanOrPoe && <PartNotice parts={['topology']} />}

      {/* Attention Required */}
      <Card withBorder radius="md" p={0}>
        <CardHeader>
          <Group gap="xs">
            <Title order={4} size="h5">{t('netplane.overview.attention.title')}</Title>
            {totalAttention === 0 && reading !== 'read' ? <ReadingBadge reading={reading} size="sm" /> : (
              <Badge
                size="sm"
                variant="light"
                color={
                  totalAttention > 0
                    ? leakCount > 0 || offlineCount > 0 ? 'red' : 'yellow'
                    : flowLoaded ? 'green' : 'gray'
                }
              >
                {totalAttention > 0
                  ? t('netplane.overview.attention.findings', { count: totalAttention })
                  : t(flowLoaded ? 'netplane.overview.attention.allClear' : 'netplane.overview.attention.pending')}
              </Badge>
            )}
          </Group>
          <Text size="xs" c="dimmed">{t('netplane.overview.attention.source')}</Text>
        </CardHeader>

        <PartNotice parts={['flow']} />
        <div>
          {offlineDevices.map((d) => (
            <AlertRow
              key={`offline-${d.id}`}
              severity="crit"
              badge={<Badge size="xs" variant="light" color="red">{t('netplane.overview.attention.critOffline')}</Badge>}
              title={<Text size="sm" fw={600}>{t('netplane.overview.attention.unreachable', { device: d.name })}</Text>}
              subtitle={`${d.driver}${d.mgmt_ip ? ` · ${d.mgmt_ip}` : ''} · ${t('netplane.overview.attention.lastSeen', { time: formatTimestamp(d.last_seen, timeZone) })}`}
              subtitleMono
              action={
                <Button size="compact-xs" variant="default" component={Link} to={devicePath(d.id)}>
                  {t('netplane.overview.attention.inspectDevice')}
                </Button>
              }
            />
          ))}

          {neverRead.map(({ id, driver, error, ...device }) => (
            <AlertRow
              key={`unread-${id}`}
              severity="crit"
              badge={<Badge size="xs" variant="light" color="red">{t('netplane.overview.attention.critOffline')}</Badge>}
              title={<Text size="sm" fw={600}>{t('netplane.overview.attention.unreachable', { device: deviceNames([{ id, ...device }]) })}</Text>}
              subtitle={[driver, error && engineText(error)].filter(Boolean).join(' · ')}
            />
          ))}

          {findings.map((f) => {
            const desc = flow ? describeFinding(f, flow, state, devicesById) : null;
            return (
              <AlertRow
                key={findingKey(f)}
                severity={f.severity}
                badge={<FindingBadge finding={f} />}
                title={<Text size="sm" fw={600}>{desc?.title ?? f.message}</Text>}
                subtitle={f.message}
                action={
                  <Button
                    size="compact-xs"
                    variant="default"
                    component={Link}
                    to={vlanFlowPath({ mode: 'single', vlanId: f.vlans[0], findingKey: findingKey(f) })}
                  >
                    {t('netplane.overview.attention.inspectVlanFlow')}
                  </Button>
                }
              />
            );
          })}

          {sfpAlerts.map((l) => {
            const sev = l.sfp?.alert_state === 'crit' ? 'crit' : 'warn';
            return (
              <AlertRow
                key={`sfp-${l.device_id}-${l.if_name}`}
                severity={sev}
                badge={
                  <Badge size="xs" variant="light" color={sev === 'crit' ? 'red' : 'yellow'}>
                    {t('netplane.overview.attention.sfpBadge', { severity: sev.toUpperCase() })}
                  </Badge>
                }
                title={
                  <Text size="sm" fw={600}>
                    {t('netplane.overview.attention.optical', { state: l.sfp?.alert_state ?? '', port: portLabel(devicesById, l.device_id, l.if_name) })}
                  </Text>
                }
                subtitle={[
                  l.sfp?.rx_power_dbm != null ? `RX ${l.sfp.rx_power_dbm.toFixed(2)} dBm` : '',
                  l.sfp?.vendor ? `${l.sfp.vendor} ${l.sfp.part_number ?? ''}`.trim() : '',
                  l.counters ? t('netplane.overview.attention.rxErrors', { count: l.counters.rx_errors }) : '',
                ].filter(Boolean).join(' · ')}
                subtitleMono
                action={
                  <Button
                    size="compact-xs"
                    variant="default"
                    component={Link}
                    to={devicePath(l.device_id, l.if_name)}
                  >
                    {t('netplane.overview.attention.inspectPort')}
                  </Button>
                }
              />
            );
          })}

          {totalAttention === 0 && (
            <AlertRow>
              <Text size="sm" c="dimmed">
                {reading !== 'read' && !some
                  ? emptyText(unread, devices, t('netplane.reading.noProblems'))
                  : t(reading !== 'read' ? 'netplane.reading.noProblems' : flowLoaded ? 'netplane.overview.attention.none' : 'netplane.overview.attention.noneWithoutFlow')}
              </Text>
            </AlertRow>
          )}
        </div>
      </Card>

      {/* Two-Column Operational Summary */}
      <div className="np-grid-2-asym">
        <Card withBorder radius="md" p={0}>
          <CardHeader>
            <Title order={4} size="h5">{t('netplane.overview.devices.title')}</Title>
            <Button size="compact-xs" variant="subtle" component={Link} to={netplanePath('/devices')}>
              {t('netplane.overview.devices.viewAll')}
            </Button>
          </CardHeader>
          <PartNotice parts={['state']} />
          {state && <Table.ScrollContainer minWidth={0} type="native">
            <Table highlightOnHover className="np-data-table">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('netplane.overview.devices.device')}</Table.Th>
                  <Table.Th>{t('netplane.overview.devices.driver')}</Table.Th>
                  <Table.Th>{t('netplane.overview.devices.role')}</Table.Th>
                  <Table.Th>{t('netplane.overview.devices.mgmtIp')}</Table.Th>
                  <Table.Th>{t('netplane.overview.devices.ports')}</Table.Th>
                  <Table.Th>{t('netplane.overview.devices.health')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {devices.map((dev) => {
                  const devLinks = links.filter((l) => l.device_id === dev.id);
                  const up = devLinks.filter((l) => l.link_up).length;
                  const devFindings = findingsForDevice(findings, dev.id);
                  const devReading = readingOf([...unreadOf(unreadForVlans(unread), [dev.id]), ...unread.filter((u) => u.deviceIds.includes(dev.id))]);
                  const hasLeak = devFindings.some((f) => f.kind === 'leak');
                  const hasWarn = devFindings.some((f) => f.kind !== 'leak') || getSfpAlerts(devLinks).length > 0;

                  return (
                    <Table.Tr
                      key={dev.id}
                      style={{ cursor: 'pointer' }}
                      onClick={() => void navigate(devicePath(dev.id))}
                    >
                      <Table.Td fw={600}>
                        <Anchor component={Link} to={devicePath(dev.id)} inherit c="inherit" onClick={(e) => e.stopPropagation()}>
                          {dev.name}
                        </Anchor>
                      </Table.Td>
                      <Table.Td><DriverBadge driver={dev.driver} /></Table.Td>
                      <Table.Td><Text size="xs" c="dimmed">{dev.role}</Text></Table.Td>
                      <Table.Td ff="monospace" fz="xs">{dev.mgmt_ip || '—'}</Table.Td>
                      <Table.Td ff="monospace" fz="xs">
                        {devLinks.length > 0 ? `${up}/${devLinks.length}` : '—'}
                      </Table.Td>
                      <Table.Td>
                        {!dev.online ? (
                          <Badge size="xs" color="red">{t('netplane.overview.offline')}</Badge>
                        ) : hasLeak ? (
                          <Badge size="xs" variant="light" color="red">{t('netplane.overview.devices.leak')}</Badge>
                        ) : hasWarn ? (
                          <Badge size="xs" variant="light" color="yellow">{t('netplane.overview.devices.warn')}</Badge>
                        ) : devReading !== 'read' ? (
                          <ReadingBadge reading={devReading} />
                        ) : (
                          <Badge size="xs" variant="light" color="green">{t('netplane.overview.devices.healthy')}</Badge>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
                {devices.length === 0 && (
                  <Table.Tr>
                    <Table.Td colSpan={6}>
                      <Text size="sm" c="dimmed">{emptyText(unreadForDevices(unread), devices, t('netplane.overview.devices.none'))}</Text>
                    </Table.Td>
                  </Table.Tr>
                )}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>}
        </Card>

        <Stack gap="md">
          {(gateways.length > 0 || firewalls.length > 0) && (
            <Card withBorder radius="md" p={0}>
              <CardHeader>
                <Title order={4} size="h5">{t('netplane.overview.gateways.title')}</Title>
                {firewalls[0] && (
                  <Badge size="xs" variant="light" color="teal">
                    {firewalls[0].engine}{firewalls[0].saved_version ? ` · ${t('netplane.overview.gateways.version', { version: firewalls[0].saved_version })}` : ''}
                  </Badge>
                )}
              </CardHeader>
              <Stack gap="sm" p="md">
                {gateways.map((g) => (
                  <Group key={`${g.device_id}-${g.name}`} justify="space-between" wrap="wrap" gap="xs">
                    <div>
                      <Text size="sm" fw={600}>
                        {g.name}
                        {g.family && <Text span size="xs" c="dimmed" ff="monospace"> ({g.family})</Text>}
                      </Text>
                      <Text size="xs" c="dimmed" ff="monospace">
                        {g.gateway_ip}{g.monitor_ip ? ` · ${t('netplane.overview.gateways.monitor', { ip: g.monitor_ip })}` : ''}
                      </Text>
                    </div>
                    <Badge size="xs" variant="light" color={g.online ? 'green' : 'red'} ff="monospace">
                      {g.online
                        ? g.rtt_ms != null
                          ? `${t('netplane.overview.unit.ms', { value: g.rtt_ms.toFixed(1) })}${g.loss_pct != null ? ` · ${g.loss_pct.toFixed(1)}%` : ''}`
                          : t('netplane.overview.gateways.online')
                        : t('netplane.overview.gateways.offline')}
                    </Badge>
                  </Group>
                ))}

                {firewalls.map((fw) => (
                  <Stack
                    key={fw.device_id}
                    gap="xs"
                    pt={gateways.length > 0 ? 'xs' : 0}
                    style={gateways.length > 0 ? { borderTop: '1px solid var(--np-border-subtle)' } : undefined}
                  >
                    {fw.states_used != null && fw.states_max != null && fw.states_max > 0 && (
                      <div>
                        <Group justify="space-between" mb={4}>
                          <Text size="xs" c="dimmed">{t('netplane.overview.gateways.conntrack')}</Text>
                          <Text size="xs" ff="monospace">
                            {number.format(fw.states_used)} / {number.format(fw.states_max)}
                          </Text>
                        </Group>
                        <Progress
                          size="sm"
                          value={Math.max(2, Math.min(100, Math.round((fw.states_used / fw.states_max) * 100)))}
                          color="teal"
                        />
                      </div>
                    )}
                    {fw.services.length > 0 && (
                      <Group gap={6} wrap="wrap">
                        {fw.services.map((sv) => (
                          <Badge
                            key={sv.name}
                            size="xs"
                            variant="dot"
                            color={sv.state === 'running' ? 'green' : sv.state === 'degraded' ? 'yellow' : 'red'}
                          >
                            {sv.name}
                          </Badge>
                        ))}
                      </Group>
                    )}
                  </Stack>
                ))}
              </Stack>
            </Card>
          )}

          <Card withBorder radius="md" p={0}>
            <CardHeader>
              <Title order={4} size="h5">{t('netplane.overview.events.title')}</Title>
              <Group gap="xs">
                <Badge size="xs" variant="dot" color={sseConnected ? 'teal' : 'gray'}>
                  {sseConnected ? t('netplane.overview.events.streaming') : t('netplane.overview.events.connecting')}
                </Badge>
                <Button size="compact-xs" variant="subtle" component={Link} to={netplanePath('/diagnostics')}>
                  {t('netplane.overview.events.all')}
                </Button>
              </Group>
            </CardHeader>
            <div>
              {events.slice(0, 6).map((ev) => {
                const summary = ev.summary ? engineText(ev.summary).trim() : '';
                return (
                  <AlertRow
                    key={ev.id}
                    severity={ev.severity === 'crit' ? 'crit' : ev.severity === 'warn' ? 'warn' : undefined}
                    style={{ padding: '9px 14px' }}
                  >
                    <div>
                      <Group gap={6}>
                        <Badge
                          size="xs"
                          variant="light"
                          ff="monospace"
                          color={ev.severity === 'crit' ? 'red' : ev.severity === 'warn' ? 'yellow' : 'blue'}
                        >
                          {ev.type}
                        </Badge>
                        <Text size="xs" c="dimmed" ff="monospace">
                          {formatTime(ev.timestamp, timeZone)}
                        </Text>
                      </Group>
                      {summary && <Text size="xs" mt={2}>{summary}</Text>}
                    </div>
                  </AlertRow>
                );
              })}
              {events.length === 0 && (
                <AlertRow>
                  <Text size="xs" c="dimmed">{t('netplane.overview.events.waiting')}</Text>
                </AlertRow>
              )}
            </div>
          </Card>
        </Stack>
      </div>
    </Stack>
  );
}
