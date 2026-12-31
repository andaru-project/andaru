// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Anchor,
  Badge,
  Button,
  Card,
  Group,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  Title,
  useComputedColorScheme,
} from '@mantine/core';
import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import {
  type Device,
  type Link as Port,
  type NetworkState,
  type VLANFlow,
} from '../api';
import { PartNotice } from '../components/Reading';
import { anyRead, emptyText, unreadForVlans, unreadOf, unreadOfVlan, useUnread, vlanNumbersNote } from '../reading';
import { VlanHealthBadge } from '../components/Badges';
import { CardHeader } from '../components/ui';
import { devicePath, vlanFlowPath } from '../routing';
import {
  type ColorPair,
  deviceName,
  findingKey,
  findingsForPort,
  getVlanColor,
  lagGroupOf,
  withGroupVlans,
  modeShort,
} from '../vlanUtils';
import { t } from '../../i18n';

const U = modeShort('untagged');
const T = modeShort('tagged');

interface Props {
  flow: VLANFlow | null;
  state: NetworkState | null;
  devicesById: Map<string, Device>;
  vlanColors: Map<number, ColorPair>;
}

export function VlansScreen({ flow, state, devicesById, vlanColors }: Props) {
  const isDark = useComputedColorScheme('light') === 'dark';
  const navigate = useNavigate();
  const [deviceFilter, setDeviceFilter] = useState<string>('all');
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);

  const vlans = useMemo(() => flow?.vlans ?? [], [flow?.vlans]);
  const findings = useMemo(() => flow?.findings ?? [], [flow?.findings]);
  const lagGroups = useMemo(() => state?.lag_groups ?? [], [state?.lag_groups]);
  const links = useMemo(() => withGroupVlans(state?.links ?? [], lagGroups), [state?.links, lagGroups]);
  // A group is no port. It only counts when none of its ports are listed.
  const ports = useMemo(() => {
    const groups = new Set(links.map((l) => `${l.device_id}|${lagGroupOf(l, lagGroups)}`));
    return links.filter((l) => !groups.has(`${l.device_id}|${l.if_name}`));
  }, [links, lagGroups]);
  const devices = state?.devices ?? [];
  const allUnread = useUnread();
  const unread = unreadForVlans(allUnread);
  const numbersNote = vlanNumbersNote(allUnread, devices);
  const shownDevices = devices.filter((d) => deviceFilter === 'all' || d.id === deviceFilter);
  const unreadInMatrix = deviceFilter === 'all' ? unread : unreadOf(unread, [deviceFilter]);
  // Segments the API lists as a VLAN's gateway appear with that VLAN; every other one is listed here.
  const vlanGateways = new Set(vlans.flatMap((v) => v.gateways.map((g) => `${g.device_id}\u0000${g.segment_id}`)));
  const nonVlanSegments = (state?.segments ?? []).filter(
    (s) => !vlanGateways.has(`${s.device_id}\u0000${s.id}`),
  );

  // Whether the VLAN flow lists the port, or its group, as an access port that does not reach the gateway of a VLAN.
  const isStranded = useMemo(() => {
    const unreachable = new Set<string>();
    for (const v of vlans) {
      if (v.gateways.length === 0) continue;
      for (const ap of v.access_ports) {
        if (!ap.reachable) {
          unreachable.add(`${ap.device_id}|${ap.link}|${v.id}`);
        }
      }
    }
    return (l: Port, vlan: number) => [l.if_name, lagGroupOf(l, lagGroups)].some((name) => unreachable.has(`${l.device_id}|${name}|${vlan}`));
  }, [vlans, lagGroups]);

  const matrixPorts = useMemo(() => {
    return links
      .filter((l) => {
        if (deviceFilter !== 'all' && l.device_id !== deviceFilter) return false;
        const portFindings = findingsForPort(findings, l.device_id, l.if_name, lagGroupOf(l, lagGroups));
        const hasStrandedAccess = l.pvid != null && isStranded(l, l.pvid);
        if (anomaliesOnly) {
          return portFindings.length > 0 || hasStrandedAccess;
        }
        return l.pvid != null || l.tagged_vlans.length > 0 || portFindings.length > 0;
      })
      .sort((a, b) => {
        const devCmp = deviceName(devicesById, a.device_id).localeCompare(deviceName(devicesById, b.device_id));
        if (devCmp !== 0) return devCmp;
        return a.index - b.index;
      });
  }, [links, lagGroups, deviceFilter, anomaliesOnly, findings, isStranded, devicesById]);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2} size="h3">{t('nav.network.vlans')}</Title>
          <Text size="sm" c="dimmed">
            {t('netplane.vlans.description')}
          </Text>
        </div>
        <Button size="xs" component={Link} to={vlanFlowPath()}>
          {t('netplane.vlans.openFlow')}
        </Button>
      </Group>

      {/* Configured VLANs Table */}
      <Card withBorder radius="md" p={0}>
        <CardHeader>
          <div>
            <Title order={4} size="h5">{t('netplane.vlans.configured.title', { count: vlans.length || (unread.length > 0 && !anyRead(unread, devices) ? '—' : 0) })}</Title>
            {vlans.length > 0 && numbersNote && <Text size="xs" c="dimmed">{numbersNote}</Text>}
          </div>
          <Text size="xs" c="dimmed">{t('netplane.vlans.configured.hint')}</Text>
        </CardHeader>
        <PartNotice parts={['flow']} />
        <Table.ScrollContainer minWidth={0} type="native">
          <Table highlightOnHover className="np-data-table">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t('netplane.vlans.column.vlan')}</Table.Th>
                <Table.Th>{t('netplane.vlans.column.zone')}</Table.Th>
                <Table.Th>{t('netplane.vlans.column.gateway')}</Table.Th>
                <Table.Th>{t('netplane.vlans.column.devices')}</Table.Th>
                <Table.Th>{t('netplane.vlans.column.ports')}</Table.Th>
                <Table.Th>{t('netplane.vlans.column.ssids')}</Table.Th>
                <Table.Th>{t('netplane.vlans.column.clients')}</Table.Th>
                <Table.Th>{t('netplane.vlans.column.health')}</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {vlans.map((v) => {
                const uCount = ports.filter((l) => l.pvid === v.id).length;
                const tCount = ports.filter((l) => l.tagged_vlans.includes(v.id)).length;
                const zones = Array.from(
                  new Set(v.gateways.map((g) => g.zone_name || g.zone_id).filter((x): x is string => Boolean(x))),
                );
                const addrs = v.gateways.flatMap((g) =>
                  g.addresses.map((a) => `${a.address}/${a.prefix_length}`),
                );
                const ssidNames = Array.from(new Set(v.ssids.map((s) => s.name)));
                const isMgmt = v.gateways.some((g) => g.is_management);

                return (
                  <Table.Tr
                    key={v.id}
                    style={{ cursor: 'pointer' }}
                    onClick={() => void navigate(vlanFlowPath({ mode: 'single', vlanId: v.id }))}
                  >
                    <Table.Td>
                      <Group gap={8} wrap="nowrap">
                        <span
                          className="np-vlan-swatch"
                          style={{ width: 11, height: 11, background: getVlanColor(v.id, vlanColors, isDark) }}
                        />
                        <div>
                          <Group gap={6} wrap="nowrap">
                            <Text size="sm" fw={700} ff="monospace">{v.id}</Text>
                            {v.name && <Text size="sm" fw={600}>{v.name}</Text>}
                            {isMgmt && <Badge size="xs" variant="light" color="blue">{t('netplane.vlans.management')}</Badge>}
                          </Group>
                          {v.gateways.length > 0 && (
                            <Text size="xs" c="dimmed" ff="monospace">
                              {v.gateways.map((g) => g.segment_name).join(', ')}
                            </Text>
                          )}
                        </div>
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      {zones.length > 0 ? (
                        <Group gap={4} wrap="wrap">
                          {zones.map((z) => (
                            <Badge key={z} size="xs" variant="outline" color="gray" ff="monospace">{z}</Badge>
                          ))}
                        </Group>
                      ) : (
                        <Text size="xs" c="dimmed">{v.gateways.length === 0 && unreadOfVlan(unread, v).length === 0 ? t('netplane.vlanFlow.l2Only') : '—'}</Text>
                      )}
                    </Table.Td>
                    <Table.Td ff="monospace" fz="xs">
                      {addrs.length > 0 ? (
                        <Stack gap={2}>
                          {addrs.slice(0, 3).map((a) => <span key={a}>{a}</span>)}
                        </Stack>
                      ) : (
                        <Text size="xs" c="dimmed">—</Text>
                      )}
                    </Table.Td>
                    <Table.Td ff="monospace" fz="xs">
                      {v.gateways.length > 0 ? `${v.reached.length}/${v.devices.length}` : v.devices.length}
                    </Table.Td>
                    <Table.Td ff="monospace" fz="xs">{state ? <>{uCount} {U} · {tCount} {T}</> : '—'}</Table.Td>
                    <Table.Td>
                      {ssidNames.length > 0 ? (
                        <Group gap={4} wrap="wrap">
                          {ssidNames.map((s) => (
                            <Badge key={s} size="xs" variant="outline" color="gray">{s}</Badge>
                          ))}
                        </Group>
                      ) : (
                        <Text size="xs" c="dimmed">—</Text>
                      )}
                    </Table.Td>
                    <Table.Td ff="monospace" fz="xs">{v.clients}</Table.Td>
                    <Table.Td><VlanHealthBadge vlan={v} findings={findings} /></Table.Td>
                    <Table.Td>
                      <Button
                        size="compact-xs"
                        variant="default"
                        component={Link}
                        to={vlanFlowPath({ mode: 'single', vlanId: v.id })}
                        onClick={(e) => e.stopPropagation()}
                      >
                        {t('netplane.vlans.traceFlow')}
                      </Button>
                    </Table.Td>
                  </Table.Tr>
                );
              })}
              {vlans.length === 0 && (
                <Table.Tr>
                  <Table.Td colSpan={9}>
                    <Text size="sm" c="dimmed">{emptyText(unread, devices, t('netplane.vlans.configured.none'))}</Text>
                  </Table.Td>
                </Table.Tr>
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      </Card>

      {/* Cross-Device Port Tagging Matrix */}
      <Card withBorder radius="md" p={0}>
        <CardHeader gap="sm">
          <div>
            <Title order={4} size="h5">{t('netplane.vlans.matrix.title')}</Title>
            <Text size="xs" c="dimmed">
              {t('netplane.vlans.matrix.hintUntagged')} (<span className="np-mono">{U}</span>) {t('netplane.vlans.matrix.hintTagged')} (<span className="np-mono">{T}</span>) {t('netplane.vlans.matrix.hintRest')}
            </Text>
          </div>
          <Group gap="sm" wrap="wrap">
            <Select
              size="xs"
              w={190}
              aria-label={t('netplane.vlans.matrix.filter')}
              value={deviceFilter}
              onChange={(v) => setDeviceFilter(v ?? 'all')}
              data={[
                { value: 'all', label: t('netplane.vlans.matrix.allDevices') },
                ...devices.map((d) => ({ value: d.id, label: d.name })),
              ]}
            />
            <Switch
              size="xs"
              label={t('netplane.vlans.matrix.anomaliesOnly')}
              checked={anomaliesOnly}
              onChange={(e) => setAnomaliesOnly(e.currentTarget.checked)}
            />
          </Group>
        </CardHeader>

        <PartNotice parts={['state']} />
        {state && <Table.ScrollContainer minWidth={0} type="native">
          <Table highlightOnHover className="np-data-table">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t('netplane.vlans.matrix.devicePort')}</Table.Th>
                <Table.Th>{t('netplane.vlans.matrix.labelState')}</Table.Th>
                {vlans.map((v) => (
                  <Table.Th key={v.id} ta="center">
                    <Group gap={4} justify="center" wrap="nowrap">
                      <span
                        className="np-vlan-swatch"
                        style={{ background: getVlanColor(v.id, vlanColors, isDark) }}
                      />
                      <span className="np-mono">{v.id}</span>
                    </Group>
                    {v.name && (
                      <Text size="10px" c="dimmed" fw={500} tt="none" lineClamp={1}>
                        {v.name}
                      </Text>
                    )}
                  </Table.Th>
                ))}
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {matrixPorts.map((l) => {
                const devName = deviceName(devicesById, l.device_id);
                const lagGroup = lagGroupOf(l, lagGroups);
                const portAnoms = findingsForPort(findings, l.device_id, l.if_name, lagGroup);

                return (
                  <Table.Tr key={`${l.device_id}|${l.if_name}`}>
                    <Table.Td style={{ whiteSpace: 'nowrap' }}>
                      <Anchor
                        component={Link}
                        to={devicePath(l.device_id, l.if_name)}
                        fw={600}
                        size="sm"
                      >
                        {devName}
                      </Anchor>
                      <Text span ff="monospace" size="sm">:{l.if_name}</Text>
                      {lagGroup && (
                        <Badge size="xs" variant="light" color="blue" ff="monospace" ml={6}>
                          {lagGroup}
                        </Badge>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">{l.label || l.oper_state}</Text>
                    </Table.Td>
                    {vlans.map((v) => {
                      const isU = l.pvid === v.id;
                      const isT = l.tagged_vlans.includes(v.id);
                      const leakHere = portAnoms.find((f) => f.kind === 'leak' && f.vlans.includes(v.id));
                      const deadHere = portAnoms.find((f) => f.kind === 'dead_end' && f.vlans.includes(v.id));
                      const misHere = portAnoms.find((f) => f.kind === 'tag_mismatch' && f.vlans.includes(v.id));
                      const isStrandedAccess = isU && isStranded(l, v.id);

                      let cell: { cls: string; label: string; title?: string; to?: string } | null = null;
                      if (leakHere) {
                        cell = {
                          cls: 'anom-leak',
                          label: `⚠ ${isU ? U : isT ? T : modeShort('unknown')}`,
                          title: leakHere.message,
                          to: vlanFlowPath({ mode: 'single', vlanId: v.id, findingKey: findingKey(leakHere) }),
                        };
                      } else if (deadHere) {
                        cell = {
                          cls: 'anom-dead',
                          label: `${isT ? T : isU ? U : modeShort('none')} ⊘`,
                          title: deadHere.message,
                          to: vlanFlowPath({ mode: 'single', vlanId: v.id, findingKey: findingKey(deadHere) }),
                        };
                      } else if (misHere) {
                        cell = {
                          cls: 'anom-dead',
                          label: `⇄ ${isT ? T : U}`,
                          title: misHere.message,
                          to: vlanFlowPath({ mode: 'single', vlanId: v.id, findingKey: findingKey(misHere) }),
                        };
                      } else if (isStrandedAccess) {
                        cell = {
                          cls: 'anom-dead',
                          label: `${U} ⊘`,
                          title: t('netplane.vlans.matrix.stranded', { vlan: v.id }),
                          to: vlanFlowPath({ mode: 'single', vlanId: v.id }),
                        };
                      } else if (isT) {
                        cell = { cls: 't', label: T };
                      } else if (isU) {
                        cell = { cls: 'u', label: U };
                      }

                      return (
                        <Table.Td key={v.id} ta="center">
                          {!cell ? (
                            <Text span c="dimmed" size="xs">·</Text>
                          ) : cell.to ? (
                            <button
                              type="button"
                              className={`np-tag-chip ${cell.cls}`}
                              title={cell.title}
                              onClick={() => void navigate(cell.to!)}
                            >
                              {cell.label}
                            </button>
                          ) : (
                            <span className={`np-tag-chip ${cell.cls}`}>{cell.label}</span>
                          )}
                        </Table.Td>
                      );
                    })}
                  </Table.Tr>
                );
              })}
              {matrixPorts.length === 0 && (
                <Table.Tr>
                  <Table.Td colSpan={Math.max(2, vlans.length + 2)}>
                    <Text size="sm" c="dimmed">
                      {anomaliesOnly && (unreadInMatrix.length === 0 || anyRead(unreadInMatrix, shownDevices))
                        ? t(unreadInMatrix.length > 0 ? 'netplane.reading.noProblems' : 'netplane.vlans.matrix.noAnomalies')
                        : emptyText(unreadInMatrix, shownDevices, t('netplane.vlans.matrix.noPorts'))}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>}
      </Card>

      {/* Non-VLAN L3 Segments (e.g. WAN, PPPoE, WireGuard, untagged routed links) */}
      {nonVlanSegments.length > 0 && (
        <Card withBorder radius="md" p={0}>
          <CardHeader>
            <Title order={4} size="h5">{t('netplane.vlans.segments.title', { count: nonVlanSegments.length })}</Title>
          </CardHeader>
          <Table.ScrollContainer minWidth={0} type="native">
            <Table highlightOnHover className="np-data-table">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('netplane.vlans.segments.device')}</Table.Th>
                  <Table.Th>{t('netplane.vlans.segments.segment')}</Table.Th>
                  <Table.Th>{t('netplane.vlans.column.vlan')}</Table.Th>
                  <Table.Th>{t('netplane.vlans.segments.kind')}</Table.Th>
                  <Table.Th>{t('netplane.vlans.segments.parent')}</Table.Th>
                  <Table.Th>{t('netplane.vlans.segments.addresses')}</Table.Th>
                  <Table.Th>{t('netplane.vlans.segments.state')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {nonVlanSegments.map((s) => (
                  <Table.Tr key={`${s.device_id}:${s.id}`}>
                    <Table.Td>
                      <Anchor component={Link} to={devicePath(s.device_id)} size="sm" fw={600}>
                        {deviceName(devicesById, s.device_id)}
                      </Anchor>
                    </Table.Td>
                    <Table.Td ff="monospace" fw={600} fz="xs">{s.name}</Table.Td>
                    <Table.Td ff="monospace" fz="xs">{s.vlan_id ?? '—'}</Table.Td>
                    <Table.Td><Badge size="xs" variant="light" color="gray">{s.kind}</Badge></Table.Td>
                    <Table.Td ff="monospace" fz="xs">{s.parent_link || '—'}</Table.Td>
                    <Table.Td ff="monospace" fz="xs">
                      {s.addresses.map((a) => `${a.address}/${a.prefix_length}`).join(', ') || '—'}
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" variant="light" color={s.oper_state === 'up' ? 'green' : 'gray'}>
                        {s.oper_state}
                      </Badge>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Card>
      )}
    </Stack>
  );
}
