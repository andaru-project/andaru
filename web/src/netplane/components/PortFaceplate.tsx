// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Paper,
  Progress,
  Stack,
  Text,
  Tooltip,
  VisuallyHidden,
  useComputedColorScheme,
} from '@mantine/core';
import { useId, useMemo, useState } from 'react';
import { locale, t } from '../../i18n';
import {
  type Device,
  formatBps,
  formatSpeed,
  type LagGroup,
  type Link,
  type NetworkState,
  type TopologyGraph,
  type VLANFlow,
  type VLANFlowFinding,
  type VLANFlowVLAN,
} from '../api';
import {
  type ColorPair,
  describeFinding,
  findingKey,
  findPeersForLink,
  findingsForPort,
  getVlanColor,
  isStpBlocked,
  lagGroupOf,
  withGroupVlans,
  modeShort,
  type PortPeer,
} from '../vlanUtils';
import { unreadForLinks, unreadOf, useUnread } from '../reading';
import { VlanChip } from './Badges';
import { CardHeader, FindingCallout, PortButton, Stat } from './ui';

const number = new Intl.NumberFormat(locale);

/** The counters only some devices report, each with what a value other than 0 points to. */
function hardwareCounters(c: NonNullable<Link['counters']>) {
  const pause = t('netplane.port.hw.pauseHint');
  const collisions = t('netplane.port.hw.collisionsHint');
  const damaged = t('netplane.port.hw.damagedHint');
  return ([
    [c.rx_pause, 'netplane.port.hw.rxPause', pause],
    [c.tx_pause, 'netplane.port.hw.txPause', pause],
    [c.tx_collisions, 'netplane.port.hw.collisions', collisions],
    [c.late_collisions, 'netplane.port.hw.lateCollisions', collisions],
    [c.rx_fragments, 'netplane.port.hw.fragments', damaged],
    [c.rx_jabbers, 'netplane.port.hw.jabbers', damaged],
    [c.symbol_errors, 'netplane.port.hw.symbolErrors', damaged],
  ] as const).flatMap(([value, key, hint]) =>
    value == null ? [] : [{ key, text: t(key, { value: number.format(value) }), hint: value > 0 ? hint : null }]);
}

// Up to this many entries on a port all show. Of more, only the first few do until the rest is asked for.
const peersUnfolded = 3;
const peersFolded = 2;

/** What is seen on a port. A client is in the topology, but has no page. */
function PortPeers({ peers, none, devicesById, onOpenDevice }: { peers: PortPeer[]; none: string } & Pick<Props, 'devicesById' | 'onOpenDevice'>) {
  const [open, setOpen] = useState(false);
  const id = useId();
  if (peers.length === 0) return <Text size="xs" c="dimmed" ff="monospace" mt={2}>{none}</Text>;
  const folds = peers.length > peersUnfolded;
  return (
    <Stack gap={4} mt={2} align="flex-start">
      <Stack component="ul" role="list" aria-label={t('netplane.port.peer')} id={id} gap={4} m={0} p={0} maw="100%" style={{ listStyle: 'none' }}>
        {(folds && !open ? peers.slice(0, peersFolded) : peers).map((peer) => (
          <li key={peer.edge.id}>
            {peer.peerDevice ? (
              <PortButton
                devicesById={devicesById}
                deviceId={peer.peerId}
                link={peer.peerLink}
                suffix={` (${peer.edge.evidence.toUpperCase()})`}
                onClick={() => onOpenDevice(peer.peerId, peer.peerLink || null)}
              />
            ) : (
              <Text size="xs" style={{ overflowWrap: 'anywhere' }}>{peer.name}</Text>
            )}
          </li>
        ))}
      </Stack>
      {folds && (
        <Button size="compact-xs" variant="subtle" px={0} aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
          {open ? t('netplane.port.peersFewer') : t('netplane.port.peersMore', { count: peers.length - peersFolded })}
        </Button>
      )}
    </Stack>
  );
}

interface Props {
  device: Device;
  links: Link[];
  lagGroups: LagGroup[];
  flow: VLANFlow | null;
  state: NetworkState | null;
  topology: TopologyGraph | null;
  devicesById: Map<string, Device>;
  vlansById: Map<number, VLANFlowVLAN>;
  vlanColors: Map<number, ColorPair>;
  selectedPort: string | null;
  onSelectPort: (ifName: string) => void;
  onOpenDevice: (deviceId: string, portName?: string | null) => void;
  onOpenVlanFlow: (vlanId: number, findingId?: string | null) => void;
}

export function PortFaceplate({
  device,
  links,
  lagGroups,
  flow,
  state,
  topology,
  devicesById,
  vlansById,
  vlanColors,
  selectedPort,
  onSelectPort,
  onOpenDevice,
  onOpenVlanFlow,
}: Props) {
  const isDark = useComputedColorScheme('light') === 'dark';
  const sortedLinks = useMemo(() => withGroupVlans(links, lagGroups).sort((a, b) => a.index - b.index), [links, lagGroups]);
  const unread = useUnread();
  const farEndRead = unreadOf(unreadForLinks(unread), [device.id]).length === 0;
  const [hlVlan, setHlVlan] = useState<number | null>(null);

  // An address may name a group of ports, as the topology does for its members, or a port the device does not have. No
  // other port stands in for that one unsaid: its state would pass for the state of the one that was asked for.
  const exact = sortedLinks.find((l) => l.if_name === selectedPort);
  const group = lagGroups.find((g) => g.name === selectedPort);
  const member = sortedLinks.find((l) => group?.member_links.includes(l.if_name));
  const selected = exact ?? member ?? (selectedPort ? null : sortedLinks[0] ?? null);

  const deviceVlans = useMemo(() => {
    const ids = new Set<number>();
    for (const l of sortedLinks) {
      if (l.pvid != null) ids.add(l.pvid);
      for (const vid of l.tagged_vlans) ids.add(vid);
    }
    return Array.from(ids).sort((a, b) => a - b);
  }, [sortedLinks]);
  // A refresh can remove the highlighted VLAN; drop the highlight with it (React re-renders at once).
  if (hlVlan != null && !deviceVlans.includes(hlVlan)) setHlVlan(null);

  const findings = flow?.findings ?? [];

  if (sortedLinks.length === 0) {
    return (
      <Card withBorder radius="md" p="md">
        <Text c="dimmed" size="sm">{t('netplane.port.noLinks')}</Text>
      </Card>
    );
  }

  const groupOf = (l: Link) => lagGroupOf(l, lagGroups);
  const selectedGroup = selected ? groupOf(selected) : undefined;
  const lagMemberSet = new Set(lagGroups.flatMap((g) => g.member_links));
  const copperLinks = sortedLinks.filter((l) => !l.is_fiber && !lagMemberSet.has(l.if_name));
  const standaloneFiber = sortedLinks.filter((l) => l.is_fiber && !lagMemberSet.has(l.if_name));
  const upCount = sortedLinks.filter((l) => l.link_up).length;

  const renderTile = (l: Link) => {
    const isSel = selected?.if_name === l.if_name;
    const stpBlock = isStpBlocked(l.stp_state);
    const portAnoms = findingsForPort(findings, device.id, l.if_name, groupOf(l));
    const hasDomWarn = l.sfp?.present && (l.sfp.alert_state === 'warn' || l.sfp.alert_state === 'crit');

    const classes = ['np-port-tile'];
    if (l.is_fiber) classes.push('fiber');
    if (!l.admin_up) classes.push('disabled');
    else if (stpBlock) classes.push('stp-block');
    else if (l.link_up) classes.push('up');
    else classes.push('down');
    if (isSel) classes.push('selected');

    let vlanBadge: { mode: 'U' | 'T'; vid: number } | null = null;
    if (hlVlan != null) {
      if (l.tagged_vlans.includes(hlVlan)) {
        classes.push('vlan-match');
        vlanBadge = { mode: 'T', vid: hlVlan };
      } else if (l.pvid === hlVlan) {
        classes.push('vlan-match');
        vlanBadge = { mode: 'U', vid: hlVlan };
      } else {
        classes.push('vlan-dim');
      }
    }

    return (
      <Tooltip
        key={l.if_name}
        label={`${l.if_name} (${l.media})${l.label ? ` — ${l.label}` : ''} · ${l.link_up ? formatSpeed(l.speed_mbps) : l.oper_state}`}
      >
        <button
          type="button"
          className={classes.join(' ')}
          onClick={() => onSelectPort(l.if_name)}
          aria-pressed={isSel}
        >
          <span className={`np-port-name${l.label ? ' named' : ''}`}>{l.label || l.if_name}</span>
          {/* Names a user gives can repeat; the device's tells the ports apart to whoever hears the page. */}
          {l.label && <VisuallyHidden>{l.if_name}</VisuallyHidden>}
          <span className={`np-port-jack${l.is_fiber ? ' fiber-cage' : ''}`}>
            <span className="np-port-led" />
          </span>
          <span className="np-port-speed">
            {!l.admin_up ? t('netplane.port.off') : stpBlock ? t('netplane.port.stp') : l.link_up ? formatSpeed(l.speed_mbps) : t('netplane.port.down')}
          </span>
          <span className="np-port-tags-row">
            {vlanBadge && (
              <span className={`np-port-mini ${vlanBadge.mode === 'T' ? 'np-port-mini-t' : 'np-port-mini-u'}`}>
                {modeShort(vlanBadge.mode === 'T' ? 'tagged' : 'untagged')} {vlanBadge.vid}
              </span>
            )}
            {!vlanBadge && l.is_fiber && <span className="np-port-mini np-port-mini-sfp">{l.media}</span>}
            {!vlanBadge && l.poe?.enabled && (
              <span className="np-port-mini np-port-mini-poe">
                ⚡{l.poe.watts != null ? t('netplane.unit.watts', { value: l.poe.watts.toFixed(0) }) : t('netplane.port.poe')}
              </span>
            )}
            {stpBlock && <span className="np-port-mini np-port-mini-stp">{t('netplane.port.blocked')}</span>}
            {hasDomWarn && <span className="np-port-mini np-port-mini-dom">{t('netplane.port.dom')}</span>}
            {portAnoms.length > 0 && <span className="np-port-mini np-port-mini-anom">⚠</span>}
          </span>
        </button>
      </Tooltip>
    );
  };

  const selHardware = selected?.counters ? hardwareCounters(selected.counters) : [];
  const selAnoms: VLANFlowFinding[] = selected
    ? findingsForPort(findings, device.id, selected.if_name, selectedGroup)
    : [];

  return (
    <Card withBorder radius="md" p={0}>
      <CardHeader>
        <Group gap="xs" wrap="wrap">
          <Text fw={700} size="sm">{t('netplane.port.title')}</Text>
          <Text size="xs" c="dimmed">{t('netplane.port.hint')}</Text>
        </Group>
        {deviceVlans.length > 0 && (
          <Group gap={6} wrap="wrap">
            <Text size="xs" c="dimmed">{t('netplane.port.highlight')}</Text>
            <Button
              size="compact-xs"
              variant={hlVlan === null ? 'light' : 'default'}
              aria-pressed={hlVlan === null}
              onClick={() => setHlVlan(null)}
            >
              {t('netplane.port.highlightNone')}
            </Button>
            {deviceVlans.map((vid) => (
              <Button
                key={vid}
                size="compact-xs"
                variant={hlVlan === vid ? 'light' : 'default'}
                aria-pressed={hlVlan === vid}
                className="np-mono"
                onClick={() => setHlVlan(hlVlan === vid ? null : vid)}
                leftSection={
                  <span
                    className="np-vlan-swatch"
                    style={{ background: getVlanColor(vid, vlanColors, isDark) }}
                  />
                }
              >
                {vid}
              </Button>
            ))}
          </Group>
        )}
      </CardHeader>

      <Stack gap="md" p="md">
        <div className="np-faceplate-bezel">
          <div className="np-faceplate-top-meta">
            <span>{device.name.toUpperCase()}{device.model ? ` · ${device.model}` : ''}</span>
            <span>{t('netplane.port.upSummary', { up: upCount, total: sortedLinks.length })}</span>
          </div>
          <div className="np-faceplate-ports-strip">
            {copperLinks.length > 0 && (
              <div className="np-faceplate-bank">{copperLinks.map(renderTile)}</div>
            )}
            {copperLinks.length > 0 && (standaloneFiber.length > 0 || lagGroups.length > 0) && (
              <div className="np-faceplate-divider" />
            )}
            {standaloneFiber.length > 0 && (
              <div className="np-faceplate-bank">{standaloneFiber.map(renderTile)}</div>
            )}
            {lagGroups.map((g) => (
              <div key={g.id} className="np-lag-bracket">
                <span className="np-lag-bracket-label">
                  {t('netplane.port.lagBracket', { name: g.name, speed: formatSpeed(g.speed_mbps), mode: g.mode.toUpperCase() })}
                </span>
                <div className="np-lag-bracket-ports">
                  {g.member_links.map((mn) => {
                    const ml = sortedLinks.find((l) => l.if_name === mn);
                    return ml ? renderTile(ml) : null;
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>

        {selectedPort && !exact && (
          <Alert color={selected ? 'blue' : 'yellow'} role="status" py="xs" style={{ overflowWrap: 'anywhere' }}>
            {selected
              ? t('netplane.port.groupShown', { group: selectedPort, members: new Intl.ListFormat(locale).format(group?.member_links ?? []), port: selected.if_name })
              : t('netplane.port.missing', { device: device.name, port: selectedPort })}
          </Alert>
        )}

        {selected && (
          <Paper withBorder radius="md" p={0} style={{ background: 'var(--np-bg-subtle)' }}>
            <CardHeader
              py="xs"
              style={{
                background: 'var(--np-bg-surface)',
                borderTopLeftRadius: 'var(--mantine-radius-md)',
                borderTopRightRadius: 'var(--mantine-radius-md)',
              }}
            >
              <Group gap="xs" wrap="wrap">
                <Text fw={700} size="sm" ff="monospace">{selected.if_name}</Text>
                {selected.label && <Text size="sm" c="dimmed">({selected.label})</Text>}
                <Badge size="xs" color={selected.link_up ? 'green' : 'gray'} variant="light">
                  {selected.oper_state}
                </Badge>
                <Badge size="xs" variant="outline" color="gray" ff="monospace">{selected.media}</Badge>
                {selected.is_fiber && <Badge size="xs" color="cyan" variant="light">{t('netplane.port.fiber')}</Badge>}
                {selectedGroup && (
                  <Badge size="xs" color="blue" variant="light" ff="monospace">
                    {t('netplane.port.lag', { id: selectedGroup })}
                  </Badge>
                )}
                {selected.stp_state && (
                  <Badge size="xs" color={isStpBlocked(selected.stp_state) ? 'orange' : 'teal'} variant="light">
                    {t('netplane.port.stpState', { state: selected.stp_state })}{selected.stp_role ? ` (${selected.stp_role})` : ''}
                  </Badge>
                )}
              </Group>
              <Text size="xs" fw={600} ff="monospace">
                {formatSpeed(selected.speed_mbps)} {selected.duplex ?? ''}
                {selected.mtu ? ` · ${t('netplane.port.mtu', { mtu: selected.mtu })}` : ''}
              </Text>
            </CardHeader>

            <Stack gap="sm" p="md">
              <div className="np-grid-4-sm">
                <Stat label={t('netplane.port.throughput')}>
                  <Text size="xs" ff="monospace" mt={2}>
                    {selected.rates
                      ? `${formatBps(selected.rates.rx_bps)} / ${formatBps(selected.rates.tx_bps)}`
                      : '—'}
                  </Text>
                </Stat>
                <Stat label={t('netplane.port.peer')}>
                  <PortPeers
                    key={`${device.id}|${selected.if_name}`}
                    peers={findPeersForLink(topology, devicesById, device.id, selected.if_name, selectedGroup)}
                    none={topology ? t(farEndRead ? 'netplane.port.endpoint' : 'netplane.port.endpointUnknown') : '—'}
                    devicesById={devicesById}
                    onOpenDevice={onOpenDevice}
                  />
                </Stat>
                <Stat label={t('netplane.port.eeeFc')}>
                  <Text size="xs" ff="monospace" mt={2}>
                    {t('netplane.port.eee')} {selected.eee === undefined ? '—' : t(selected.eee ? 'netplane.port.on' : 'netplane.port.off')} · {t('netplane.port.fc')}{' '}
                    {selected.flow_control
                      ? [selected.flow_control.rx && t('netplane.port.rx'), selected.flow_control.tx && t('netplane.port.tx')].filter(Boolean).join(' ') || t('netplane.port.off')
                      : '—'}
                  </Text>
                </Stat>
                <Stat label={t('netplane.port.countersPoe')}>
                  <Text size="xs" ff="monospace" mt={2}>
                    {selected.counters
                      ? t('netplane.port.counters', { errors: selected.counters.rx_errors + selected.counters.tx_errors, drops: selected.counters.rx_dropped + selected.counters.tx_dropped })
                      : t('netplane.port.countersNone')}
                    {selected.poe?.supported
                      ? ` · ${t('netplane.port.poe')} ${selected.poe.enabled ? (selected.poe.watts != null ? t('netplane.unit.watts', { value: selected.poe.watts.toFixed(1) }) : '—') : t('netplane.port.off')}${selected.poe.class ? ` (${selected.poe.class})` : ''}`
                      : ''}
                  </Text>
                </Stat>
              </div>

              {selHardware.length > 0 && (
                <Stack gap={4} pt="xs" style={{ borderTop: '1px solid var(--np-border)' }}>
                  <Group gap="4px 16px" wrap="wrap">
                    <Text size="11px" fw={700} tt="uppercase" c="dimmed">{t('netplane.port.hw.title')}</Text>
                    {selHardware.map(({ key, text }) => (
                      <Text key={key} size="xs" ff="monospace">{text}</Text>
                    ))}
                  </Group>
                  {[...new Set(selHardware.map(({ hint }) => hint))].map((hint) => hint && (
                    <Text key={hint} size="xs" c="dimmed">{hint}</Text>
                  ))}
                </Stack>
              )}

              <Group
                gap="xs"
                wrap="wrap"
                pt="xs"
                style={{ borderTop: '1px solid var(--np-border)' }}
              >
                <Text size="11px" fw={700} tt="uppercase" c="dimmed">{t('netplane.port.vlans')}</Text>
                {selected.pvid != null ? (
                  <Group gap={6}>
                    <span className="np-tag-chip u">{modeShort('untagged')}</span>
                    <VlanChip vid={selected.pvid} vlansById={vlansById} colorMap={vlanColors} />
                  </Group>
                ) : (
                  <Text size="xs" c="dimmed">{t('netplane.port.noPvid')}</Text>
                )}
                {selected.tagged_vlans.length > 0 && (
                  <>
                    <Text size="xs" c="dimmed">|</Text>
                    <Group gap={6} wrap="wrap">
                      <span className="np-tag-chip t">{modeShort('tagged')}</span>
                      {selected.tagged_vlans.map((vid) => (
                        <VlanChip key={vid} vid={vid} vlansById={vlansById} colorMap={vlanColors} />
                      ))}
                    </Group>
                  </>
                )}
              </Group>

              {selAnoms.map((f) => {
                const desc = flow && state
                  ? describeFinding(f, flow, state, devicesById)
                  : { title: f.message, consequence: f.message };
                return (
                  <FindingCallout
                    key={findingKey(f)}
                    finding={f}
                    title={desc.title}
                    body={desc.consequence}
                    actionLabel={f.vlans[0] != null ? t('netplane.port.viewInVlanFlow') : undefined}
                    onAction={f.vlans[0] != null ? () => onOpenVlanFlow(f.vlans[0], findingKey(f)) : undefined}
                  />
                );
              })}

              {selected.sfp?.present && (
                <Paper
                  withBorder
                  p="sm"
                  radius="sm"
                  style={{
                    background: 'var(--np-bg-surface)',
                    borderColor:
                      selected.sfp.alert_state === 'crit'
                        ? 'var(--np-red)'
                        : selected.sfp.alert_state === 'warn'
                          ? 'var(--np-amber-bright)'
                          : 'var(--np-border)',
                  }}
                >
                  <Group justify="space-between" mb="xs" wrap="wrap">
                    <Text size="xs" fw={700}>
                      {t('netplane.port.sfpTitle')} {selected.sfp.vendor ?? t('netplane.port.transceiver')} {selected.sfp.part_number ?? ''}
                      {selected.sfp.wavelength_nm != null ? ` (${t('netplane.unit.nm', { value: selected.sfp.wavelength_nm })})` : ''}
                    </Text>
                    <Badge
                      size="xs"
                      color={
                        selected.sfp.alert_state === 'ok'
                          ? 'green'
                          : selected.sfp.alert_state === 'warn'
                            ? 'yellow'
                            : selected.sfp.alert_state === 'crit'
                              ? 'red'
                              : 'gray'
                      }
                    >
                      {selected.sfp.alert_state.toUpperCase()}
                    </Badge>
                  </Group>
                  <div className="np-grid-4-sm-xs">
                    <Stat label={t('netplane.port.rxPower')}>
                      <Text
                        size="xs"
                        ff="monospace"
                        fw={selected.sfp.alert_state !== 'ok' ? 700 : 500}
                        className={selected.sfp.alert_state === 'crit' ? 'error-text' : selected.sfp.alert_state === 'warn' ? 'warning-text' : undefined}
                      >
                        {selected.sfp.rx_power_dbm != null ? t('netplane.unit.dbm', { value: selected.sfp.rx_power_dbm.toFixed(2) }) : '—'}
                      </Text>
                    </Stat>
                    <Stat label={t('netplane.port.txPower')}>
                      <Text size="xs" ff="monospace">
                        {selected.sfp.tx_power_dbm != null ? t('netplane.unit.dbm', { value: selected.sfp.tx_power_dbm.toFixed(2) }) : '—'}
                      </Text>
                    </Stat>
                    <Stat label={t('netplane.port.temp')}>
                      <Text size="xs" ff="monospace">
                        {selected.sfp.temp_c != null ? t('netplane.unit.celsius', { value: selected.sfp.temp_c.toFixed(1) }) : '—'}
                      </Text>
                    </Stat>
                    <Stat label={t('netplane.port.vccBias')}>
                      <Text size="xs" ff="monospace">
                        {selected.sfp.voltage_v != null ? t('netplane.unit.volts', { value: selected.sfp.voltage_v.toFixed(2) }) : '—'}
                        {selected.sfp.bias_ma != null ? ` · ${t('netplane.unit.milliamps', { value: selected.sfp.bias_ma.toFixed(1) })}` : ''}
                      </Text>
                    </Stat>
                  </div>
                  {selected.sfp.rx_power_dbm != null && (
                    <Stack gap={4} mt="xs">
                      <Group justify="space-between">
                        <Text size="10px" c="dimmed" ff="monospace">{t('netplane.port.rxRange')}</Text>
                        <Text size="10px" c="dimmed" ff="monospace">{t('netplane.unit.dbm', { value: selected.sfp.rx_power_dbm.toFixed(2) })}</Text>
                      </Group>
                      <Progress
                        size="sm"
                        value={Math.max(0, Math.min(100, ((selected.sfp.rx_power_dbm + 30) / 30) * 100))}
                        color={
                          selected.sfp.alert_state === 'crit'
                            ? 'red'
                            : selected.sfp.alert_state === 'warn'
                              ? 'yellow'
                              : 'teal'
                        }
                      />
                    </Stack>
                  )}
                </Paper>
              )}
            </Stack>
          </Paper>
        )}
      </Stack>
    </Card>
  );
}
