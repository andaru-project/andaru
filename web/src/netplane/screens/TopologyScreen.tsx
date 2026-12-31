// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Badge,
  Button,
  Card,
  Group,
  Select,
  Stack,
  Switch,
  Text,
  Title,
} from '@mantine/core';
import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import {
  type Device,
  formatSpeed,
  formatUptime,
  type NetworkState,
  type TopologyGraph,
  type VLANFlow,
  type VLANFlowVLAN,
} from '../api';
import { t } from '../../i18n';
import { DriverBadge, VlanChip } from '../components/Badges';
import { type TopologySelection, TopologyView } from '../components/TopologyView';
import { FindingCallout, PortButton } from '../components/ui';
import { PartNotice } from '../components/Reading';
import { anyRead, numberNote, unreadForLinks, useUnread } from '../reading';
import { devicePath, vlanFlowPath } from '../routing';
import {
  deviceName,
  type ColorPair,
  findingKey,
  findingsForDevice,
  findWirelessSignal,
  isEdgeStpBlocked,
  modeShort,
  portLabel,
  vlanLabel,
} from '../vlanUtils';

// The API path the overlay comes from, shown as code.
const flowEndpoint = '/vlans/flow';

interface Props {
  graph: TopologyGraph | null;
  state: NetworkState | null;
  flow: VLANFlow | null;
  devicesById: Map<string, Device>;
  vlansById: Map<number, VLANFlowVLAN>;
  vlanColors: Map<number, ColorPair>;
}

export function TopologyScreen({ graph, state, flow, devicesById, vlansById, vlanColors }: Props) {
  const [vlanOverlay, setVlanOverlay] = useState<string>('');
  const [showClients, setShowClients] = useState(false);
  const [showEvidence, setShowEvidence] = useState(true);
  const [selection, setSelection] = useState<TopologySelection | null>(null);

  const unread = unreadForLinks(useUnread());
  const devices = state?.devices ?? [];
  const note = numberNote(unread, devices);
  const known = unread.length === 0 || anyRead(unread, devices);

  // A refresh can drop the overlaid VLAN: only trace VLANs the current report still has.
  const overlayVid = vlanOverlay && vlansById.has(Number(vlanOverlay)) ? Number(vlanOverlay) : null;

  const selectedDevice = selection?.type === 'device' ? devicesById.get(selection.id) ?? null : null;
  const selectedEdge = selection?.type === 'edge'
    ? graph?.edges.find((e) => e.id === selection.id) ?? null
    : null;

  const edgeHops = useMemo(() => {
    if (!selectedEdge || !flow) return [];
    return flow.vlans
      .map((v) => ({ vlan: v, hop: v.hops.find((h) => h.edge_id === selectedEdge.id) }))
      .filter((x): x is { vlan: (typeof flow.vlans)[number]; hop: NonNullable<typeof x.hop> } => x.hop != null);
  }, [selectedEdge, flow]);

  const edgeFindings = useMemo(() => {
    if (!selectedEdge || !flow) return [];
    return flow.findings.filter((f) => f.edge_id === selectedEdge.id);
  }, [selectedEdge, flow]);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2} size="h3">{t('netplane.topology.title')}</Title>
          <Text size="sm" c="dimmed">
            {t('netplane.topology.subtitle.before')}{' '}<span className="np-mono">{flowEndpoint}</span>{t('netplane.topology.subtitle.after')}
          </Text>
        </div>
        <Group gap="sm" wrap="wrap">
          <Select
            size="xs"
            w={200}
            aria-label={t('netplane.topology.overlay.label')}
            placeholder={t('netplane.topology.overlay.none')}
            clearable
            value={overlayVid != null ? String(overlayVid) : null}
            onChange={(v) => setVlanOverlay(v ?? '')}
            data={(flow?.vlans ?? []).map((v) => ({
              value: String(v.id),
              label: vlanLabel(vlansById, v.id, true),
            }))}
          />
          <Switch
            size="xs"
            label={t('netplane.topology.showClients')}
            checked={showClients}
            onChange={(e) => setShowClients(e.currentTarget.checked)}
          />
          <Switch
            size="xs"
            label={t('netplane.topology.showEvidence')}
            checked={showEvidence}
            onChange={(e) => setShowEvidence(e.currentTarget.checked)}
          />
          {overlayVid != null && (
            <Button
              size="xs"
              variant="light"
              component={Link}
              to={vlanFlowPath({ mode: 'single', vlanId: overlayVid })}
            >
              {t('netplane.topology.traceVlan', { vlan: overlayVid })}
            </Button>
          )}
        </Group>
      </Group>

      <div className="np-grid-canvas-side">
        <Card withBorder radius="md" p={0}>
          <PartNotice parts={['topology', 'state', 'flow']} />
          <div className="np-svg-stage">
            <TopologyView
              graph={graph}
              state={state}
              flow={flow}
              devicesById={devicesById}
              vlanOverlay={overlayVid}
              showClients={showClients}
              showEvidence={showEvidence}
              selection={selection}
              onSelect={setSelection}
            />
          </div>
          <div className="np-legend-bar">
            <span className="np-legend-item">
              <svg width="24" height="8" aria-hidden="true"><line x1="0" y1="4" x2="24" y2="4" stroke="var(--np-primary)" strokeWidth="2.5" /></svg>
              {t('netplane.topology.legend.ethernet')}
            </span>
            <span className="np-legend-item">
              <svg width="24" height="10" aria-hidden="true">
                <line x1="0" y1="3" x2="24" y2="3" stroke="#1971c2" strokeWidth="2" />
                <line x1="0" y1="7" x2="24" y2="7" stroke="#1971c2" strokeWidth="2" />
              </svg>
              {t('netplane.topology.legend.lag')}
            </span>
            <span className="np-legend-item">
              <svg width="24" height="8" aria-hidden="true"><line x1="0" y1="4" x2="24" y2="4" stroke="#7048e8" strokeWidth="2" strokeDasharray="5,3" /></svg>
              {t('netplane.topology.legend.wireless')}
            </span>
            <span className="np-legend-item">
              <svg width="24" height="8" aria-hidden="true"><line x1="0" y1="4" x2="24" y2="4" stroke="var(--np-gray-muted)" strokeWidth="1.8" strokeDasharray="3,3" /></svg>
              {t('netplane.topology.legend.stpBlocking')}
            </span>
            {overlayVid != null && (
              <>
                <span className="np-legend-item"><Badge size="xs" color="green" variant="light">{t('netplane.topology.legend.carried')}</Badge></span>
                <span className="np-legend-item"><Badge size="xs" color="yellow" variant="light">{t('netplane.topology.legend.deadEnd')}</Badge></span>
                <span className="np-legend-item"><Badge size="xs" color="red" variant="light">{t('netplane.topology.legend.leak')}</Badge></span>
                <span className="np-legend-item"><Badge size="xs" color="gray" variant="outline">{t('netplane.topology.legend.unverified')}</Badge></span>
              </>
            )}
          </div>
        </Card>

        {/* Side Inspector */}
        <Card withBorder radius="md" p="md">
          {!selectedDevice && !selectedEdge && (
            <Stack gap="xs">
              <Title order={4} size="h5">{t('netplane.topology.inspector.title')}</Title>
              <Text size="sm" c="dimmed">
                {t('netplane.topology.inspector.hint')}
              </Text>
              <Group gap="xs" mt="xs">
                <Badge variant="light" color="teal">
                  {t('netplane.topology.inspector.devices', { count: known ? graph?.nodes.filter((n) => n.kind === 'device').length ?? 0 : '—' })}
                </Badge>
                <Badge variant="light" color="gray">
                  {t('netplane.topology.inspector.links', { count: known ? graph?.edges.length ?? 0 : '—' })}
                </Badge>
              </Group>
              {note && <Text size="xs" c="dimmed">{note}</Text>}
            </Stack>
          )}

          {selectedDevice && (
            <Stack gap="sm">
              <Group justify="space-between" wrap="wrap" gap="xs">
                <Title order={4} size="h5">{selectedDevice.name}</Title>
                <Badge size="xs" color={selectedDevice.online ? 'green' : 'red'}>
                  {selectedDevice.online ? t('netplane.topology.online') : t('netplane.topology.offline')}
                </Badge>
              </Group>
              <Group gap={6} wrap="wrap">
                <DriverBadge driver={selectedDevice.driver} />
                <Badge size="xs" variant="outline" color="gray">{selectedDevice.role}</Badge>
              </Group>
              <Stack gap={4}>
                {selectedDevice.model && (
                  <Text size="xs">
                    <Text span c="dimmed">{t('netplane.topology.inspector.model')}{' '}</Text>
                    {selectedDevice.vendor ? `${selectedDevice.vendor} ` : ''}{selectedDevice.model}
                  </Text>
                )}
                {selectedDevice.mgmt_ip && (
                  <Text size="xs" ff="monospace">
                    <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.inspector.mgmtIp')}{' '}</Text>{selectedDevice.mgmt_ip}
                  </Text>
                )}
                {selectedDevice.primary_mac && (
                  <Text size="xs" ff="monospace">
                    <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.inspector.mac')}{' '}</Text>{selectedDevice.primary_mac}
                  </Text>
                )}
                <Text size="xs" ff="monospace">
                  <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.inspector.uptime')}{' '}</Text>{formatUptime(selectedDevice.uptime_sec)}
                </Text>
                {state && (
                  <Text size="xs" ff="monospace">
                    <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.inspector.ports')}{' '}</Text>
                    {t('netplane.topology.inspector.portsUp', {
                      up: state.links.filter((l) => l.device_id === selectedDevice.id && l.link_up).length,
                      total: state.links.filter((l) => l.device_id === selectedDevice.id).length,
                    })}
                  </Text>
                )}
              </Stack>

              {flow && findingsForDevice(flow.findings, selectedDevice.id).length > 0 && (
                <Stack gap={6}>
                  <Text size="xs" fw={700} tt="uppercase" c="dimmed">{t('netplane.topology.inspector.vlanFindings')}</Text>
                  {findingsForDevice(flow.findings, selectedDevice.id).map((f) => (
                    <FindingCallout key={findingKey(f)} finding={f} actionLabel={t('netplane.topology.inspector.trace')} />
                  ))}
                </Stack>
              )}

              <Button size="xs" component={Link} to={devicePath(selectedDevice.id)}>
                {t('netplane.topology.inspector.openDevice')}
              </Button>
            </Stack>
          )}

          {selectedEdge && (
            <Stack gap="sm">
              <Group justify="space-between" wrap="wrap" gap="xs">
                <Title order={4} size="h5">{t('netplane.topology.link.title')}</Title>
                <Badge size="xs" variant="light" color="blue">{selectedEdge.kind}</Badge>
              </Group>

              <Text size="sm" fw={600} ff="monospace">
                {portLabel(devicesById, selectedEdge.from_id, selectedEdge.from_link)} ↔{' '}
                {portLabel(devicesById, selectedEdge.to_id, selectedEdge.to_link)}
              </Text>

              <Stack gap={4}>
                {selectedEdge.speed_mbps != null && selectedEdge.speed_mbps > 0 && (
                  <Text size="xs" ff="monospace">
                    <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.link.speed')}{' '}</Text>{formatSpeed(selectedEdge.speed_mbps)}
                  </Text>
                )}
                <Text size="xs" ff="monospace">
                  <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.link.evidence')}{' '}</Text>
                  {selectedEdge.evidence.toUpperCase()} ({Math.round(selectedEdge.confidence * 100)}%)
                </Text>
                {selectedEdge.reported_by && (
                  <Text size="xs">{t('netplane.topology.link.reportedBy', { device: deviceName(devicesById, selectedEdge.reported_by) })}</Text>
                )}
                {selectedEdge.member_links.length > 0 && (
                  <Text size="xs" ff="monospace">
                    <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.link.lagMembers')}{' '}</Text>
                    {selectedEdge.member_links.join(', ')}
                  </Text>
                )}
                {state && isEdgeStpBlocked(state, selectedEdge) && (
                  <Badge size="xs" color="yellow" variant="light" w="fit-content">{t('netplane.topology.legend.stpBlocking')}</Badge>
                )}
                {selectedEdge.kind === 'wireless_uplink' && state && (() => {
                  const sig = findWirelessSignal(state, selectedEdge.from_id, selectedEdge.to_id);
                  return sig ? (
                    <Text size="xs" ff="monospace">
                      <Text span c="dimmed" ff="sans-serif">{t('netplane.topology.link.wireless')}{' '}</Text>
                      {sig.band ? `${sig.band} · ` : ''}{t('netplane.topology.link.signal', { dbm: sig.signal_dbm })}
                    </Text>
                  ) : null;
                })()}
              </Stack>

              {edgeFindings.length > 0 && (
                <Stack gap={6}>
                  <Text size="xs" fw={700} tt="uppercase" c="dimmed">{t('netplane.topology.link.findings')}</Text>
                  {edgeFindings.map((f) => (
                    <FindingCallout key={findingKey(f)} finding={f} actionLabel={t('netplane.topology.link.vlanFlow')} />
                  ))}
                </Stack>
              )}

              {edgeHops.length > 0 && (
                <Stack gap={6}>
                  <Text size="xs" fw={700} tt="uppercase" c="dimmed">{t('netplane.topology.link.vlans')}</Text>
                  {edgeHops.map(({ vlan, hop }) => (
                    <Group key={vlan.id} justify="space-between" gap="xs" wrap="nowrap">
                      <VlanChip vid={vlan.id} vlansById={vlansById} colorMap={vlanColors} />
                      <Badge
                        size="xs"
                        ff="monospace"
                        variant={hop.state === 'unverified' ? 'outline' : 'light'}
                        color={
                          hop.state === 'carried'
                            ? 'green'
                            : hop.state === 'leak'
                              ? 'red'
                              : hop.state === 'unverified'
                                ? 'gray'
                                : 'yellow'
                        }
                      >
                        {modeShort(hop.from_mode)}↔{modeShort(hop.to_mode)} · {hop.state}
                      </Badge>
                    </Group>
                  ))}
                </Stack>
              )}

              <Group gap="xs" wrap="wrap">
                <PortButton devicesById={devicesById} deviceId={selectedEdge.from_id} link={selectedEdge.from_link} />
                <PortButton devicesById={devicesById} deviceId={selectedEdge.to_id} link={selectedEdge.to_link} />
              </Group>
            </Stack>
          )}
        </Card>
      </div>
    </Stack>
  );
}
