// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Badge,
  Button,
  Card,
  Group,
  SegmentedControl,
  Stack,
  Text,
  Title,
  useComputedColorScheme,
} from '@mantine/core';
import { useMemo } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import {
  type Device,
  type NetworkState,
  type TopologyGraph,
  type VLANFlow,
  type VLANFlowFinding,
  type VLANFlowVLAN,
} from '../api';
import { FindingBadge, VlanHealthBadge } from '../components/Badges';
import { AlertRow, CardHeader, FindingCounts, PortButton, PortSide, Stat } from '../components/ui';
import { VlanFlowCanvas } from '../components/VlanFlowCanvas';
import { ReadingBadge } from '../components/Reading';
import { anyRead, emptyText, readingOf, unreadForVlans, unreadOfVlan, useUnread, vlanNumbersNote, vlanReadingText } from '../reading';
import { devicePath, vlanFlowPath } from '../routing';
import {
  type ColorPair,
  deviceName,
  describeFinding,
  findHopForFinding,
  findingKey,
  getVlanColor,
  isUnverified,
  modeShort,
  portLabel,
  vlanLabel,
} from '../vlanUtils';
import { t } from '../../i18n';

interface Props {
  flow: VLANFlow;
  state: NetworkState | null;
  topology: TopologyGraph | null;
  devicesById: Map<string, Device>;
  vlansById: Map<number, VLANFlowVLAN>;
  vlanColors: Map<number, ColorPair>;
}

export function VlanFlowScreen({ flow, state, topology, devicesById, vlansById, vlanColors }: Props) {
  const isDark = useComputedColorScheme('light') === 'dark';
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const { vlans, findings } = flow;

  const mode: 'single' | 'all' = searchParams.get('mode') === 'all' ? 'all' : 'single';
  const rawVlan = searchParams.get('vlan');
  const parsedVlan = rawVlan ? Number(rawVlan) : null;
  const activeVlanId =
    parsedVlan != null && vlans.some((v) => v.id === parsedVlan)
      ? parsedVlan
      : vlans[0]?.id ?? null;

  const selectedFindingParam = searchParams.get('finding');

  const activeFinding: VLANFlowFinding | null = useMemo(() => {
    if (selectedFindingParam) {
      const exact = findings.find((f) => findingKey(f) === selectedFindingParam);
      // In single mode the inspector stays on the diagram's VLAN.
      if (exact && (mode === 'all' || (activeVlanId != null && exact.vlans.includes(activeVlanId)))) return exact;
    }
    if (mode === 'single' && activeVlanId != null) {
      return findings.find((f) => f.vlans.includes(activeVlanId)) ?? null;
    }
    return findings[0] ?? null;
  }, [findings, selectedFindingParam, mode, activeVlanId]);

  const activeVlan = vlans.find((v) => v.id === activeVlanId) ?? null;

  const allUnread = useUnread();
  const unread = unreadForVlans(allUnread);
  const reading = readingOf(unread);
  const activeUnread = activeVlan ? unreadOfVlan(unread, activeVlan) : [];
  const devices = state?.devices ?? [];
  const numbersNote = activeVlan ? vlanNumbersNote(allUnread, devices, activeVlan) : '';

  const updateParams = (next: { mode?: 'single' | 'all'; vlanId?: number | null; finding?: string | null }) => {
    const params = new URLSearchParams();
    const m = next.mode ?? mode;
    if (m === 'all') params.set('mode', 'all');
    const vid = next.vlanId !== undefined ? next.vlanId : activeVlanId;
    if (m === 'single' && vid != null) params.set('vlan', String(vid));
    if (next.finding) params.set('finding', next.finding);
    setSearchParams(params, { replace: true });
  };

  const handleSelectVlan = (vid: number) => {
    const firstForVlan = findings.find((f) => f.vlans.includes(vid));
    updateParams({ mode: 'single', vlanId: vid, finding: firstForVlan ? findingKey(firstForVlan) : null });
  };

  const handleSelectFinding = (f: VLANFlowFinding) => {
    const keepCurrentVlan = mode === 'single' && activeVlanId != null && f.vlans.includes(activeVlanId);
    updateParams({
      mode: 'single',
      vlanId: keepCurrentVlan ? activeVlanId : f.vlans[0],
      finding: findingKey(f),
    });
  };

  const activeFindingDesc = activeFinding
    ? describeFinding(activeFinding, flow, state, devicesById)
    : null;
  const oneSided = topology?.edges.filter((e) => e.reported_by
    && (activeFinding ? e.id === activeFinding.edge_id : activeVlan?.hops.some((h) => h.edge_id === e.id))) ?? [];
  const activeFindingHop = activeFinding ? findHopForFinding(flow, activeFinding) : null;

  const hopMatchesOrder = activeFinding && activeFindingHop
    ? activeFindingHop.from_id === activeFinding.device_id &&
      (activeFindingHop.from_id !== activeFindingHop.to_id || activeFindingHop.from_link === activeFinding.link)
    : true;

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2} size="h3">{t('nav.network.vlans.flow')}</Title>
          <Text size="sm" c="dimmed">
            {t('netplane.vlanFlow.description')}
          </Text>
        </div>
        <SegmentedControl
          size="xs"
          aria-label={t('netplane.vlanFlow.mode.label')}
          value={mode}
          onChange={(v) => updateParams({ mode: v === 'all' ? 'all' : 'single', finding: selectedFindingParam })}
          data={[
            { label: t('netplane.vlanFlow.mode.single'), value: 'single' },
            { label: t('netplane.vlanFlow.mode.all'), value: 'all' },
          ]}
        />
      </Group>

      {/* VLAN Selector Pill Bar */}
      <Card withBorder radius="md" p="sm">
        <Group justify="space-between" wrap="wrap" gap="xs">
          <Group gap={6} wrap="wrap" role="group" aria-label={t('netplane.vlanFlow.selectVlan')}>
            {vlans.map((v) => {
              const isActive = mode === 'single' && activeVlanId === v.id;
              return (
                <button
                  key={v.id}
                  type="button"
                  className={`np-vlan-pill${isActive ? ' active' : ''}`}
                  aria-pressed={isActive}
                  onClick={() => handleSelectVlan(v.id)}
                >
                  <span
                    className="np-vlan-swatch"
                    style={{ background: getVlanColor(v.id, vlanColors, isDark) }}
                  />
                  <span className="np-mono">{v.id}</span>
                  {v.name && <span>{v.name}</span>}
                  <VlanHealthBadge vlan={v} findings={findings} compact />
                </button>
              );
            })}
            {vlans.length === 0 && (
              <Text size="xs" c="dimmed">{emptyText(unread, devices, t('netplane.vlanFlow.noVlans'))}</Text>
            )}
          </Group>

          <FindingCounts
            findings={findings}
            empty={vlans.length === 0 ? undefined : reading === 'read'
              ? vlans.some(isUnverified)
                ? <Badge size="xs" variant="outline" color="gray" h="auto" styles={{ label: { whiteSpace: 'normal' } }}>{t('netplane.vlanFlow.allUnverified')}</Badge>
                : <Badge size="xs" variant="light" color="green">{t('netplane.vlanFlow.allClean')}</Badge>
              : <ReadingBadge reading={reading} text={t('netplane.reading.noProblems')} />}
          />
        </Group>
      </Card>

      {/* Full-width Flow Diagram */}
      <Card withBorder radius="md" p={0}>
        <div className="np-svg-stage">
          <VlanFlowCanvas
            mode={mode}
            flow={flow}
            selectedVlanId={activeVlanId}
            selectedFindingKey={activeFinding ? findingKey(activeFinding) : null}
            devicesById={devicesById}
            topology={topology}
            vlanColors={vlanColors}
            onSelectVlan={handleSelectVlan}
            onSelectFinding={handleSelectFinding}
            onOpenDevice={(devId) => void navigate(devicePath(devId))}
          />
        </div>
        <div className="np-legend-bar">
          <span className="np-legend-item"><span className="np-tag-chip t">{modeShort('tagged')}</span> {t('netplane.vlanFlow.legend.tagged')}</span>
          <span className="np-legend-item"><span className="np-tag-chip u">{modeShort('untagged')}</span> {t('netplane.vlanFlow.legend.untagged')}</span>
          <span className="np-legend-item">
            <svg width="24" height="10" aria-hidden="true">
              <line x1="0" y1="3" x2="24" y2="3" stroke="var(--np-primary)" strokeWidth="2" />
              <line x1="0" y1="7" x2="24" y2="7" stroke="var(--np-primary)" strokeWidth="2" />
            </svg>
            {t('netplane.vlanFlow.legend.lag')}
          </span>
          <span className="np-legend-item">
            <span className="np-tag-chip unverified">?</span> {t('netplane.vlanFlow.legend.unverified')}
          </span>
          <span className="np-legend-item"><Badge size="xs" variant="light" color="yellow">{t('netplane.vlanFlow.legend.deadEnd')}</Badge> {t('netplane.vlanFlow.legend.deadEndMeaning')}</span>
          <span className="np-legend-item"><Badge size="xs" variant="light" color="orange">{t('netplane.vlanFlow.legend.mismatch')}</Badge> {t('netplane.vlanFlow.legend.mismatchMeaning')}</span>
          <span className="np-legend-item"><Badge size="xs" variant="light" color="red">{t('netplane.vlanFlow.legend.leak')}</Badge> {t('netplane.vlanFlow.legend.leakMeaning')}</span>
        </div>
      </Card>

      {/* Consequence Inspector + All Findings */}
      <div className="np-grid-2-asym">
        <Card withBorder radius="md" p={0}>
          <CardHeader>
            <Title order={4} size="h5">{t('netplane.vlanFlow.inspector.title')}</Title>
            {activeFinding ? (
              <FindingBadge finding={activeFinding} />
            ) : activeVlan && (
              activeUnread.length > 0
                ? <ReadingBadge reading={readingOf(activeUnread)} />
                : isUnverified(activeVlan)
                  ? <Badge size="xs" variant="outline" color="gray">{t('netplane.vlanFlow.inspector.unverified')}</Badge>
                  : <Badge size="xs" variant="light" color="green">{t('netplane.vlanFlow.inspector.clean')}</Badge>
            )}
          </CardHeader>

          <Stack gap="sm" p="md">
            {activeFinding && activeFindingDesc ? (
              <>
                <Text fw={700} size="sm">{activeFindingDesc.title}</Text>
                <Text size="sm">{activeFinding.message}</Text>

                {/* Side-by-side port comparison from API hop ends */}
                <div className="np-grid-2-xs">
                  <PortSide
                    label={portLabel(devicesById, activeFinding.device_id, activeFinding.link)}
                    vlanId={activeFinding.vlans[0]}
                    mode={activeFindingHop ? (hopMatchesOrder ? activeFindingHop.from_mode : activeFindingHop.to_mode) : null}
                    pvid={activeFindingHop ? (hopMatchesOrder ? activeFindingHop.from_pvid : activeFindingHop.to_pvid) : undefined}
                    tagged={activeFindingHop ? (hopMatchesOrder ? activeFindingHop.from_tagged : activeFindingHop.to_tagged) : []}
                  />
                  <PortSide
                    label={portLabel(devicesById, activeFinding.peer_id, activeFinding.peer_link)}
                    vlanId={activeFinding.vlans[0]}
                    mode={activeFindingHop ? (hopMatchesOrder ? activeFindingHop.to_mode : activeFindingHop.from_mode) : null}
                    pvid={activeFindingHop ? (hopMatchesOrder ? activeFindingHop.to_pvid : activeFindingHop.from_pvid) : undefined}
                    tagged={activeFindingHop ? (hopMatchesOrder ? activeFindingHop.to_tagged : activeFindingHop.from_tagged) : []}
                  />
                </div>

                <Stat label={t('netplane.vlanFlow.inspector.consequence')} mb={2} className={`np-callout ${activeFinding.severity}`}>
                  <Text size="xs">{activeFindingDesc.consequence}</Text>
                </Stat>

                {activeFindingDesc.affected.length > 0 && (
                  <Stat label={t('netplane.vlanFlow.inspector.affected')} mb={4}>
                    <ul style={{ margin: 0, paddingLeft: 18 }}>
                      {activeFindingDesc.affected.map((item) => (
                        <li key={item} className="np-mono" style={{ fontSize: 12, marginBottom: 2 }}>
                          {item}
                        </li>
                      ))}
                    </ul>
                  </Stat>
                )}

                <Stat label={t('netplane.vlanFlow.inspector.fix')} mb={2} className="np-callout">
                  <Text size="xs">{activeFindingDesc.remediation}</Text>
                </Stat>

                <Group gap="xs" wrap="wrap">
                  <PortButton
                    devicesById={devicesById}
                    deviceId={activeFinding.device_id}
                    link={activeFinding.link}
                    format={(port) => t('netplane.vlanFlow.inspect', { port })}
                  />
                  <PortButton
                    devicesById={devicesById}
                    deviceId={activeFinding.peer_id}
                    link={activeFinding.peer_link}
                    format={(port) => t('netplane.vlanFlow.inspect', { port })}
                  />
                </Group>
              </>
            ) : activeVlan ? (
              <>
                <Text fw={700} size="sm">{vlanLabel(vlansById, activeVlan.id, true)}</Text>
                <Text size="sm" c="dimmed">
                  {activeUnread.length > 0 ? vlanReadingText(activeVlan.id, activeUnread) : t('netplane.vlanFlow.inspector.noFindings', { vlan: activeVlan.id })}
                  {activeUnread.length === 0 && isUnverified(activeVlan)
                    ? ` ${t('netplane.vlanFlow.inspector.unverifiedHops')}`
                    : ''}
                </Text>
                <Group gap="md" wrap="wrap">
                  <Stat label={t('netplane.vlanFlow.inspector.gateways')}>
                    <Text size="xs" ff="monospace">
                      {activeVlan.gateways.length > 0
                        ? activeVlan.gateways
                            .map((g) => `${g.segment_name}${g.zone_name ? ` (${g.zone_name})` : ''}`)
                            .join(', ')
                        : activeUnread.length > 0 ? '—' : t('netplane.vlanFlow.inspector.noGateway')}
                    </Text>
                  </Stat>
                  <Stat label={t('netplane.vlanFlow.inspector.reached')}>
                    <Text size="xs" ff="monospace">
                      {activeVlan.gateways.length > 0
                        ? `${activeVlan.reached.length} / ${activeVlan.devices.length}`
                        : t('netplane.vlanFlow.inspector.configured', { count: activeVlan.devices.length })}
                    </Text>
                  </Stat>
                  <Stat label={t('netplane.vlanFlow.inspector.endpoints')}>
                    <Text size="xs" ff="monospace">
                      {t('netplane.vlanFlow.inspector.endpointCounts', { access: activeVlan.access_ports.length, ssids: activeVlan.ssids.length, clients: activeVlan.clients })}
                    </Text>
                  </Stat>
                </Group>
                {numbersNote && <Text size="xs" c="dimmed">{numbersNote}</Text>}
              </>
            ) : (
              <Text size="sm" c="dimmed">{t('netplane.vlanFlow.inspector.select')}</Text>
            )}
            {oneSided.map((e) => (
              <Text key={e.id} size="xs" className="np-callout warn">
                {portLabel(devicesById, e.from_id, e.from_link)} ↔ {portLabel(devicesById, e.to_id, e.to_link)}: {t('netplane.topology.link.reportedBy', { device: deviceName(devicesById, e.reported_by!) })}
              </Text>
            ))}
          </Stack>
        </Card>

        <Card withBorder radius="md" p={0}>
          <CardHeader>
            <Title order={4} size="h5">{t('netplane.vlanFlow.findings.title', { count: findings.length || (unread.length > 0 && !anyRead(unread, devices) ? '—' : 0) })}</Title>
          </CardHeader>
          <div>
            {findings.map((f) => {
              const fk = findingKey(f);
              const isSel = activeFinding != null && findingKey(activeFinding) === fk;
              const desc = describeFinding(f, flow, state, devicesById);
              return (
                <AlertRow
                  key={fk}
                  severity={f.severity}
                  selected={isSel}
                  onClick={() => handleSelectFinding(f)}
                  badge={<FindingBadge finding={f} />}
                  title={<Text size="xs" fw={700}>{desc.shortLabel}</Text>}
                  subtitle={`${portLabel(devicesById, f.device_id, f.link)} ↔ ${portLabel(devicesById, f.peer_id, f.peer_link)}`}
                  subtitleMono
                  action={
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      component={Link}
                      to={vlanFlowPath({ mode: 'single', vlanId: f.vlans[0], findingKey: fk })}
                      onClick={(e) => e.stopPropagation()}
                    >
                      {t('netplane.vlanFlow.findings.focus')}
                    </Button>
                  }
                />
              );
            })}
            {findings.length === 0 && (
              <AlertRow>
                <Text size="sm" c="dimmed">{reading === 'read' ? t('netplane.vlanFlow.findings.none') : anyRead(unread, devices) ? t('netplane.reading.noProblems') : emptyText(unread, devices, '')}</Text>
              </AlertRow>
            )}
          </div>
        </Card>
      </div>
    </Stack>
  );
}
