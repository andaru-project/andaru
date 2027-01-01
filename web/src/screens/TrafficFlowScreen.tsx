import { Alert, Anchor, Badge, Button, Card, Group, NativeSelect, Paper, SegmentedControl, Select, Stack, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { ApiClient, ApiError, apiErrorMessage, fieldErrors } from '../api';
import { liveApply } from '../changes';
import { t } from '../i18n';
import { isIpv6Uplink, isUplink, parseIp, parsePrefix, prefixContains } from '../networkHelpers';
import { isTrafficProtocol, noteText, refDisplay, statusColor, statusLabel, stepDetail, stepTitle, trafficCodeText, trafficProtocols, verdictColor, verdictLabel } from '../trafficDisplay';
import type {
  Applies,
  Snapshot,
  TrafficChain,
  TrafficMode,
  TrafficNote,
  TrafficProtocol,
  TrafficSimulateRequest,
  TrafficSimulateResponse,
  TrafficStep,
} from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { ZoneBadge, ZonePill } from './ZoneBadge';

interface TrafficFlowScreenProps {
  api: ApiClient;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };

function hasSelectableTargets(simulation: TrafficSimulateResponse): boolean {
  return simulation.verdictCode !== 'label.dnsBlocked' && Boolean(simulation.targets && simulation.targets.length > 1);
}

interface LoadedContext {
  saved: Snapshot;
  liveVersion: string | null;
  liveStandby: boolean;
  hasUnapplied: boolean;
  liveSnapshot: Snapshot['value'] | null;
}

interface CompletedSimulation {
  response: TrafficSimulateResponse;
  versionLabel: string;
}

interface RenderedStep {
  step: TrafficStep;
  title: string;
  summary: string;
  detail?: string;
  decided?: { label: string; to: string };
}

function optional<T>(promise: Promise<T>, fallback: T): Promise<T> {
  return promise.catch((error) => {
    if (error instanceof ApiError && error.status === 401) throw error;
    return fallback;
  });
}

function normalizeConfigValue(raw: Record<string, unknown>): Snapshot['value'] {
  const value = raw as Partial<Snapshot['value']>;
  return {
    ...value,
    links: Array.isArray(value.links) ? value.links : [],
    segments: Array.isArray(value.segments) ? value.segments : [],
    zones: Array.isArray(value.zones) ? value.zones : [],
  };
}

function parseOptionalPort(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (!/^\d+$/.test(trimmed)) return 0; // let server return the catalogued 422 port error
  const n = Number(trimmed);
  return Number.isSafeInteger(n) && n <= 2147483647 ? n : 0;
}

// The segment where a packet enters, as far as the configuration says: the one of its interface if that is known, else the
// one whose network holds its source, or the one uplink. '' where it does not say, as for an IPv6 address that may be in a
// delegated network.
function ingressOf(source: string, enters: string | null, { segments, links, routes = [] }: Snapshot['value']): string {
  if (enters) {
    const link = links.find(({ name }) => name === enters);
    return segments.find((segment) => segment.link === link?.id)?.id ?? '';
  }
  const ip = parseIp(source);
  if (!ip) return '';
  const networks = [
    ...segments.flatMap(({ id, addressing }) => [...(addressing.ipv4.addresses ?? []), ...(addressing.ipv6.addresses ?? [])].map((network) => ({ id, network }))),
    ...routes.filter(({ enabled, target }) => enabled && target.kind === 'segment').map(({ target, destination }) => ({ id: target.id, network: destination })),
  ].flatMap(({ id, network }) => {
    const prefix = parsePrefix(network);
    return prefix && prefixContains(prefix, ip) ? [{ id, bits: prefix.bits }] : [];
  }).sort((a, b) => b.bits - a.bits);
  if (networks.length > 0) return networks[0].id;
  if (ip.family === 6 && segments.some(({ addressing }) => addressing.ipv6.mode === 'delegated')) return '';
  const linksById = new Map(links.map((link) => [link.id, link]));
  const uplinks = segments.filter((segment) => (ip.family === 6 ? isIpv6Uplink(segment) : isUplink(segment, linksById)));
  return uplinks.length === 1 ? uplinks[0].id : '';
}

function noteKey(note: TrafficNote): string {
  return `${note.code}:${JSON.stringify(note.params ?? {})}`;
}

function versionLabelFor(data: LoadedContext, mode: TrafficMode): string {
  return mode === 'live' && data.liveVersion
    ? t('traffic.source.live', { version: data.liveVersion })
    : t('traffic.source.saved', { version: data.saved.savedVersion });
}

function FlowStepCard({ item, index }: { item: RenderedStep; index: number }) {
  const { step, title, summary, detail, decided } = item;
  const color = statusColor(step.status);
  const label = statusLabel(step.status);
  const linkOnly = step.stage === 'ingress' || step.stage === 'routing';
  return (
    <Paper
      withBorder
      radius="md"
      p="sm"
      className={`traffic-flow-node traffic-flow-node--${step.status}`}
    >
      <Stack gap={6}>
        <Group justify="space-between" gap="xs" wrap="wrap">
          <Group gap={6} wrap="nowrap">
            <Badge size="xs" circle color={color} variant="filled" aria-hidden="true">{index + 1}</Badge>
            <Title order={4} size="sm" fw={600}>{title}</Title>
          </Group>
          <Group gap={4} wrap="nowrap">
            <Badge size="xs" color={color} variant="light">{label}</Badge>
            {step.isFirewall && <Badge size="xs" variant="filled" color="dark" tt="none">{t('common.thisFirewall')}</Badge>}
            {step.zone && <ZoneBadge name={step.zone.name} color={step.zone.color} />}
          </Group>
        </Group>
        <Text size="xs">{summary}</Text>
        {detail && <Text size="xs" c="dimmed" ff="monospace" className="traffic-flow-detail">{detail}</Text>}
        {decided && (
          <Text size="xs" c="dimmed">
            {linkOnly ? (
              <Anchor component={Link} to={decided.to} size="xs">{decided.label}</Anchor>
            ) : (
              <>
                {t(step.status === 'unknown' ? 'traffic.couldNotCheck' : 'traffic.decidedBy')}{' '}
                <Anchor component={Link} to={decided.to} size="xs">{decided.label}</Anchor>
              </>
            )}
          </Text>
        )}
      </Stack>
    </Paper>
  );
}

function VerdictSummaryCard({ completed, isMultiTarget }: { completed: CompletedSimulation; isMultiTarget: boolean }) {
  const { response: simulation, versionLabel } = completed;
  const lastOverallStep = simulation.steps.at(-1);
  const overallDecided = simulation.decidedBy && (!isMultiTarget || simulation.verdict === 'unknown' || simulation.decidedBy.collection === 'dns')
    ? refDisplay(simulation.decidedBy, simulation.chain, simulation.chain === 'input')
    : undefined;
  const overallUnknownReason = simulation.verdict === 'unknown' && lastOverallStep?.stage === 'verdict'
    ? trafficCodeText(lastOverallStep.code, lastOverallStep.params)
    : undefined;
  const showOverallFinal = !isMultiTarget && Boolean((simulation.finalTuple && simulation.finalTuple !== simulation.originalTuple) || simulation.finalNote);

  return (
    <Paper withBorder radius="md" p="md">
      <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
        <Stack gap={4}>
          <Group gap="xs" wrap="wrap">
            <Badge size="lg" color={verdictColor(simulation.verdict)} variant="filled">
              {verdictLabel(simulation.verdictCode)}
            </Badge>
            <Text size="sm" c="dimmed">{t('traffic.result.evaluated', { version: versionLabel })}</Text>
          </Group>
          {overallUnknownReason && <Text size="sm">{overallUnknownReason}</Text>}
          {isMultiTarget ? (
            <Text size="sm" ff="monospace">{simulation.target}</Text>
          ) : (
            <>
              {simulation.originalTuple && <Text size="sm" ff="monospace">{simulation.originalTuple}</Text>}
              {showOverallFinal && (
                <Text size="sm" ff="monospace" c="dimmed">
                  {t('traffic.result.final', { tuple: simulation.finalTuple ?? '' })}
                  {simulation.finalNote && ` ${noteText(simulation.finalNote)}`}
                </Text>
              )}
            </>
          )}
        </Stack>
        {overallDecided && (
          <Text size="sm">
            {t(simulation.verdict === 'unknown' ? 'traffic.couldNotCheck' : 'traffic.decidedBy')}{' '}
            <Anchor component={Link} to={overallDecided.to} fw={600}>{overallDecided.label}</Anchor>
          </Text>
        )}
      </Group>
    </Paper>
  );
}

function SimulationDetails({
  simulation,
  selectedTarget,
  onSelectTarget,
}: {
  simulation: TrafficSimulateResponse;
  selectedTarget: string;
  onSelectTarget(address: string): void;
}) {
  const targets = hasSelectableTargets(simulation) ? simulation.targets! : null;
  const activeTarget = targets
    ? targets.find((item) => item.address === selectedTarget) ?? targets[0]
    : null;

  const displayedSteps: TrafficStep[] = activeTarget
    ? [...simulation.steps.filter((s) => s.stage === 'dns'), ...activeTarget.steps]
    : simulation.steps;

  const displayedChain: TrafficChain = activeTarget ? activeTarget.chain : simulation.chain;

  // For multi-target domain responses, derive domain-level warnings by subtracting the primary trace's warnings
  // from response.warnings, then merge with the selected target's own warnings without duplicates.
  let displayedWarnings: TrafficNote[];
  if (activeTarget && targets) {
    const primaryTarget = targets.find((item) => item.originalTuple === simulation.originalTuple) ?? targets[0];
    const primaryKeys = new Set(primaryTarget.warnings.map(noteKey));
    const domainWarnings = simulation.warnings.filter((w) => !primaryKeys.has(noteKey(w)));
    const seen = new Set<string>();
    displayedWarnings = [];
    for (const note of [...domainWarnings, ...activeTarget.warnings]) {
      const key = noteKey(note);
      if (seen.has(key)) continue;
      seen.add(key);
      displayedWarnings.push(note);
    }
  } else {
    displayedWarnings = simulation.warnings;
  }

  const targetDecided = activeTarget?.decidedBy
    ? refDisplay(activeTarget.decidedBy, activeTarget.chain, activeTarget.chain === 'input')
    : undefined;

  const renderedSteps: RenderedStep[] = displayedSteps.map((step) => ({
    step,
    title: stepTitle(step, displayedChain),
    summary: trafficCodeText(step.code, step.params),
    detail: stepDetail(step),
    decided: step.ref ? refDisplay(step.ref, displayedChain, Boolean(step.isFirewall)) : undefined,
  }));

  const targetLastStep = activeTarget?.steps.at(-1);
  const targetUnknownReason = activeTarget?.verdict === 'unknown' && targetLastStep?.stage === 'verdict'
    ? trafficCodeText(targetLastStep.code, targetLastStep.params)
    : undefined;
  const showTargetFinal = Boolean(activeTarget && ((activeTarget.finalTuple && activeTarget.finalTuple !== activeTarget.originalTuple) || activeTarget.finalNote));

  return (
    <Stack gap="md">
      {targets && activeTarget && (
        <Card withBorder radius="md" p="sm">
          <Stack gap="xs">
            <Text size="sm" fw={600}>{t('traffic.result.targets', { count: targets.length })}</Text>
            <Group gap="xs" wrap="wrap">
              {targets.map((item) => {
                const active = activeTarget.address === item.address;
                return (
                  <Button
                    key={item.address}
                    size="xs"
                    variant={active ? 'filled' : 'default'}
                    aria-pressed={active}
                    onClick={() => onSelectTarget(item.address)}
                    rightSection={<Badge size="xs" color={verdictColor(item.verdict)} variant="filled">{verdictLabel(item.verdictCode)}</Badge>}
                  >
                    <Text span ff="monospace" size="xs">{item.address}</Text>
                  </Button>
                );
              })}
            </Group>
            <Group justify="space-between" align="flex-start" wrap="wrap" gap="xs">
              <Stack gap={2}>
                <Group gap="xs" wrap="wrap">
                  <Text size="xs" c="dimmed">{t('traffic.result.targetSelected', { address: activeTarget.address })}</Text>
                  <Badge size="xs" color={verdictColor(activeTarget.verdict)} variant="light">{verdictLabel(activeTarget.verdictCode)}</Badge>
                </Group>
                {targetUnknownReason && <Text size="xs">{targetUnknownReason}</Text>}
                {activeTarget.originalTuple && <Text size="xs" ff="monospace">{activeTarget.originalTuple}</Text>}
                {showTargetFinal && (
                  <Text size="xs" ff="monospace" c="dimmed">
                    {t('traffic.result.final', { tuple: activeTarget.finalTuple ?? '' })}
                    {activeTarget.finalNote && ` ${noteText(activeTarget.finalNote)}`}
                  </Text>
                )}
              </Stack>
              {targetDecided && (
                <Text size="xs">
                  {t(activeTarget.verdict === 'unknown' ? 'traffic.couldNotCheck' : 'traffic.decidedBy')}{' '}
                  <Anchor component={Link} to={targetDecided.to} size="xs" fw={600}>{targetDecided.label}</Anchor>
                </Text>
              )}
            </Group>
          </Stack>
        </Card>
      )}

      {displayedWarnings.length > 0 && (
        <Alert color="yellow" title={t('traffic.result.notes')}>
          <Stack gap={4}>
            {displayedWarnings.map((warning, idx) => (
              <Text key={`${warning.code}-${idx}`} size="sm">{noteText(warning)}</Text>
            ))}
          </Stack>
        </Alert>
      )}

      <Card withBorder radius="md" p="md" component="section" aria-labelledby="traffic-flow-diagram-heading">
        <Title id="traffic-flow-diagram-heading" order={3} size="h5" mb="sm">{t('traffic.result.diagram')}</Title>
        <ol className="traffic-flow-diagram">
          {renderedSteps.map((item, index) => (
            <li key={`${item.step.id}-${index}`} className="traffic-flow-item">
              <FlowStepCard item={item} index={index} />
              {index < renderedSteps.length - 1 && (
                <span className="traffic-flow-arrow" aria-hidden="true">→</span>
              )}
            </li>
          ))}
        </ol>
      </Card>
    </Stack>
  );
}

// Diagnostics traffic simulator: submits a hypothetical packet or domain to the engine and renders the returned trace.
export function TrafficFlowScreen({ api, onSessionLost }: TrafficFlowScreenProps) {
  const load = useCallback(async (): Promise<LoadedContext> => {
    const [saved, applies] = await Promise.all([
      api.config(),
      optional<Applies | null>(api.listApplies(), null),
    ]);

    const liveItem = applies ? liveApply(applies) : null;
    const liveVersion = liveItem?.savedVersion ?? null;
    const liveStandby = Boolean(liveItem?.standby);
    const hasUnapplied = applies?.unapplied ?? false;

    const liveSnapshot = liveVersion && !liveStandby && liveVersion !== saved.savedVersion && hasUnapplied
      ? await optional(api.version(liveVersion).then((detail) => normalizeConfigValue(detail.value)), null)
      : null;

    return { saved, liveVersion, liveStandby, hasUnapplied, liveSnapshot };
  }, [api]);

  const resource = useResource(load, onSessionLost);

  const [sourceMode, setSourceMode] = useState<TrafficMode>('saved');
  // A link from another page brings the packet (SimulateLink). It fills the form once, and the user starts the check.
  const [search] = useSearchParams();
  const [linked] = useState(() => ({ source: search.get('source'), destination: search.get('destination') ?? '', protocol: search.get('protocol'), port: search.get('port') ?? '', sourcePort: search.get('sourcePort') ?? '', enters: search.get('interface') }));
  const [ingressSegmentId, setIngressSegmentId] = useState('');
  const [protocol, setProtocol] = useState<TrafficProtocol>(isTrafficProtocol(linked.protocol) ? linked.protocol : 'tcp');
  const [srcIp, setSrcIp] = useState(linked.source ?? '');
  const [srcPort, setSrcPort] = useState(linked.sourcePort);
  const [destination, setDestination] = useState(linked.destination);
  const [dstPort, setDstPort] = useState(linked.source === null ? '443' : linked.port);
  const [icmpType, setIcmpType] = useState('echo-request');
  const [errors, setErrors] = useState(new Map<string, string>());
  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submittedRequest, setSubmittedRequest] = useState<Omit<TrafficSimulateRequest, 'mode'> | null>(null);
  const [completed, setCompleted] = useState<CompletedSimulation | null>(null);
  const [selectedTarget, setSelectedTarget] = useState('');
  const [probeStaleInSource, setProbeStaleInSource] = useState(false);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  const requestSeq = useRef(0);
  const protocolRef = useRef(protocol);

  const formRef = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)');
    if (invalid) {
      invalid.scrollIntoView?.({ block: 'nearest' });
      invalid.focus?.();
    }
  }, [errorFocusTick]);

  const data = resource.data;
  const canCompareLive = Boolean(data?.liveSnapshot);
  const effectiveSource: TrafficMode = canCompareLive ? sourceMode : 'saved';
  const activeConfig = data
    ? (effectiveSource === 'live' && data.liveSnapshot ? data.liveSnapshot : data.saved.value)
    : null;
  const activeVersionLabel = data ? versionLabelFor(data, effectiveSource) : '';

  const invalidateInFlight = useCallback(() => {
    requestSeq.current += 1;
    setSubmitting(false);
  }, []);

  const clearResult = useCallback(() => {
    requestSeq.current += 1;
    setSubmitting(false);
    setSubmittedRequest(null);
    setCompleted(null);
    setSelectedTarget('');
    setProbeStaleInSource(false);
    setSubmitError('');
    setErrors(new Map());
  }, []);

  const runSimulation = useCallback(async (mode: TrafficMode, body: Omit<TrafficSimulateRequest, 'mode'>) => {
    const seq = ++requestSeq.current;
    setSubmitting(true);
    setCompleted(null);
    setSubmitError('');
    setProbeStaleInSource(false);
    try {
      const result = await api.simulateTraffic({ ...body, mode });
      if (requestSeq.current !== seq) return;
      const evaluatedLabel = result.version
        ? t(result.mode === 'live' ? 'traffic.source.live' : 'traffic.source.saved', { version: result.version })
        : t(result.mode === 'live' ? 'traffic.source.liveCurrent' : 'traffic.source.savedCurrent');
      setErrors(new Map());
      setCompleted({ response: result, versionLabel: evaluatedLabel });
      const primaryTarget = hasSelectableTargets(result)
        ? (result.targets?.find((item) => item.originalTuple === result.originalTuple) ?? result.targets?.[0])
        : undefined;
      setSelectedTarget(primaryTarget ? primaryTarget.address : '');
    } catch (error) {
      if (requestSeq.current !== seq) return;
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      setCompleted(null);
      if (error instanceof ApiError && error.status === 422) {
        setSubmittedRequest(null);
        if (error.details.length > 0) {
          const visible = new Set(
            protocolRef.current === 'tcp' || protocolRef.current === 'udp'
              ? ['ingressSegmentId', 'protocol', 'srcIp', 'srcPort', 'destination', 'dstPort']
              : ['ingressSegmentId', 'protocol', 'srcIp', 'destination', 'icmpType'],
          );
          const mapped = fieldErrors(error, (path) => {
            const field = path.replace(/^\//, '');
            return visible.has(field) ? field : '';
          });
          const general = mapped.get('') ?? '';
          mapped.delete('');
          setErrors(mapped);
          if (mapped.size > 0) setErrorFocusTick((n) => n + 1);
          setSubmitError(general || (mapped.size === 0 ? apiErrorMessage(error) : ''));
          return;
        }
      }
      setErrors(new Map());
      setSubmitError(apiErrorMessage(error));
    } finally {
      if (requestSeq.current === seq) setSubmitting(false);
    }
  }, [api, onSessionLost]);

  function handleSourceChange(next: TrafficMode) {
    setSourceMode(next);
    setErrors(new Map());
    setSubmitError('');
    if (!submittedRequest || !data) return;
    const nextConfig = next === 'live' && data.liveSnapshot ? data.liveSnapshot : data.saved.value;
    if (!nextConfig.segments.some((s) => s.id === submittedRequest.ingressSegmentId)) {
      requestSeq.current += 1;
      setSubmitting(false);
      setCompleted(null);
      setProbeStaleInSource(true);
      return;
    }
    void runSimulation(next, submittedRequest);
  }

  const isPortProtocol = protocol === 'tcp' || protocol === 'udp';

  return (
    <Stack>
      <div>
        <Title order={2}>{t('traffic.title')}</Title>
        <Text c="dimmed">
          {t('traffic.intro')}
        </Text>
      </div>

      <Loaded resource={resource} what={t('traffic.what')}>
        {({ saved, liveVersion, liveStandby, hasUnapplied }) => {
          if (!activeConfig) return null;
          const zonesById = new Map(activeConfig.zones.map((z) => [z.id, z]));
          const linksById = new Map(activeConfig.links.map((l) => [l.id, l]));

          const segmentOptions = activeConfig.segments.map((seg) => {
            const link = linksById.get(seg.link);
            const zone = zonesById.get(seg.zone);
            const suffix = [zone?.name, link && link.name !== seg.name ? link.name : undefined, link && !link.enabled ? t('traffic.form.disabledSuffix') : undefined]
              .filter(Boolean)
              .join(' · ');
            return {
              value: seg.id,
              label: suffix ? t('traffic.form.segmentOption', { name: seg.name, suffix }) : seg.name,
            };
          });

          const selectedSegmentId = ingressSegmentId && activeConfig.segments.some((s) => s.id === ingressSegmentId)
            ? ingressSegmentId
            : linked.source === null ? (activeConfig.segments[0]?.id ?? '') : ingressOf(linked.source, linked.enters, activeConfig);

          function submit(event: FormEvent) {
            event.preventDefault();
            const body: Omit<TrafficSimulateRequest, 'mode'> = {
              ingressSegmentId: selectedSegmentId,
              protocol,
              srcIp: srcIp.trim(),
              srcPort: isPortProtocol ? parseOptionalPort(srcPort) : undefined,
              destination: destination.trim(),
              dstPort: isPortProtocol ? parseOptionalPort(dstPort) : undefined,
              icmpType: !isPortProtocol ? icmpType.trim() : undefined,
              resolveUpstream: true,
            };
            setSubmittedRequest(body);
            void runSimulation(effectiveSource, body);
          }

          let sourceLabel = activeVersionLabel;
          if (liveStandby) sourceLabel = t('traffic.source.standby', { version: saved.savedVersion });
          else if (liveVersion && !hasUnapplied) sourceLabel = t('traffic.source.both', { version: saved.savedVersion });
          const sourceSelector = canCompareLive ? (
            <SegmentedControl
              size="xs"
              aria-label={t('traffic.source.label')}
              value={effectiveSource}
              onChange={(value) => handleSourceChange(value === 'live' ? 'live' : 'saved')}
              data={[
                { value: 'saved', label: t('traffic.source.saved', { version: saved.savedVersion }) },
                { value: 'live', label: t('traffic.source.live', { version: liveVersion ?? '' }) },
              ]}
            />
          ) : (
            <Badge size="sm" variant="light" color="blue">
              {sourceLabel}
            </Badge>
          );

          if (activeConfig.segments.length === 0) {
            return (
              <Stack>
                <Group justify="flex-end">{sourceSelector}</Group>
                <Alert role="status" title={t('traffic.noSegments.title')}>
                  {t('traffic.noSegments.before')} <Anchor component={Link} to="/network/interfaces">{t('traffic.noSegments.link')}</Anchor> {t('traffic.noSegments.after')}
                </Alert>
              </Stack>
            );
          }

          return (
            <Stack>
              <Card withBorder radius="md" p="md">
                <form ref={formRef} onSubmit={submit} noValidate>
                  <Stack gap="sm">
                    <Group justify="space-between" align="center" wrap="wrap">
                      <Title order={3} size="h5">{t('traffic.form.title')}</Title>
                      {sourceSelector}
                    </Group>

                    <div className="traffic-flow-grid">
                      <Select
                        label={t('traffic.form.ingress')}
                        placeholder={t('traffic.form.ingress.placeholder')}
                        required
                        allowDeselect={false}
                        data={segmentOptions}
                        value={selectedSegmentId || null}
                        error={errors.get('ingressSegmentId')}
                        renderOption={({ option }) => {
                          const seg = activeConfig.segments.find((s) => s.id === option.value);
                          const link = seg ? linksById.get(seg.link) : undefined;
                          const zone = seg ? zonesById.get(seg.zone) : undefined;
                          return (
                            <Group gap="xs" wrap="wrap">
                              {zone && <ZonePill name={zone.name} color={zone.color} />}
                              <Text size="sm">{seg?.name ?? option.label}</Text>
                              {link && link.name !== seg?.name && <Text size="xs" c="dimmed" ff="monospace">{link.name}</Text>}
                              {link && !link.enabled && <Badge size="xs" color="gray" variant="light">{t('traffic.form.disabled')}</Badge>}
                            </Group>
                          );
                        }}
                        onChange={(value) => {
                          invalidateInFlight();
                          setIngressSegmentId(value ?? '');
                        }}
                      />
                      <NativeSelect
                        label={t('traffic.form.protocol')}
                        data={trafficProtocols.map((value) => ({ value, label: t(`traffic.protocol.${value}`) }))}
                        value={protocol}
                        error={errors.get('protocol')}
                        onChange={(event) => {
                          invalidateInFlight();
                          const next = event.currentTarget.value as TrafficProtocol;
                          protocolRef.current = next;
                          setProtocol(next);
                          if ((next === 'icmp' || next === 'icmpv6') && !icmpType.trim()) setIcmpType('echo-request');
                        }}
                      />
                    </div>

                    <div className="traffic-flow-grid">
                      <TextInput
                        classNames={mono}
                        label={t('traffic.form.srcIp')}
                        placeholder={t(protocol === 'icmpv6' ? 'traffic.form.srcIp.placeholderV6' : 'traffic.form.srcIp.placeholderV4')}
                        required
                        value={srcIp}
                        error={errors.get('srcIp')}
                        onChange={(event) => {
                          invalidateInFlight();
                          setSrcIp(event.currentTarget.value);
                        }}
                      />
                      {isPortProtocol ? (
                        <TextInput
                          classNames={mono}
                          label={t('traffic.form.srcPort')}
                          description={t('traffic.form.srcPort.description')}
                          placeholder="54321"
                          inputMode="numeric"
                          value={srcPort}
                          error={errors.get('srcPort')}
                          onChange={(event) => {
                            invalidateInFlight();
                            setSrcPort(event.currentTarget.value);
                          }}
                        />
                      ) : (
                        <TextInput
                          classNames={mono}
                          label={t(protocol === 'icmpv6' ? 'traffic.form.icmpv6Type' : 'traffic.form.icmpType')}
                          description={t('traffic.form.icmpType.description')}
                          placeholder={t('traffic.form.icmpType.placeholder')}
                          value={icmpType}
                          error={errors.get('icmpType')}
                          onChange={(event) => {
                            invalidateInFlight();
                            setIcmpType(event.currentTarget.value);
                          }}
                        />
                      )}
                    </div>

                    <div className="traffic-flow-grid">
                      <TextInput
                        classNames={mono}
                        label={t('traffic.form.dstIp')}
                        description={t('traffic.form.dstIp.description')}
                        placeholder={t(protocol === 'icmpv6' ? 'traffic.form.dstIp.placeholderV6' : 'traffic.form.dstIp.placeholderV4')}
                        required
                        value={destination}
                        error={errors.get('destination')}
                        onChange={(event) => {
                          invalidateInFlight();
                          setDestination(event.currentTarget.value);
                        }}
                      />
                      {isPortProtocol && (
                        <TextInput
                          classNames={mono}
                          label={t('traffic.form.dstPort')}
                          placeholder="443"
                          inputMode="numeric"
                          required
                          value={dstPort}
                          error={errors.get('dstPort')}
                          onChange={(event) => {
                            invalidateInFlight();
                            setDstPort(event.currentTarget.value);
                          }}
                        />
                      )}
                    </div>

                    <Group justify="flex-end" gap="xs">
                      {(submittedRequest || completed || probeStaleInSource || submitError) && (
                        <Button type="button" size="sm" variant="default" onClick={clearResult}>
                          {t('traffic.form.clear')}
                        </Button>
                      )}
                      <Button type="submit" size="sm" loading={submitting}>{t('traffic.form.simulate')}</Button>
                    </Group>
                  </Stack>
                </form>
              </Card>

              <div role="status" aria-live="polite">
                {submitError && (
                  <Alert color="red" title={t('traffic.result.errorTitle')}>
                    {submitError}
                  </Alert>
                )}

                {probeStaleInSource && (
                  <Alert color="yellow" title={t('traffic.stale.title')}>
                    {t('traffic.stale.text', { version: activeVersionLabel })}
                  </Alert>
                )}

                {completed && (
                  <VerdictSummaryCard
                    completed={completed}
                    isMultiTarget={hasSelectableTargets(completed.response)}
                  />
                )}
              </div>

              {completed && (
                <SimulationDetails
                  simulation={completed.response}
                  selectedTarget={selectedTarget}
                  onSelectTarget={setSelectedTarget}
                />
              )}
            </Stack>
          );
        }}
      </Loaded>
    </Stack>
  );
}
