import { Alert, Anchor, Badge, Button, Card, Group, NativeSelect, Paper, SegmentedControl, Select, Stack, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError } from '../api';
import { liveApply } from '../changes';
import { t } from '../i18n';
import { simulateTrafficFlow, validateProbe, type FlowStep, type FlowVerdict, type StepOutcome, type TrafficProbe, type TrafficProtocol } from '../trafficFlow';
import type { Applies, Lease6, LinkStatus, PrefixView, Session, Snapshot } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { ZoneBadge, ZonePill } from './ZoneBadge';

interface TrafficFlowScreenProps {
  api: ApiClient;
  session: Session;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };

const protocols: TrafficProtocol[] = ['tcp', 'udp', 'icmp', 'icmpv6'];

const outcomeColor: Record<StepOutcome, string> = {
  pass: 'blue',
  transform: 'violet',
  accept: 'green',
  drop: 'red',
  reject: 'orange',
  info: 'gray',
  warn: 'yellow',
};

const verdictColor: Record<FlowVerdict, string> = {
  accept: 'green',
  drop: 'red',
  reject: 'orange',
  no_route: 'red',
};

interface LoadedContext {
  saved: Snapshot;
  liveVersion: string | null;
  // The live generation is the standby configuration, which no saved version's declaration describes.
  liveStandby: boolean;
  hasUnapplied: boolean;
  liveSnapshot: Snapshot['value'] | null;
  liveLinks: LinkStatus[];
  liveLeases6: Lease6[] | null;
  livePrefixes: PrefixView | null;
  liveStatusVersionMismatch: boolean;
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
  if (!/^\d+$/.test(trimmed)) return Number.NaN;
  return Number(trimmed);
}

function FlowStepCard({ step, index }: { step: FlowStep; index: number }) {
  const color = outcomeColor[step.outcome];
  const label = t(`traffic.outcome.${step.outcome}`);
  return (
    <Paper
      withBorder
      radius="md"
      p="sm"
      className={`traffic-flow-node traffic-flow-node--${step.outcome}`}
    >
      <Stack gap={6}>
        <Group justify="space-between" gap="xs" wrap="wrap">
          <Group gap={6} wrap="nowrap">
            <Badge size="xs" circle color={color} variant="filled">{index + 1}</Badge>
            <Text size="sm" fw={600}>{step.title}</Text>
          </Group>
          <Group gap={4} wrap="nowrap">
            <Badge size="xs" color={color} variant="light">{label}</Badge>
            {step.isFirewall && <Badge size="xs" variant="filled" color="dark" tt="none">{t('common.thisFirewall')}</Badge>}
            {step.zone && <ZoneBadge name={step.zone.name} color={step.zone.color} />}
          </Group>
        </Group>
        <Text size="xs">{step.summary}</Text>
        {step.detail && <Text size="xs" c="dimmed" ff="monospace" className="traffic-flow-detail">{step.detail}</Text>}
        {step.decidedBy && (
          <Text size="xs" c="dimmed">
            {t('traffic.decidedBy')}{' '}
            <Anchor component={Link} to={step.decidedBy.to} size="xs">{step.decidedBy.label}</Anchor>
          </Text>
        )}
      </Stack>
    </Paper>
  );
}

// Diagnostics traffic simulator: traces a hypothetical packet through NAT, routing, and firewall rules without sending traffic.
export function TrafficFlowScreen({ api, session, onSessionLost }: TrafficFlowScreenProps) {
  const canReadStatus = session.capabilities.includes('status.read');

  const load = useCallback(async (): Promise<LoadedContext> => {
    let saved!: Snapshot;
    let applies: Applies | null = null;
    let liveLinks: LinkStatus[] = [];
    let liveLeases6: Lease6[] | null = null;
    let livePrefixes: PrefixView | null = null;
    let liveStatusVersionMismatch = false;

    for (let attempt = 0; attempt < 2; attempt++) {
      [saved, applies, liveLinks, liveLeases6, livePrefixes] = await Promise.all([
        api.config(),
        optional(api.listApplies(), null),
        canReadStatus ? optional(api.links().then((res) => res.items), []) : Promise.resolve([]),
        canReadStatus ? optional(api.leases().then((res) => res.v6), null) : Promise.resolve(null),
        canReadStatus ? optional(api.prefixes(), null) : Promise.resolve(null),
      ]);
      if (!canReadStatus || !applies) break;
      const appliesAfter = await optional(api.listApplies(), null);
      if (!appliesAfter || appliesAfter.pointers.live === applies.pointers.live) break;
      if (attempt === 1) liveStatusVersionMismatch = true;
    }

    const liveItem = applies ? liveApply(applies) : null;
    const liveVersion = liveItem?.savedVersion ?? null;
    const liveStandby = Boolean(liveItem?.standby);
    const hasUnapplied = applies?.unapplied ?? false;

    const liveSnapshot = liveVersion && !liveStandby && liveVersion !== saved.savedVersion && hasUnapplied
      ? await optional(api.version(liveVersion).then((detail) => normalizeConfigValue(detail.value)), null)
      : null;

    return { saved, liveVersion, liveStandby, hasUnapplied, liveSnapshot, liveLinks, liveLeases6, livePrefixes, liveStatusVersionMismatch };
  }, [api, canReadStatus]);

  const resource = useResource(load, onSessionLost);

  const [sourceMode, setSourceMode] = useState<'saved' | 'live'>('saved');
  const [ingressSegmentId, setIngressSegmentId] = useState('');
  const [protocol, setProtocol] = useState<TrafficProtocol>('tcp');
  const [srcIp, setSrcIp] = useState('');
  const [srcPort, setSrcPort] = useState('');
  const [dstIp, setDstIp] = useState('');
  const [dstPort, setDstPort] = useState('443');
  const [icmpType, setIcmpType] = useState('echo-request');
  const [errors, setErrors] = useState(new Map<string, string>());
  const [submittedProbe, setSubmittedProbe] = useState<TrafficProbe | null>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);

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
  const effectiveSource = canCompareLive ? sourceMode : 'saved';
  const activeConfig = useMemo(
    () => (data ? (effectiveSource === 'live' && data.liveSnapshot ? data.liveSnapshot : data.saved.value) : null),
    [data, effectiveSource],
  );
  const activeVersionLabel = data
    ? (effectiveSource === 'live' && data.liveVersion ? t('traffic.source.live', { version: data.liveVersion }) : t('traffic.source.saved', { version: data.saved.savedVersion }))
    : '';

  const { simulation, probeStaleInSource } = useMemo(() => {
    if (!submittedProbe || !activeConfig || !data) return { simulation: null, probeStaleInSource: false };
    if (validateProbe(submittedProbe, activeConfig).size > 0) {
      return { simulation: null, probeStaleInSource: true };
    }
    return {
      simulation: simulateTrafficFlow(submittedProbe, activeConfig, data.liveLinks, {
        evaluatingSavedDiffersFromLive: effectiveSource === 'saved' && (canCompareLive || data.liveStandby),
        liveLeases6: data.liveLeases6 ?? undefined,
        livePrefixes: data.livePrefixes ?? undefined,
        liveStatusVersionMismatch: data.liveStatusVersionMismatch,
      }),
      probeStaleInSource: false,
    };
  }, [submittedProbe, activeConfig, data, effectiveSource, canCompareLive]);

  const isPortProtocol = protocol === 'tcp' || protocol === 'udp';

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('traffic.title')}</Title>
          <Text c="dimmed">
            {t('traffic.intro')}
          </Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('common.refresh')}</Button>
      </Group>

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
            : (activeConfig.segments[0]?.id ?? '');

          function submit(event: FormEvent) {
            event.preventDefault();
            if (!activeConfig) return;
            const probe: TrafficProbe = {
              ingressSegmentId: selectedSegmentId,
              protocol,
              srcIp: srcIp.trim(),
              srcPort: isPortProtocol ? parseOptionalPort(srcPort) : undefined,
              dstIp: dstIp.trim(),
              dstPort: isPortProtocol ? parseOptionalPort(dstPort) : undefined,
              icmpType: !isPortProtocol ? icmpType.trim() : undefined,
            };
            const found = validateProbe(probe, activeConfig);
            setErrors(found);
            if (found.size > 0) {
              setSubmittedProbe(null);
              setErrorFocusTick((n) => n + 1);
              return;
            }
            setSubmittedProbe(probe);
          }

          let sourceLabel = activeVersionLabel;
          if (liveStandby) sourceLabel = t('traffic.source.standby', { version: saved.savedVersion });
          else if (liveVersion && !hasUnapplied) sourceLabel = t('traffic.source.both', { version: saved.savedVersion });
          const sourceSelector = canCompareLive ? (
            <SegmentedControl
              size="xs"
              aria-label={t('traffic.source.label')}
              value={effectiveSource}
              onChange={(value) => setSourceMode(value === 'live' ? 'live' : 'saved')}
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
                {activeConfig.pfblockerng?.ipLists?.some((l) => l.enabled) && <Text size="sm" c="dimmed">{t('traffic.pfbLists')}</Text>}
              </Stack>
            );
          }

          return (
            <Stack>
              {/* The lists' addresses are in the firewall, not in the configuration this traces. */}
              {activeConfig.pfblockerng?.ipLists?.some((l) => l.enabled) && <Text size="sm" c="dimmed">{t('traffic.pfbLists')}</Text>}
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
                        onChange={(value) => setIngressSegmentId(value ?? '')}
                      />
                      <NativeSelect
                        label={t('traffic.form.protocol')}
                        data={protocols.map((value) => ({ value, label: t(`traffic.protocol.${value}`) }))}
                        value={protocol}
                        error={errors.get('protocol')}
                        onChange={(event) => {
                          const next = event.currentTarget.value as TrafficProtocol;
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
                        onChange={(event) => setSrcIp(event.currentTarget.value)}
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
                          onChange={(event) => setSrcPort(event.currentTarget.value)}
                        />
                      ) : (
                        <TextInput
                          classNames={mono}
                          label={t(protocol === 'icmpv6' ? 'traffic.form.icmpv6Type' : 'traffic.form.icmpType')}
                          description={t('traffic.form.icmpType.description')}
                          placeholder={t('traffic.form.icmpType.placeholder')}
                          value={icmpType}
                          onChange={(event) => setIcmpType(event.currentTarget.value)}
                        />
                      )}
                    </div>

                    <div className="traffic-flow-grid">
                      <TextInput
                        classNames={mono}
                        label={t('traffic.form.dstIp')}
                        placeholder={protocol === 'icmpv6' ? '2606:4700:4700::1111' : '1.1.1.1'}
                        required
                        value={dstIp}
                        error={errors.get('dstIp')}
                        onChange={(event) => setDstIp(event.currentTarget.value)}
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
                          onChange={(event) => setDstPort(event.currentTarget.value)}
                        />
                      )}
                    </div>

                    <Group justify="flex-end" gap="xs">
                      {submittedProbe && (
                        <Button
                          type="button"
                          size="sm"
                          variant="default"
                          onClick={() => {
                            setSubmittedProbe(null);
                            setErrors(new Map());
                          }}
                        >
                          {t('traffic.form.clear')}
                        </Button>
                      )}
                      <Button type="submit" size="sm">{t('traffic.form.simulate')}</Button>
                    </Group>
                  </Stack>
                </form>
              </Card>

              <div role="status" aria-live="polite">
                {probeStaleInSource && (
                  <Alert color="yellow" title={t('traffic.stale.title')}>
                    {t('traffic.stale.text', { version: activeVersionLabel })}
                  </Alert>
                )}

                {simulation && (
                  <Stack gap="md">
                    <Paper withBorder radius="md" p="md">
                      <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
                        <Stack gap={4}>
                          <Group gap="xs" wrap="wrap">
                            <Badge size="lg" color={verdictColor[simulation.verdict]} variant="filled">
                              {simulation.verdictLabel}
                            </Badge>
                            <Text size="sm" c="dimmed">{t('traffic.result.evaluated', { version: activeVersionLabel })}</Text>
                          </Group>
                          <Text size="sm" ff="monospace">{simulation.originalTuple}</Text>
                          {simulation.finalTuple !== simulation.originalTuple && (
                            <Text size="sm" ff="monospace" c="dimmed">{t('traffic.result.final', { tuple: simulation.finalTuple })}</Text>
                          )}
                        </Stack>
                        {simulation.decidedBy && (
                          <Text size="sm">
                            {t('traffic.decidedBy')}{' '}
                            <Anchor component={Link} to={simulation.decidedBy.to} fw={600}>{simulation.decidedBy.label}</Anchor>
                          </Text>
                        )}
                      </Group>
                    </Paper>

                    {simulation.warnings.length > 0 && (
                      <Alert color="yellow" title={t('traffic.result.notes')}>
                        <Stack gap={4}>
                          {simulation.warnings.map((warning) => (
                            <Text key={warning} size="sm">{warning}</Text>
                          ))}
                        </Stack>
                      </Alert>
                    )}

                    <Card withBorder radius="md" p="md" component="section" aria-labelledby="traffic-flow-diagram-heading">
                      <Title id="traffic-flow-diagram-heading" order={3} size="h5" mb="sm">{t('traffic.result.diagram')}</Title>
                      <ol className="traffic-flow-diagram">
                        {simulation.steps.map((step, index) => (
                          <li key={step.stage} className="traffic-flow-item">
                            <FlowStepCard step={step} index={index} />
                            {index < simulation.steps.length - 1 && (
                              <span className="traffic-flow-arrow" aria-hidden="true">→</span>
                            )}
                          </li>
                        ))}
                      </ol>
                    </Card>

                    <Card withBorder radius="md" p="md" component="section" aria-labelledby="traffic-flow-trace-heading">
                      <Title id="traffic-flow-trace-heading" order={3} size="h5" mb="xs">{t('traffic.result.trace')}</Title>
                      <ol className="traffic-flow-list">
                        {simulation.steps.map((step) => (
                          <li key={step.stage}>
                            <strong>{t('traffic.result.stepTitle', { title: step.title })}</strong> {step.summary}
                            {step.detail && <> (<Text span ff="monospace" size="xs" inherit>{step.detail}</Text>)</>}
                            {step.decidedBy && (
                              <> — <Anchor component={Link} to={step.decidedBy.to} size="sm">{step.decidedBy.label}</Anchor></>
                            )}
                          </li>
                        ))}
                      </ol>
                    </Card>
                  </Stack>
                )}
              </div>
            </Stack>
          );
        }}
      </Loaded>
    </Stack>
  );
}
