import {
  Alert, Anchor, Badge, Button, Checkbox, Fieldset, Group, Loader, Paper, SegmentedControl, Select, Stack, Switch, Table, Text, TextInput, Title,
} from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, apiErrorMessage, saveFailure } from '../api';
import { newRowKey } from '../dhcpEdit';
import { bytes } from '../format';
import type { LeaseView, SavedObject, Session, Snapshot, UpnpService, UpnpStatus } from '../types';
import {
  checkUpnp, isUpnpExternal, isUpnpListener, upnpDraftOf, upnpErrors, upnpPayload, type UpnpAddressMode, type UpnpDraft, type UpnpRuleDraft,
} from '../upnpEdit';
import { useConnected, useResource, useVisiblePoll } from '../useResource';

interface UpnpScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };
const statusPollMilliseconds = 15_000;

export function UpnpScreen({ api, session, onSaved, onSessionLost }: UpnpScreenProps) {
  const connected = useConnected();
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('status.read');
  const canClear = session.capabilities.includes('configuration.apply');

  const load = useCallback(async () => {
    const [snapshot, upnp] = await Promise.all([api.config(), api.upnp()]);
    return { snapshot, upnp };
  }, [api]);
  const resource = useResource(load, onSessionLost);

  const loadStatus = useCallback(async (): Promise<{ status: UpnpStatus; leases: LeaseView } | null> => {
    if (!canReadStatus) return null;
    // Lease host names say who holds a mapping; without them the address still does.
    const [status, leases] = await Promise.all([api.upnpStatus(), api.leases().catch((): LeaseView => ({ v4: [], v6: [] }))]);
    return { status, leases };
  }, [api, canReadStatus]);
  const statusResource = useResource(loadStatus, onSessionLost);
  useVisiblePoll(statusResource.refresh, statusPollMilliseconds, canReadStatus);

  const [seen, setSeen] = useState<{ snapshot: Snapshot; upnp: SavedObject<UpnpService> | null } | undefined>();
  const [saved, setSaved] = useState<SavedObject<UpnpService> | null | undefined>();
  const [draft, setDraft] = useState<UpnpDraft | null>(null);
  const [dirty, setDirty] = useState(false);
  const [configuring, setConfiguring] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [clearMessage, setClearMessage] = useState<{ color: string; text: string } | null>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const formRef = useRef<HTMLFormElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errorFocusTick]);

  if (resource.data !== seen && !busy) {
    setSeen(resource.data);
    if (resource.data && !dirty) {
      setSaved(undefined);
      setDraft(null);
    }
  }

  if (!resource.data) {
    return resource.error
      ? <Alert color="red" role="alert" title="UPnP request failed">{resource.error}</Alert>
      : <Loader aria-label="Loading UPnP" />;
  }

  const { snapshot } = resource.data;
  const current = saved === undefined ? resource.data.upnp : saved;
  const version = current?.version ?? '0';
  const { segments, links, zones } = snapshot.value;
  const active = draft ?? upnpDraftOf(current?.value, segments, links);
  const zoneName = new Map(zones.map((z) => [z.id, z.name]));
  const externals = segments.filter((s) => isUpnpExternal(s, links) || s.id === active.externalSegment);
  const listeners = segments.filter((s) => isUpnpListener(s, links) || active.listenSegments.includes(s.id));
  const showForm = Boolean(current) || configuring;
  const noManagement = !snapshot.value.management?.segment;

  const patch = (change: Partial<UpnpDraft>) => {
    setDraft({ ...active, ...change });
    setDirty(true);
  };
  const patchRule = (i: number, change: Partial<UpnpRuleDraft>) => patch({ acl: active.acl.map((r, j) => (j === i ? { ...r, ...change } : r)) });
  const moveRule = (i: number, by: number) => {
    const acl = [...active.acl];
    [acl[i], acl[i + by]] = [acl[i + by], acl[i]];
    patch({ acl });
  };

  function reset() {
    setDraft(null);
    setDirty(false);
    setErrors(new Map());
    setFailure('');
    if (!current) setConfiguring(false);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || busy) return;
    const found = checkUpnp(active);
    if (found.size > 0) {
      setErrors(found);
      setFailure('');
      setErrorFocusTick((n) => n + 1);
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const result = await api.saveUpnp(upnpPayload(active), version);
      if (!mounted.current) return;
      setSaved(result);
      setDraft(null);
      setDirty(false);
      setConfiguring(false);
      onSaved();
      void resource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!mounted.current) return;
      const fields = upnpErrors(error);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, 'UPnP service'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  async function clearMappings() {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    setClearing(true);
    setClearMessage(null);
    try {
      await api.clearUpnpMappings();
      if (!mounted.current) return;
      setClearMessage({ color: 'green', text: 'Every mapping was cleared. Clients that still need theirs will ask again.' });
      void statusResource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!mounted.current) return;
      setClearMessage({ color: 'red', text: apiErrorMessage(error) });
    } finally {
      if (mounted.current) {
        setClearing(false);
        setConfirmClear(false);
      }
    }
  }

  const status = statusResource.data?.status;
  const hostnames = new Map((statusResource.data?.leases.v4 ?? []).filter((l) => l.hostname).map((l) => [l.address, l.hostname]));
  const segmentLabel = (id: string) => {
    const s = segments.find((x) => x.id === id);
    return s ? `${s.name} (${zoneName.get(s.zone) ?? s.zone})` : id;
  };

  return (
    <Stack className="details">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Group gap="xs" align="center">
            <Title order={2}>UPnP &amp; NAT-PMP</Title>
            {current?.value.enabled ? <Badge variant="dot" color="green">Enabled</Badge>
              : current ? <Badge variant="dot" color="gray">Disabled</Badge>
                : configuring ? <Badge variant="dot" color="blue">Configuring</Badge>
                  : <Badge variant="dot" color="gray">Off</Badge>}
          </Group>
          <Text c="dimmed">Let LAN clients open their own IPv4 port forwards on one uplink, within the access rules below.</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void statusResource.reload(); }}>Refresh</Button>
      </Group>

      {resource.error && connected && <Alert color="red" role="alert" title="UPnP request failed">{resource.error}</Alert>}
      {dirty && current && seen?.upnp && seen.upnp.version !== version && (
        <Alert color="yellow" role="status" title="Saved UPnP settings changed elsewhere">
          A newer saved version exists while you have unsaved edits. Click Reset to load it.
        </Alert>
      )}

      {!showForm ? (
        <Paper component="section" withBorder p="md" aria-labelledby="upnp-off">
          <Stack gap="sm" align="flex-start">
            <Title order={3} size="h5" id="upnp-off">UPnP and NAT-PMP are off</Title>
            <Text size="sm" c="dimmed">
              Games, consoles and peer-to-peer applications ask the firewall to forward ports to them. Only the clients and ports you allow get a mapping.
            </Text>
            {canWrite && <Button onClick={() => { setConfiguring(true); setDraft(upnpDraftOf(null, segments, links)); setDirty(true); }}>Set up UPnP &amp; NAT-PMP</Button>}
          </Stack>
        </Paper>
      ) : (
        <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
          <Stack>
            {!current && <Text size="sm" c="dimmed">Saving adds the service to the draft configuration. Nothing changes until applied.</Text>}
            {failure && <Alert color="red" role="alert" title="The UPnP service was not saved">{failure}</Alert>}
            {noManagement && active.enabled && (
              <Alert color="yellow" role="status" title="A management segment is required">
                UPnP and NAT-PMP need the packet filter, which runs once a management segment is set.
              </Alert>
            )}
            <Fieldset variant="unstyled" disabled={!canWrite || busy}>
              <Stack>
                <Paper component="section" withBorder p="md" aria-labelledby="upnp-service">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="upnp-service">Service</Title>
                    <Switch label="Enable UPnP & NAT-PMP" checked={active.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
                    <Group gap="lg" wrap="wrap">
                      <Switch label="UPnP IGD" description="SSDP discovery and port mapping (Windows, consoles, most games)" checked={active.upnp} onChange={(e) => patch({ upnp: e.currentTarget.checked })} />
                      <Switch label="NAT-PMP and PCP" description="Apple devices and many BitTorrent clients" checked={active.natpmp} onChange={(e) => patch({ natpmp: e.currentTarget.checked })} />
                    </Group>
                    {errors.get('upnp') && <Text size="xs" className="error-text">{errors.get('upnp')}</Text>}
                    <Switch
                      label="Secure mode"
                      description="A client may map ports only to its own address. Turn off only if clients map ports for other hosts."
                      checked={active.secureMode}
                      onChange={(e) => patch({ secureMode: e.currentTarget.checked })}
                    />
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="upnp-interfaces">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="upnp-interfaces">Interfaces</Title>
                    <Select
                      label="External uplink"
                      description="Ports are opened on this uplink. Only IPv4 uplinks (static gateway, DHCP or PPPoE) are listed."
                      placeholder={externals.length === 0 ? 'No IPv4 uplink' : 'Choose an uplink'}
                      data={externals.map((s) => ({ value: s.id, label: segmentLabel(s.id) }))}
                      value={active.externalSegment || null}
                      error={errors.get('externalSegment')}
                      onChange={(value) => patch({ externalSegment: value ?? '' })}
                      allowDeselect={false}
                    />
                    <Stack gap={4}>
                      <Text size="sm" fw={500}>Listen on</Text>
                      <Text size="xs" c="dimmed">LAN segments whose clients may ask. Each needs a static IPv4 address; uplinks are never offered.</Text>
                      {listeners.length === 0 && (
                        <Text size="sm" c="dimmed">No LAN segment has a static IPv4 address. Configure one on <Anchor component={Link} to="/network/interfaces">Interfaces</Anchor>.</Text>
                      )}
                      {listeners.map((s) => (
                        <Checkbox
                          key={s.id}
                          label={segmentLabel(s.id)}
                          checked={active.listenSegments.includes(s.id)}
                          onChange={(e) => patch({
                            listenSegments: e.currentTarget.checked ? [...active.listenSegments, s.id] : active.listenSegments.filter((id) => id !== s.id),
                          })}
                        />
                      ))}
                      {errors.get('listenSegments') && <Text size="xs" className="error-text">{errors.get('listenSegments')}</Text>}
                    </Stack>
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="upnp-external">
                  <Stack gap="sm">
                    <Title order={3} size="h5" id="upnp-external">External address and bandwidth</Title>
                    <SegmentedControl
                      aria-label="External address"
                      value={active.addressMode}
                      onChange={(value) => patch({ addressMode: value as UpnpAddressMode })}
                      data={[
                        { value: 'interface', label: "Uplink's own" },
                        { value: 'override', label: 'Override' },
                        { value: 'stun', label: 'Learn with STUN' },
                      ]}
                    />
                    <Text size="xs" c="dimmed">
                      miniupnpd maps no port while the uplink holds a private address. Behind another router, give the public address or a STUN server that learns it.
                    </Text>
                    {errors.get('externalAddress') && active.addressMode !== 'override' && <Text size="xs" className="error-text">{errors.get('externalAddress')}</Text>}
                    {errors.get('stun') && <Text size="xs" className="error-text">{errors.get('stun')}</Text>}
                    {active.addressMode === 'override' && (
                      <TextInput label="Public IPv4 address" classNames={mono} placeholder="203.0.113.10" value={active.externalAddress}
                        error={errors.get('externalAddress')} onChange={(e) => patch({ externalAddress: e.currentTarget.value })} />
                    )}
                    {active.addressMode === 'stun' && (
                      <Group align="flex-start" grow wrap="wrap">
                        <TextInput label="STUN server" classNames={mono} placeholder="stun.example.net" value={active.stunHost}
                          error={errors.get('stun/host')} onChange={(e) => patch({ stunHost: e.currentTarget.value })} />
                        <TextInput label="STUN port" classNames={mono} placeholder="3478" value={active.stunPort}
                          error={errors.get('stun/port')} onChange={(e) => patch({ stunPort: e.currentTarget.value })} />
                      </Group>
                    )}
                    <Group align="flex-start" grow wrap="wrap">
                      <TextInput label="Download (kbit/s)" description="Reported to clients; shapes nothing" classNames={mono} inputMode="numeric"
                        value={active.downloadKbps} error={errors.get('downloadKbps')} onChange={(e) => patch({ downloadKbps: e.currentTarget.value })} />
                      <TextInput label="Upload (kbit/s)" description="Reported to clients; shapes nothing" classNames={mono} inputMode="numeric"
                        value={active.uploadKbps} error={errors.get('uploadKbps')} onChange={(e) => patch({ uploadKbps: e.currentTarget.value })} />
                    </Group>
                  </Stack>
                </Paper>

                <Paper component="section" withBorder p="md" aria-labelledby="upnp-acl">
                  <Stack gap="sm">
                    <Group justify="space-between" align="flex-end" wrap="wrap">
                      <div>
                        <Title order={3} size="h5" id="upnp-acl">Access rules</Title>
                        <Text size="xs" c="dimmed">First match wins; anything no rule allows is denied. Allowed mappings use external ports 1024-65535 only.</Text>
                      </div>
                      {canWrite && (
                        <Button size="compact-xs" variant="light" disabled={active.acl.length >= 64}
                          onClick={() => patch({ acl: [...active.acl, { key: newRowKey(), action: 'allow', address: '', ports: '1024-65535', description: '' }] })}>
                          Add rule
                        </Button>
                      )}
                    </Group>
                    {errors.get('acl') && <Text size="xs" className="error-text">{errors.get('acl')}</Text>}
                    {active.acl.length === 0 && <Text size="sm" c="dimmed">No rules: every request is denied.</Text>}
                    {active.acl.map((rule, i) => (
                      <Group key={rule.key} align="flex-start" gap="xs" wrap="wrap" className="dhcp-repeat-row">
                        <SegmentedControl size="xs" mt={i === 0 ? 24 : 0} aria-label={`Rule ${i + 1} action`} value={rule.action}
                          onChange={(value) => patchRule(i, { action: value as 'allow' | 'deny' })}
                          data={[{ value: 'allow', label: 'Allow' }, { value: 'deny', label: 'Deny' }]} />
                        <TextInput className="grow" classNames={mono} label={i === 0 ? 'Internal network' : undefined} aria-label={`Rule ${i + 1} internal network`}
                          placeholder="192.168.1.0/24" value={rule.address} error={errors.get(`acl/${i}/address`)}
                          onChange={(e) => patchRule(i, { address: e.currentTarget.value })} />
                        <TextInput classNames={mono} label={i === 0 ? 'Internal ports' : undefined} aria-label={`Rule ${i + 1} internal ports`}
                          placeholder="1024-65535" value={rule.ports} error={errors.get(`acl/${i}/ports`)}
                          onChange={(e) => patchRule(i, { ports: e.currentTarget.value })} />
                        <TextInput className="grow" label={i === 0 ? 'Description' : undefined} aria-label={`Rule ${i + 1} description`}
                          value={rule.description ?? ''} error={errors.get(`acl/${i}/description`)}
                          onChange={(e) => patchRule(i, { description: e.currentTarget.value })} />
                        {canWrite && (
                          <Group gap={4} mt={i === 0 ? 28 : 6}>
                            <Button size="compact-xs" variant="subtle" aria-label={`Move rule ${i + 1} up`} disabled={i === 0} onClick={() => moveRule(i, -1)}>Up</Button>
                            <Button size="compact-xs" variant="subtle" aria-label={`Move rule ${i + 1} down`} disabled={i === active.acl.length - 1} onClick={() => moveRule(i, 1)}>Down</Button>
                            <Button size="compact-xs" variant="subtle" color="red" aria-label={`Remove rule ${i + 1}`}
                              onClick={() => patch({ acl: active.acl.filter((_, j) => j !== i) })}>Remove</Button>
                          </Group>
                        )}
                      </Group>
                    ))}
                  </Stack>
                </Paper>
              </Stack>
            </Fieldset>
            {canWrite && (
              <Group justify="flex-end" gap="xs">
                {(dirty || !current) && <Button variant="default" disabled={busy} onClick={reset}>{current ? 'Reset' : 'Cancel'}</Button>}
                <Button type="submit" loading={busy} disabled={Boolean(current) && !dirty}>Save</Button>
              </Group>
            )}
          </Stack>
        </form>
      )}

      {canReadStatus && (
        <Paper component="section" withBorder p="md" aria-labelledby="upnp-mappings">
          <Stack gap="sm">
            <Group justify="space-between" align="center" wrap="wrap">
              <Group gap="xs">
                <Title order={3} size="h5" id="upnp-mappings">Active mappings</Title>
                {status && (status.serviceActive
                  ? <Badge size="sm" variant="light" color="green">Running</Badge>
                  : <Badge size="sm" variant="light" color="gray">Stopped</Badge>)}
              </Group>
              {canClear && status?.serviceActive && (
                <Group gap="xs">
                  {confirmClear && <Button size="xs" variant="default" disabled={clearing} onClick={() => setConfirmClear(false)}>Keep mappings</Button>}
                  <Button size="xs" color="red" variant={confirmClear ? 'filled' : 'light'} loading={clearing} onClick={() => void clearMappings()}>
                    {confirmClear ? 'Clear every mapping' : 'Clear all mappings…'}
                  </Button>
                </Group>
              )}
            </Group>
            {confirmClear && <Text size="sm">miniupnpd restarts and drops every mapping. A single mapping cannot be removed on its own; clients that still need theirs ask again.</Text>}
            {clearMessage && <Alert color={clearMessage.color} role="status" withCloseButton onClose={() => setClearMessage(null)}>{clearMessage.text}</Alert>}
            {statusResource.error && <Alert color="red" role="alert" title="Mappings unavailable">{statusResource.error}</Alert>}
            {!status ? (
              !statusResource.error && <Loader size="sm" aria-label="Loading mappings" />
            ) : !status.serviceActive ? (
              <Text size="sm" c="dimmed">miniupnpd is not running. It starts once an enabled UPnP service is applied.</Text>
            ) : status.mappings.length === 0 ? (
              <Text size="sm" c="dimmed">No client holds a mapping.</Text>
            ) : (
              <Table.ScrollContainer minWidth={640}>
                <Table striped aria-label="Active mappings">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Protocol</Table.Th>
                      <Table.Th>External port</Table.Th>
                      <Table.Th>Client</Table.Th>
                      <Table.Th>Internal port</Table.Th>
                      <Table.Th>Description</Table.Th>
                      <Table.Th>Traffic</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {status.mappings.map((m) => (
                      <Table.Tr key={`${m.protocol}/${m.externalPort}`}>
                        <Table.Td>{m.protocol.toUpperCase()}</Table.Td>
                        <Table.Td ff="monospace">{m.externalPort}</Table.Td>
                        <Table.Td>
                          <Text size="sm" ff="monospace">{m.internalAddress}</Text>
                          {hostnames.get(m.internalAddress) && <Text size="xs" c="dimmed">{hostnames.get(m.internalAddress)}</Text>}
                        </Table.Td>
                        <Table.Td ff="monospace">{m.internalPort}</Table.Td>
                        <Table.Td>{m.description || <Text span size="sm" c="dimmed">None</Text>}</Table.Td>
                        <Table.Td>{`${m.packets} packets, ${bytes(m.bytes)}`}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Table.ScrollContainer>
            )}
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
