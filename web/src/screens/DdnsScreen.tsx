import {
  Alert, Badge, Button, Drawer, Fieldset, Group, Input, Modal, NativeSelect, PasswordInput, ScrollArea, SegmentedControl, Select, Stack, Switch, Table, Text,
  Textarea, TextInput, Title, Tooltip, VisuallyHidden,
} from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, reportError, saveFailure } from '../api';
import {
  checkDdns, ddnsDraftOf, ddnsErrors, ddnsPayload, ddnsProviderLabel, ddnsProviders, ddnsSecretLabels, ddnsSecretNames, ddnsTtlMin, hasUla64, isHostSegment, isIpv4Uplink,
  isPrivateIPv4, newDdnsHeader, own, type DdnsCheck, type DdnsDraft, type DdnsFamilyDraft,
} from '../ddnsEdit';
import { formatTimestamp, useTimeZone } from '../timezone';
import { findLiveLink, isIpv6Uplink } from '../trafficFlow';
import type { DdnsEntry, DdnsEntryStatus, DdnsFamilyStatus, DdnsProvider, DdnsSource, LinkStatus, SavedObject, Segment, Session, Snapshot } from '../types';
import { useResource, useVisiblePoll } from '../useResource';
import { Loaded } from './Loaded';

interface DdnsScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };

// A published family without status (still loading, failed, or not readable) is Unknown, not Off.
function familyBadge(publish: boolean, entry: DdnsEntryStatus | undefined, family: DdnsFamilyStatus | null | undefined): { label: string; color: string } {
  if (!publish) return { label: 'Off', color: 'gray' };
  if (!family) return { label: 'Unknown', color: 'gray' };
  if (entry?.updating) return { label: 'Updating', color: 'blue' };
  if (family.result === 'failed') return { label: 'Failed', color: 'red' };
  if (family.waiting || family.result === 'waiting' || !family.published) return { label: 'Waiting', color: 'yellow' };
  return { label: 'Published', color: 'green' };
}

const privateAddressHelp = 'Inbound IPv4 may not reach the box. Use the IP check service source, a tunnel such as the Cloudflare Tunnel add-on, or IPv6.';

function PrivateUplinkWarning() {
  return <Alert color="yellow" role="status" title="Private address">{privateAddressHelp}</Alert>;
}

function FamilyCell({ name, publish, status, entry, timeZone }: { name: string; publish: boolean; status: DdnsFamilyStatus | null | undefined; entry?: DdnsEntryStatus; timeZone: string }) {
  const badge = familyBadge(publish, entry, status);
  const address = status?.published ?? status?.current;
  const note = status?.error ?? status?.waiting ?? status?.message;
  return (
    <Stack gap={2}>
      <Group gap="xs" wrap="wrap">
        <Badge size="sm" variant="light" color={badge.color}><VisuallyHidden>{name} </VisuallyHidden>{badge.label}</Badge>
        {address && <Text size="sm" ff="monospace">{address}</Text>}
      </Group>
      {status?.current && status.published && status.current !== status.published && <Text size="xs" c="dimmed" ff="monospace">Current: {status.current}</Text>}
      {status?.publishedAt && <Text size="xs" c="dimmed" className="tabular">Published: {formatTimestamp(status.publishedAt, timeZone)}</Text>}
      {note && <Text size="xs" c={status?.error ? 'red' : 'dimmed'} lineClamp={3} title={note}>{note}</Text>}
    </Stack>
  );
}

export function DdnsScreen({ api, session, onSaved, onSessionLost }: DdnsScreenProps) {
  const timeZone = useTimeZone();
  const canWrite = session.capabilities.includes('configuration.write');
  const canReadStatus = session.capabilities.includes('status.read');

  const resource = useResource(useCallback(async () => {
    const [entries, snapshot] = await Promise.all([api.ddnsEntries(), api.config()]);
    return { entries: entries.items, snapshot };
  }, [api]), onSessionLost);
  const loadStatus = useCallback(async (): Promise<{ entries: DdnsEntryStatus[]; links: LinkStatus[] } | null> => {
    if (!canReadStatus) return null;
    // The links only warn of a private uplink address; without them the status still shows.
    const [status, links] = await Promise.all([api.ddnsStatus(), api.links().catch(() => ({ items: [] as LinkStatus[] }))]);
    return { entries: status.entries, links: links.items };
  }, [api, canReadStatus]);
  const statusResource = useResource(loadStatus, onSessionLost);
  const anyUpdating = Boolean(statusResource.data?.entries.some((e) => e.updating));
  useVisiblePoll(statusResource.refresh, anyUpdating ? 3_000 : 15_000, canReadStatus);

  const [editing, setEditing] = useState<SavedObject<DdnsEntry> | 'new'>();
  const [deleting, setDeleting] = useState<SavedObject<DdnsEntry>>();
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState<string>();
  const [notice, setNotice] = useState('');
  const [error, setError] = useState<{ title: string; message: string }>();
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function updateNow(entry: DdnsEntry) {
    setAsking(entry.id);
    setError(undefined);
    setNotice('');
    try {
      await api.updateDdnsEntry(entry.id);
      if (!mounted.current) return;
      setNotice(entry.name);
      void statusResource.reload();
    } catch (requestError) {
      if (!mounted.current) return;
      const say = (message: string) => setError({ title: 'Update not requested', message });
      if (requestError instanceof ApiError && requestError.status === 404) {
        say('This entry is disabled or was deleted.');
        void resource.reload();
      } else reportError(requestError, onSessionLost, say);
    } finally {
      if (mounted.current) setAsking(undefined);
    }
  }

  async function remove(item: SavedObject<DdnsEntry>) {
    setBusy(true);
    setError(undefined);
    setNotice('');
    try {
      await api.deleteDdnsEntry(item.value.id, item.version);
      if (!mounted.current) return;
      setDeleting(undefined);
      onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 401) return onSessionLost();
      if (!mounted.current) return;
      setDeleting(undefined);
      const message = requestError instanceof ApiError && requestError.status === 412 ? 'It was changed by someone else. The list now shows what is saved.'
        : requestError instanceof ApiError && requestError.status === 404 ? 'It was already deleted.' : saveFailure(requestError, new Map(), 'entry');
      setError({ title: 'The entry was not deleted', message });
    } finally {
      if (mounted.current) setBusy(false);
    }
    await Promise.all([resource.reload(), statusResource.reload()]);
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>Dynamic DNS</Title>
          <Text c="dimmed">Keeps host names&apos; A and AAAA records pointing at this box, or at a LAN host.</Text>
        </div>
        <Group gap="xs">
          <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void statusResource.reload(); }}>Refresh</Button>
          {canWrite && resource.data && <Button size="xs" onClick={() => setEditing('new')}>Add entry</Button>}
        </Group>
      </Group>
      {error && <Alert color="red" role="alert" title={error.title} withCloseButton closeButtonLabel="Dismiss error" onClose={() => setError(undefined)}>{error.message}</Alert>}
      {notice && <Alert color="blue" role="status" title="Update requested" withCloseButton closeButtonLabel="Dismiss notice" onClose={() => setNotice('')}>{notice}</Alert>}
      {statusResource.error && <Alert color="orange" role="alert" title="Status unavailable">{statusResource.error}</Alert>}
      <Loaded resource={resource} what="dynamic DNS entries">
        {({ entries }) => {
          const status = new Map((statusResource.data?.entries ?? []).map((e) => [e.id, e]));
          return entries.length === 0 ? (
            <Alert role="status" title="No entries">{canWrite ? 'Add one to keep a host name pointing at this box.' : 'None is saved yet.'}</Alert>
          ) : (
            <ScrollArea>
              <Table className="data-table" verticalSpacing="xs" aria-label="Dynamic DNS entries">
                <Table.Thead>
                  <Table.Tr><Table.Th>Entry</Table.Th><Table.Th>IPv4</Table.Th><Table.Th>IPv6</Table.Th>{canWrite && <Table.Th>Actions</Table.Th>}</Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {entries.map((item) => {
                    const entry = item.value;
                    const st = status.get(entry.id);
                    const privateV4 = entry.ipv4.publish && st?.ipv4?.source === 'interface' && Boolean(st.ipv4.current && isPrivateIPv4(st.ipv4.current));
                    return (
                      <Table.Tr key={entry.id}>
                        <Table.Td data-label="Entry">
                          <Group gap="xs" wrap="wrap">
                            <Text size="sm" fw={600}>{entry.name}</Text>
                            {!entry.enabled && <Badge size="xs" variant="light" color="gray">Disabled</Badge>}
                            {st?.held && <Badge size="xs" variant="light" color="red">Paused</Badge>}
                          </Group>
                          <Text size="sm" ff="monospace">{entry.hostname}</Text>
                          <Text size="xs" c="dimmed">{ddnsProviderLabel(entry.provider)}</Text>
                          {st && st.failures > 0 && <Text size="xs" c="dimmed" className="tabular">Failures: {st.failures}</Text>}
                          {st?.nextTry && <Text size="xs" c="dimmed" className="tabular">Next try: {formatTimestamp(st.nextTry, timeZone)}</Text>}
                        </Table.Td>
                        <Table.Td data-label="IPv4">
                          <FamilyCell name="IPv4" publish={entry.ipv4.publish} status={st?.ipv4} entry={st} timeZone={timeZone} />
                          {privateV4 && (
                            <Tooltip label={privateAddressHelp} multiline w={260} events={{ hover: true, focus: true, touch: true }}>
                              <Badge size="sm" variant="light" color="yellow" mt={4} tabIndex={0}>Private address<VisuallyHidden>: {privateAddressHelp}</VisuallyHidden></Badge>
                            </Tooltip>
                          )}
                        </Table.Td>
                        <Table.Td data-label="IPv6"><FamilyCell name="IPv6" publish={entry.ipv6.publish} status={st?.ipv6} entry={st} timeZone={timeZone} /></Table.Td>
                        {canWrite && (
                          <Table.Td data-label="Actions">
                            <Group gap="xs" wrap="wrap">
                              <Button size="compact-xs" variant="default" disabled={!entry.enabled || asking !== undefined}
                                loading={asking === entry.id} aria-label={`Update ${entry.name} now`} onClick={() => void updateNow(entry)}>Update now</Button>
                              <Button size="compact-xs" variant="default" aria-label={`Edit ${entry.name}`} onClick={() => setEditing(item)}>Edit</Button>
                              <Button size="compact-xs" variant="subtle" color="red" aria-label={`Delete ${entry.name}`} onClick={() => setDeleting(item)}>Delete</Button>
                            </Group>
                          </Table.Td>
                        )}
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          );
        }}
      </Loaded>
      {editing && resource.data && (
        <DdnsEditor key={editing === 'new' ? 'new' : editing.value.id} api={api} saved={editing === 'new' ? undefined : editing} snapshot={resource.data.snapshot}
          index={editing === 'new' ? resource.data.entries.length : resource.data.entries.findIndex((e) => e.value.id === editing.value.id)}
          liveLinks={statusResource.data?.links ?? []} onClose={() => setEditing(undefined)} onSessionLost={onSessionLost}
          onSaved={() => {
            // A slow save closes only its own editor, not one opened since.
            const open = editing;
            setEditing((current) => (current === open ? undefined : current));
            onSaved(); void resource.reload(); void statusResource.reload();
          }} />
      )}
      <Modal opened={Boolean(deleting)} onClose={() => setDeleting(undefined)} title="Delete entry" centered lockScroll={false} closeButtonProps={{ 'aria-label': 'Close' }}>
        {deleting && (
          <Stack>
            <Text>Delete <strong>{deleting.value.name}</strong>? Its DNS records stay as they are.</Text>
            <Group justify="flex-end">
              <Button variant="default" onClick={() => setDeleting(undefined)}>Cancel</Button>
              <Button color="red" loading={busy} onClick={() => void remove(deleting)}>Delete entry</Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  );
}

interface DdnsEditorProps {
  api: ApiClient;
  saved?: SavedObject<DdnsEntry>;
  snapshot: Snapshot;
  // The entry's place in the collection, as the engine's validation names it.
  index: number;
  liveLinks: LinkStatus[];
  onClose(): void;
  onSaved(): void;
  onSessionLost(): void;
}

const checkOptions: Array<{ value: DdnsCheck; label: string }> = [
  { value: 'ipify', label: 'ipify (https)' },
  { value: 'icanhazip', label: 'icanhazip (https)' },
  { value: 'dyndns', label: 'DynDNS (plain http)' },
  { value: 'noip', label: 'No-IP (plain http)' },
  { value: 'url', label: 'Custom URL' },
];

function DdnsEditor({ api, saved, snapshot, index, liveLinks, onClose, onSaved, onSessionLost }: DdnsEditorProps) {
  const { segments, links } = snapshot.value;
  const [draft, setDraft] = useState<DdnsDraft>(() => ddnsDraftOf(saved?.value, segments, links));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"], [role="alert"]')?.scrollIntoView?.({ block: 'center' });
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errorFocusTick]);

  const patch = (change: Partial<DdnsDraft>) => setDraft((d) => ({ ...d, ...change }));
  const err = (key: string) => errors.get(key);
  const fieldAlert = (key: string) => err(key) && <Text size="xs" className="error-text" role="alert">{err(key)}</Text>;
  // Stored only while it resolves: an unresolved secret needs a new value.
  const storedSecret = (name: string) => saved?.value.provider === draft.provider && Boolean(saved.value.secrets?.[name]?.isSet);

  const v4Uplinks = segments.filter((s) => isIpv4Uplink(s, links));
  const v6Uplinks = segments.filter(isIpv6Uplink);
  const hostSegments = segments.filter((s) => isHostSegment(s, links));
  const options = (list: Segment[], current: string) => {
    const shown = current && !list.some((s) => s.id === current) ? [...list, ...segments.filter((s) => s.id === current)] : list;
    return shown.map((s) => ({ value: s.id, label: s.name }));
  };
  const segmentsFor = (family: 'ipv4' | 'ipv6', source: DdnsSource) => (family === 'ipv4' ? v4Uplinks : source === 'host' ? hostSegments : v6Uplinks);

  const setFamily = (family: 'ipv4' | 'ipv6', change: Partial<DdnsFamilyDraft>) => setDraft((d) => {
    const next = { ...d[family], ...change };
    // A source that takes other segments starts at the first one it takes.
    if (change.source) {
      const list = segmentsFor(family, change.source);
      if (!list.some((s) => s.id === next.segment)) next.segment = list[0]?.id ?? '';
    }
    return { ...d, [family]: next };
  });

  const uplinkV4 = segments.find((s) => s.id === draft.ipv4.segment);
  const uplinkAddresses = uplinkV4 ? [
    ...(uplinkV4.addressing.ipv4.addresses ?? []),
    ...(findLiveLink(links.find((l) => l.id === uplinkV4.link), liveLinks)?.addresses ?? [])
      .filter((a) => a.family === 'ipv4' && a.scope === 'global').map((a) => a.address),
  ] : [];
  const privateV4 = draft.ipv4.publish && draft.ipv4.source === 'interface' && uplinkAddresses.some(isPrivateIPv4);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const found = checkDdns(draft, saved?.value);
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
      await api.saveDdnsEntry(ddnsPayload(draft, saved?.value), saved);
      onSaved();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      const fields = ddnsErrors(error, index);
      setErrors(fields);
      if (fields.size > 0 && !fields.has('')) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, 'entry'));
    } finally {
      setBusy(false);
    }
  }

  const secret = (name: string, label = ddnsSecretLabels[name]) => (
    <PasswordInput key={name} label={label} autoComplete="new-password" required={!storedSecret(name)}
      placeholder={storedSecret(name) ? 'Leave blank to keep the stored secret' : undefined}
      value={own(draft.secrets, name) ?? ''} error={err(`secrets/${name}`)}
      onChange={(e) => { const value = e.currentTarget.value; setDraft((d) => ({ ...d, secrets: { ...d.secrets, [name]: value } })); }} />
  );
  const ttlMin = ddnsTtlMin[draft.provider] ?? 1;
  // RFC 2136 sends the TTL with every update; the DNS APIs set it when they create the record.
  const ttlField = (
    <TextInput label="TTL (seconds)" description={draft.provider === 'rfc2136' ? `${ttlMin} to 86400.` : `Used when the record is created. ${ttlMin} to 86400.`}
      classNames={mono} inputMode="numeric" placeholder={draft.provider === 'rfc2136' ? '300' : 'Provider default'}
      value={draft.ttl} error={err('settings/ttl')} onChange={(e) => patch({ ttl: e.currentTarget.value })} />
  );
  const custom = draft.provider === 'custom';
  const customSecrets = ddnsSecretNames(draft);

  const family = (key: 'ipv4' | 'ipv6', title: string) => {
    const f = draft[key];
    const v4Sources = [{ value: 'interface', label: 'Uplink address' }, { value: 'check', label: 'IP check service' }];
    const sources = key === 'ipv4' ? v4Sources : [...v4Sources, { value: 'host', label: 'LAN host' }];
    const list = segmentsFor(key, f.source);
    return (
      <Fieldset legend={title}>
        <Stack gap="sm">
          <Switch label={`Publish ${key === 'ipv4' ? 'A' : 'AAAA'} record`} checked={f.publish} onChange={(e) => setFamily(key, { publish: e.currentTarget.checked })} />
          {fieldAlert(`${key}/publish`)}
          {f.publish && (
            <>
              <NativeSelect label="Source" data={sources} value={f.source} onChange={(e) => setFamily(key, { source: e.currentTarget.value as DdnsSource })} />
              <Select label={f.source === 'host' ? 'LAN segment' : 'Uplink'} allowDeselect={false}
                description={f.source === 'host' ? 'Segments with a delegated or static /64.' : undefined}
                placeholder={list.length === 0 ? 'None available' : 'Choose a segment'} data={options(list, f.segment)} value={f.segment || null}
                error={err(`${key}/segment`) ?? err(`${key}/source`)} onChange={(value) => setFamily(key, { segment: value ?? '' })} />
              {f.source === 'host' && (
                <TextInput label="Interface ID" description="The host's last 64 bits, added to the segment's prefix." classNames={mono} placeholder="::10"
                  value={f.interfaceId} error={err(`${key}/interfaceId`)} onChange={(e) => setFamily(key, { interfaceId: e.currentTarget.value })} />
              )}
              {f.source === 'host' && (f.ula || hasUla64(segments.find((s) => s.id === f.segment))) && (
                <Switch label="Publish the unique local address" description="For a DNS zone only your network sees."
                  checked={f.ula} error={err(`${key}/ula`)} onChange={(e) => setFamily(key, { ula: e.currentTarget.checked })} />
              )}
              {f.source === 'check' && (
                <>
                  <NativeSelect label="Service" data={checkOptions} value={f.check} onChange={(e) => setFamily(key, { check: e.currentTarget.value as DdnsCheck })} />
                  {f.check === 'url' && (
                    <TextInput label="Service URL" description="An https URL that answers with the address alone."
                      classNames={mono} placeholder="https://api64.ipify.org" value={f.checkUrl} error={err(`${key}/service`)}
                      onChange={(e) => setFamily(key, { checkUrl: e.currentTarget.value })} />
                  )}
                  {f.check !== 'url' && fieldAlert(`${key}/service`)}
                  {(f.check === 'dyndns' || f.check === 'noip') && <Text size="xs" c="dimmed">Plain http: anyone on the path can change the address it reports.</Text>}
                </>
              )}
              {key === 'ipv4' && privateV4 && <PrivateUplinkWarning />}
            </>
          )}
        </Stack>
      </Fieldset>
    );
  };

  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={saved ? `Edit ${saved.value.name}` : 'Add dynamic DNS entry'} lockScroll={false}
      closeButtonProps={{ 'aria-label': 'Close' }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title="The entry was not saved">{failure}</Alert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput data-autofocus label="Name" required maxLength={128} value={draft.name} error={err('name')} onChange={(e) => patch({ name: e.currentTarget.value })} />
              <Switch label="Enabled" checked={draft.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
              <NativeSelect label="Provider" data={ddnsProviders} value={draft.provider} error={err('provider')}
                onChange={(e) => { patch({ provider: e.currentTarget.value as DdnsProvider, secrets: {} }); setErrors(new Map()); }} />
              <TextInput label="Host name" required classNames={mono} value={draft.hostname} error={err('hostname')}
                placeholder={draft.provider === 'duckdns' ? 'home.duckdns.org' : 'home.example.com'} onChange={(e) => patch({ hostname: e.currentTarget.value })} />

              <Fieldset legend={draft.provider === 'custom' ? 'Custom request' : ddnsProviderLabel(draft.provider)}>
                <Stack gap="sm">
                  {(draft.provider === 'cloudflare' || draft.provider === 'hetzner' || draft.provider === 'digitalocean') && secret('apiToken')}
                  {draft.provider === 'porkbun' && <>{secret('apiKey')}{secret('secretKey')}</>}
                  {draft.provider === 'duckdns' && secret('token')}
                  {draft.provider === 'cloudflare' && (
                    <>
                      {ttlField}
                      <Switch label="Proxied" description="Used when the record is created; an existing record keeps its setting." checked={draft.proxied} onChange={(e) => patch({ proxied: e.currentTarget.checked })} />
                    </>
                  )}
                  {(draft.provider === 'hetzner' || draft.provider === 'digitalocean' || draft.provider === 'porkbun') && ttlField}
                  {draft.provider === 'rfc2136' && (
                    <>
                      <Group align="flex-start" wrap="wrap">
                        <TextInput className="grow" label="Server" required classNames={mono} placeholder="ns1.example.com" value={draft.server} error={err('settings/server')} onChange={(e) => patch({ server: e.currentTarget.value })} />
                        <TextInput label="Port" classNames={mono} inputMode="numeric" placeholder="53" value={draft.port} error={err('settings/port')} onChange={(e) => patch({ port: e.currentTarget.value })} />
                      </Group>
                      <TextInput label="Zone" required classNames={mono} placeholder="example.com" value={draft.zone} error={err('settings/zone')} onChange={(e) => patch({ zone: e.currentTarget.value })} />
                      <TextInput label="TSIG key name" required classNames={mono} value={draft.keyName} error={err('settings/keyName')} onChange={(e) => patch({ keyName: e.currentTarget.value })} />
                      <NativeSelect label="Algorithm" value={draft.algorithm} onChange={(e) => patch({ algorithm: e.currentTarget.value as DdnsDraft['algorithm'] })}
                        data={['hmac-sha256', 'hmac-sha512', 'hmac-sha384', 'hmac-sha224', 'hmac-sha1']} />
                      {secret('tsigKey', 'TSIG key (base64)')}
                      {ttlField}
                    </>
                  )}
                  {custom && (
                    <>
                      <Text size="xs" c="dimmed">Placeholders: {'{ip}'}, {'{ipv4}'}, {'{ipv6}'}, {'{hostname}'}, {'{secret.<name>}'}.</Text>
                      <NativeSelect label="Method" data={['GET', 'POST', 'PUT', 'PATCH']} value={draft.method} error={err('settings/method')}
                        onChange={(e) => patch({ method: e.currentTarget.value as DdnsDraft['method'] })} />
                      <TextInput label="URL" required classNames={mono} placeholder="https://dyn.example.com/update?host={hostname}&ip={ip}" value={draft.url}
                        error={err('settings/url')} onChange={(e) => patch({ url: e.currentTarget.value })} />
                      <Stack gap="xs">
                        <Group justify="space-between">
                          <Input.Label>Headers</Input.Label>
                          <Button size="compact-xs" variant="light" disabled={draft.headers.length >= 16} onClick={() => patch({ headers: [...draft.headers, newDdnsHeader()] })}>Add header</Button>
                        </Group>
                        {draft.headers.map((h, i) => (
                          <Group key={h.key} align="flex-start" gap="xs" wrap="wrap">
                            <TextInput className="grow" classNames={mono} aria-label={`Header ${i + 1} name`} placeholder="Name" value={h.name} error={err(`headers/${i}`)}
                              onChange={(e) => { const name = e.currentTarget.value; patch({ headers: draft.headers.map((x, j) => (j === i ? { ...x, name } : x)) }); }} />
                            <TextInput className="grow" classNames={mono} aria-label={`Header ${i + 1} value`} placeholder="Value" value={h.value}
                              onChange={(e) => { const value = e.currentTarget.value; patch({ headers: draft.headers.map((x, j) => (j === i ? { ...x, value } : x)) }); }} />
                            <Button size="compact-xs" variant="subtle" color="red" mt={6} aria-label={`Remove header ${i + 1}`}
                              onClick={() => patch({ headers: draft.headers.filter((_, j) => j !== i) })}>Remove</Button>
                          </Group>
                        ))}
                        {fieldAlert('settings/headers')}
                      </Stack>
                      {draft.method !== 'GET' && (
                        <Textarea label="Body" classNames={mono} autosize minRows={2} maxRows={8} value={draft.body} error={err('settings/body')}
                          onChange={(e) => patch({ body: e.currentTarget.value })} />
                      )}
                      <Stack gap={4}>
                        <Input.Label>Authentication</Input.Label>
                        <SegmentedControl aria-label="Authentication" value={draft.auth} onChange={(value) => patch({ auth: value as DdnsDraft['auth'] })}
                          data={[{ value: 'none', label: 'None' }, { value: 'basic', label: 'Basic' }, { value: 'bearer', label: 'Bearer' }]} />
                        {fieldAlert('settings/auth')}
                      </Stack>
                      {draft.auth === 'basic' && (
                        <TextInput label="User name" value={draft.username} error={err('settings/username')} onChange={(e) => patch({ username: e.currentTarget.value })} />
                      )}
                      {customSecrets.map((name) => secret(name, name === 'password' && draft.auth === 'basic' ? 'Password' : name === 'token' && draft.auth === 'bearer' ? 'Bearer token' : `{secret.${name}}`))}
                      <Stack gap={4}>
                        <Input.Label>Requests</Input.Label>
                        <SegmentedControl aria-label="Requests" value={draft.requests} onChange={(value) => patch({ requests: value as DdnsDraft['requests'] })}
                          data={[{ value: 'perFamily', label: 'One per family' }, { value: 'combined', label: 'One for both' }]} />
                        {fieldAlert('settings/requests')}
                      </Stack>
                      <Stack gap={4}>
                        <Input.Label>Success</Input.Label>
                        <SegmentedControl aria-label="Success" value={draft.successMode} onChange={(value) => patch({ successMode: value as DdnsDraft['successMode'] })}
                          data={[{ value: 'any', label: 'Any 2xx' }, { value: 'contains', label: 'Contains' }, { value: 'regex', label: 'Regex' }]} />
                        {draft.successMode !== 'any' ? (
                          <TextInput classNames={mono} aria-label={draft.successMode === 'regex' ? 'Success regex' : 'Success text'} placeholder={draft.successMode === 'regex' ? '^(good|nochg)' : 'good'}
                            value={draft.success} error={err('settings/success')} onChange={(e) => patch({ success: e.currentTarget.value })} />
                        ) : fieldAlert('settings/success')}
                      </Stack>
                      <Switch label="Allow plain http" description="Sends the credentials unencrypted." checked={draft.allowInsecureHttp}
                        onChange={(e) => patch({ allowInsecureHttp: e.currentTarget.checked })} />
                      <Switch label="Allow a private server address" checked={draft.allowPrivateAddress} onChange={(e) => patch({ allowPrivateAddress: e.currentTarget.checked })} />
                    </>
                  )}
                </Stack>
              </Fieldset>

              {family('ipv4', 'IPv4')}
              {family('ipv6', 'IPv6')}

              <TextInput label="Resend after (days)" description="Sends an unchanged address again, for providers that expire idle names. 1 to 90."
                classNames={mono} inputMode="numeric" placeholder="Never" value={draft.forceAfter} error={err('forceAfter')}
                onChange={(e) => patch({ forceAfter: e.currentTarget.value })} />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" onClick={onClose}>Cancel</Button>
            <Button type="submit" loading={busy}>{saved ? 'Save entry' : 'Add entry'}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

