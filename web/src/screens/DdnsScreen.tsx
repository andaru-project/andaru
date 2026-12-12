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
import { engineText, t } from '../i18n';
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

// Example values, typed as is in any language.
const examples = {
  duckdns: 'home.duckdns.org', host: 'home.example.com', server: 'ns1.example.com', zone: 'example.com', serviceUrl: 'https://api64.ipify.org',
  url: 'https://dyn.example.com/update?host={hostname}&ip={ip}', regex: '^(good|nochg)', text: 'good',
};
// Address family names, the same in any language.
const familyNames = { ipv4: 'IPv4', ipv6: 'IPv6' };
// The placeholders a custom request's templates take.
const placeholderNames = '{ip}, {ipv4}, {ipv6}, {hostname}, {secret.<name>}';

// A published family without status (still loading, failed, or not readable) is Unknown, not Off.
function familyBadge(publish: boolean, entry: DdnsEntryStatus | undefined, family: DdnsFamilyStatus | null | undefined): { label: string; color: string } {
  if (!publish) return { label: t('ddns.status.off'), color: 'gray' };
  if (!family) return { label: t('ddns.status.unknown'), color: 'gray' };
  if (entry?.updating) return { label: t('ddns.status.updating'), color: 'blue' };
  if (family.result === 'failed') return { label: t('ddns.status.failed'), color: 'red' };
  if (family.waiting || family.result === 'waiting' || !family.published) return { label: t('ddns.status.waiting'), color: 'yellow' };
  return { label: t('ddns.status.published'), color: 'green' };
}

const privateAddressHelp = t('ddns.private.help');

function PrivateUplinkWarning() {
  return <Alert color="yellow" role="status" title={t('ddns.private.title')}>{privateAddressHelp}</Alert>;
}

function FamilyCell({ name, publish, status, entry, timeZone }: { name: string; publish: boolean; status: DdnsFamilyStatus | null | undefined; entry?: DdnsEntryStatus; timeZone: string }) {
  const badge = familyBadge(publish, entry, status);
  const address = status?.published ?? status?.current;
  const noteMessage = status?.error ?? status?.waiting ?? status?.message;
  const note = noteMessage && engineText(noteMessage);
  return (
    <Stack gap={2}>
      <Group gap="xs" wrap="wrap">
        <Badge size="sm" variant="light" color={badge.color}><VisuallyHidden>{name} </VisuallyHidden>{badge.label}</Badge>
        {address && <Text size="sm" ff="monospace">{address}</Text>}
      </Group>
      {status?.current && status.published && status.current !== status.published && <Text size="xs" c="dimmed" ff="monospace">{t('ddns.family.current', { address: status.current })}</Text>}
      {status?.publishedAt && <Text size="xs" c="dimmed" className="tabular">{t('ddns.family.publishedAt', { time: formatTimestamp(status.publishedAt, timeZone) })}</Text>}
      {note && <Text size="xs" c={status?.error ? undefined : 'dimmed'} className={status?.error ? 'error-text' : undefined} lineClamp={3} title={note}>{note}</Text>}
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
      const say = (message: string) => setError({ title: t('ddns.update.failed'), message });
      if (requestError instanceof ApiError && requestError.status === 404) {
        say(t('ddns.update.gone'));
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
      const message = requestError instanceof ApiError && requestError.status === 412 ? t('ddns.delete.changed')
        : requestError instanceof ApiError && requestError.status === 404 ? t('ddns.delete.gone') : saveFailure(requestError, new Map(), t('ddns.what.entry'));
      setError({ title: t('ddns.delete.failed'), message });
    } finally {
      if (mounted.current) setBusy(false);
    }
    await Promise.all([resource.reload(), statusResource.reload()]);
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('ddns.title')}</Title>
          <Text c="dimmed">{t('ddns.intro')}</Text>
        </div>
        <Group gap="xs">
          <Button size="xs" variant="default" loading={resource.loading} onClick={() => { void resource.reload(); void statusResource.reload(); }}>{t('common.refresh')}</Button>
          {canWrite && resource.data && <Button size="xs" onClick={() => setEditing('new')}>{t('ddns.add')}</Button>}
        </Group>
      </Group>
      {error && <Alert color="red" role="alert" title={error.title} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError(undefined)}>{error.message}</Alert>}
      {notice && <Alert color="blue" role="status" title={t('ddns.update.requested')} withCloseButton closeButtonLabel={t('common.dismissNotice')} onClose={() => setNotice('')}>{notice}</Alert>}
      {statusResource.error && <Alert color="orange" role="alert" title={t('ddns.statusUnavailable')}>{statusResource.error}</Alert>}
      <Loaded resource={resource} what={t('ddns.what.entries')}>
        {({ entries }) => {
          const status = new Map((statusResource.data?.entries ?? []).map((e) => [e.id, e]));
          return entries.length === 0 ? (
            <Alert role="status" title={t('ddns.empty.title')}>{canWrite ? t('ddns.empty.add') : t('ddns.empty.none')}</Alert>
          ) : (
            <ScrollArea>
              <Table className="data-table" verticalSpacing="xs" aria-label={t('ddns.table')}>
                <Table.Thead>
                  <Table.Tr><Table.Th>{t('ddns.column.entry')}</Table.Th><Table.Th>{familyNames.ipv4}</Table.Th><Table.Th>{familyNames.ipv6}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {entries.map((item) => {
                    const entry = item.value;
                    const st = status.get(entry.id);
                    const privateV4 = entry.ipv4.publish && st?.ipv4?.source === 'interface' && Boolean(st.ipv4.current && isPrivateIPv4(st.ipv4.current));
                    return (
                      <Table.Tr key={entry.id}>
                        <Table.Td data-label={t('ddns.column.entry')}>
                          <Group gap="xs" wrap="wrap">
                            <Text size="sm" fw={600}>{entry.name}</Text>
                            {!entry.enabled && <Badge size="xs" variant="light" color="gray">{t('ddns.disabled')}</Badge>}
                            {st?.held && <Badge size="xs" variant="light" color="red">{t('ddns.paused')}</Badge>}
                            {Object.values(entry.secrets ?? {}).some((s) => s?.unresolved) && <Badge size="xs" variant="light" color="orange">{t('ddns.secret.unresolvedBadge')}</Badge>}
                          </Group>
                          <Text size="sm" ff="monospace">{entry.hostname}</Text>
                          <Text size="xs" c="dimmed">{ddnsProviderLabel(entry.provider)}</Text>
                          {st && st.failures > 0 && <Text size="xs" c="dimmed" className="tabular">{t('ddns.failures', { count: st.failures })}</Text>}
                          {st?.nextTry && <Text size="xs" c="dimmed" className="tabular">{t('ddns.nextTry', { time: formatTimestamp(st.nextTry, timeZone) })}</Text>}
                        </Table.Td>
                        <Table.Td data-label="IPv4">
                          <FamilyCell name="IPv4" publish={entry.ipv4.publish} status={st?.ipv4} entry={st} timeZone={timeZone} />
                          {privateV4 && (
                            <Tooltip label={privateAddressHelp} multiline w={260} events={{ hover: true, focus: true, touch: true }}>
                              <Badge size="sm" variant="light" color="yellow" mt={4} tabIndex={0}>{t('ddns.private.title')}<VisuallyHidden>: {privateAddressHelp}</VisuallyHidden></Badge>
                            </Tooltip>
                          )}
                        </Table.Td>
                        <Table.Td data-label="IPv6"><FamilyCell name="IPv6" publish={entry.ipv6.publish} status={st?.ipv6} entry={st} timeZone={timeZone} /></Table.Td>
                        {canWrite && (
                          <Table.Td data-label={t('common.actions')}>
                            <Group gap="xs" wrap="wrap">
                              <Button size="compact-xs" variant="default" disabled={!entry.enabled || asking !== undefined}
                                loading={asking === entry.id} aria-label={t('ddns.update.named', { name: entry.name })} onClick={() => void updateNow(entry)}>{t('ddns.update.now')}</Button>
                              <Button size="compact-xs" variant="default" aria-label={t('common.editNamed', { name: entry.name })} onClick={() => setEditing(item)}>{t('common.edit')}</Button>
                              <Button size="compact-xs" variant="subtle" color="red" aria-label={t('common.deleteNamed', { name: entry.name })} onClick={() => setDeleting(item)}>{t('common.delete')}</Button>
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
      <Modal opened={Boolean(deleting)} onClose={() => { if (!busy) setDeleting(undefined); }} closeOnClickOutside={!busy} closeOnEscape={!busy} title={t('ddns.delete.title')} centered
        lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
        {deleting && (
          <Stack>
            <Text>{t('ddns.delete.before')}<strong>{deleting.value.name}</strong>{t('ddns.delete.after')}</Text>
            <Group justify="flex-end">
              <Button variant="default" disabled={busy} onClick={() => setDeleting(undefined)}>{t('common.cancel')}</Button>
              <Button color="red" loading={busy} onClick={() => void remove(deleting)}>{t('ddns.delete.title')}</Button>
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
  { value: 'ipify', label: t('ddns.service.ipify') },
  { value: 'icanhazip', label: t('ddns.service.icanhazip') },
  { value: 'dyndns', label: t('ddns.service.dyndns') },
  { value: 'noip', label: t('ddns.service.noip') },
  { value: 'url', label: t('ddns.service.url') },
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
    ...(findLiveLink(links.find((l) => l.id === uplinkV4.link), links, liveLinks)?.addresses ?? [])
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
      setFailure(saveFailure(error, fields, t('ddns.what.entry')));
    } finally {
      setBusy(false);
    }
  }

  // A secret a restore could not bring back asks for its value again, and says why.
  const unresolvedSecret = (name: string) => saved?.value.provider === draft.provider && Boolean(saved.value.secrets?.[name]?.unresolved) && !own(draft.secrets, name);
  const secret = (name: string, label = ddnsSecretLabels[name]) => (
    <Stack key={name} gap="xs">
      {unresolvedSecret(name) && <Alert color="orange" role="status" title={t('ddns.secret.unresolvedTitle')}>{t('ddns.secret.unresolvedBody', { name: label })}</Alert>}
      <PasswordInput label={label} autoComplete="new-password" required={!storedSecret(name)}
        placeholder={storedSecret(name) ? t('ddns.secret.keep') : undefined}
        value={own(draft.secrets, name) ?? ''} error={err(`secrets/${name}`)}
        onChange={(e) => { const value = e.currentTarget.value; setDraft((d) => ({ ...d, secrets: { ...d.secrets, [name]: value } })); }} />
    </Stack>
  );
  const ttlMin = ddnsTtlMin[draft.provider] ?? 1;
  // RFC 2136 sends the TTL with every update; the DNS APIs set it when they create the record.
  const ttlField = (
    <TextInput label={t('ddns.ttl.label')} description={draft.provider === 'rfc2136' ? t('ddns.ttl.range', { min: ttlMin }) : t('ddns.ttl.created', { min: ttlMin })}
      classNames={mono} inputMode="numeric" placeholder={draft.provider === 'rfc2136' ? '300' : t('ddns.ttl.default')}
      value={draft.ttl} error={err('settings/ttl')} onChange={(e) => patch({ ttl: e.currentTarget.value })} />
  );
  const custom = draft.provider === 'custom';
  const customSecrets = ddnsSecretNames(draft);

  const family = (key: 'ipv4' | 'ipv6', title: string) => {
    const f = draft[key];
    const v4Sources = [{ value: 'interface', label: t('ddns.source.interface') }, { value: 'check', label: t('ddns.source.check') }];
    const sources = key === 'ipv4' ? v4Sources : [...v4Sources, { value: 'host', label: t('ddns.source.host') }];
    const list = segmentsFor(key, f.source);
    return (
      <Fieldset legend={title}>
        <Stack gap="sm">
          <Switch label={t('ddns.family.publish', { type: key === 'ipv4' ? 'A' : 'AAAA' })} checked={f.publish} onChange={(e) => setFamily(key, { publish: e.currentTarget.checked })} />
          {fieldAlert(`${key}/publish`)}
          {f.publish && (
            <>
              <NativeSelect label={t('ddns.family.source')} data={sources} value={f.source} onChange={(e) => setFamily(key, { source: e.currentTarget.value as DdnsSource })} />
              <Select label={f.source === 'host' ? t('ddns.family.lanSegment') : t('ddns.family.uplink')} allowDeselect={false}
                description={f.source === 'host' ? t('ddns.family.lanSegmentHelp') : undefined}
                placeholder={list.length === 0 ? t('ddns.family.noneAvailable') : t('ddns.family.chooseSegment')} data={options(list, f.segment)} value={f.segment || null}
                error={err(`${key}/segment`) ?? err(`${key}/source`)} onChange={(value) => setFamily(key, { segment: value ?? '' })} />
              {f.source === 'host' && (
                <TextInput label={t('ddns.family.interfaceId')} description={t('ddns.family.interfaceIdHelp')} classNames={mono} placeholder="::10"
                  value={f.interfaceId} error={err(`${key}/interfaceId`)} onChange={(e) => setFamily(key, { interfaceId: e.currentTarget.value })} />
              )}
              {f.source === 'host' && (f.ula || hasUla64(segments.find((s) => s.id === f.segment))) && (
                <Switch label={t('ddns.family.ula')} description={t('ddns.family.ulaHelp')}
                  checked={f.ula} error={err(`${key}/ula`)} onChange={(e) => setFamily(key, { ula: e.currentTarget.checked })} />
              )}
              {f.source === 'check' && (
                <>
                  <NativeSelect label={t('ddns.family.service')} data={checkOptions} value={f.check} onChange={(e) => setFamily(key, { check: e.currentTarget.value as DdnsCheck })} />
                  {f.check === 'url' && (
                    <TextInput label={t('ddns.family.serviceUrl')} description={t('ddns.family.serviceUrlHelp')}
                      classNames={mono} placeholder={examples.serviceUrl} value={f.checkUrl} error={err(`${key}/service`)}
                      onChange={(e) => setFamily(key, { checkUrl: e.currentTarget.value })} />
                  )}
                  {f.check !== 'url' && fieldAlert(`${key}/service`)}
                  {(f.check === 'dyndns' || f.check === 'noip') && (
                    <Alert color="yellow" role="status" title={t('ddns.family.cleartextTitle')}>{t('ddns.family.cleartextBody')}</Alert>
                  )}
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
    <Drawer opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy} position="right" size="md"
      title={saved ? t('common.editNamed', { name: saved.value.name }) : t('ddns.editor.add')} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('ddns.editor.failed')}>{failure}</Alert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput data-autofocus label={t('ddns.editor.name')} required maxLength={128} value={draft.name} error={err('name')} onChange={(e) => patch({ name: e.currentTarget.value })} />
              <Switch label={t('ddns.editor.enabled')} checked={draft.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
              <NativeSelect label={t('ddns.editor.provider')} data={ddnsProviders} value={draft.provider} error={err('provider')}
                onChange={(e) => { patch({ provider: e.currentTarget.value as DdnsProvider, secrets: {} }); setErrors(new Map()); }} />
              <TextInput label={t('ddns.editor.hostname')} required classNames={mono} value={draft.hostname} error={err('hostname')}
                placeholder={draft.provider === 'duckdns' ? examples.duckdns : examples.host} onChange={(e) => patch({ hostname: e.currentTarget.value })} />

              <Fieldset legend={draft.provider === 'custom' ? t('ddns.custom.title') : ddnsProviderLabel(draft.provider)}>
                <Stack gap="sm">
                  {(draft.provider === 'cloudflare' || draft.provider === 'hetzner' || draft.provider === 'digitalocean') && secret('apiToken')}
                  {draft.provider === 'porkbun' && <>{secret('apiKey')}{secret('secretKey')}</>}
                  {draft.provider === 'duckdns' && secret('token')}
                  {draft.provider === 'cloudflare' && (
                    <>
                      {ttlField}
                      <Switch label={t('ddns.cloudflare.proxied')} description={t('ddns.cloudflare.proxiedHelp')} checked={draft.proxied} onChange={(e) => patch({ proxied: e.currentTarget.checked })} />
                    </>
                  )}
                  {(draft.provider === 'hetzner' || draft.provider === 'digitalocean' || draft.provider === 'porkbun') && ttlField}
                  {draft.provider === 'rfc2136' && (
                    <>
                      <Group align="flex-start" wrap="wrap">
                        <TextInput className="grow" label={t('ddns.rfc2136.server')} required classNames={mono} placeholder={examples.server} value={draft.server} error={err('settings/server')} onChange={(e) => patch({ server: e.currentTarget.value })} />
                        <TextInput label={t('ddns.rfc2136.port')} classNames={mono} inputMode="numeric" placeholder="53" value={draft.port} error={err('settings/port')} onChange={(e) => patch({ port: e.currentTarget.value })} />
                      </Group>
                      <TextInput label={t('ddns.rfc2136.zone')} required classNames={mono} placeholder={examples.zone} value={draft.zone} error={err('settings/zone')} onChange={(e) => patch({ zone: e.currentTarget.value })} />
                      <TextInput label={t('ddns.rfc2136.keyName')} required classNames={mono} value={draft.keyName} error={err('settings/keyName')} onChange={(e) => patch({ keyName: e.currentTarget.value })} />
                      <NativeSelect label={t('ddns.rfc2136.algorithm')} value={draft.algorithm} onChange={(e) => patch({ algorithm: e.currentTarget.value as DdnsDraft['algorithm'] })}
                        data={['hmac-sha256', 'hmac-sha512', 'hmac-sha384', 'hmac-sha224', 'hmac-sha1']} />
                      {secret('tsigKey', t('ddns.rfc2136.tsigKey'))}
                      {ttlField}
                    </>
                  )}
                  {custom && (
                    <>
                      <Text size="xs" c="dimmed">{t('ddns.custom.placeholders', { names: placeholderNames })}</Text>
                      <NativeSelect label={t('ddns.custom.method')} data={['GET', 'POST', 'PUT', 'PATCH']} value={draft.method} error={err('settings/method')}
                        onChange={(e) => patch({ method: e.currentTarget.value as DdnsDraft['method'] })} />
                      <TextInput label={t('ddns.custom.url')} required classNames={mono} placeholder={examples.url} value={draft.url}
                        error={err('settings/url')} onChange={(e) => patch({ url: e.currentTarget.value })} />
                      <Stack gap="xs">
                        <Group justify="space-between">
                          <Input.Label>{t('ddns.custom.headers')}</Input.Label>
                          <Button size="compact-xs" variant="light" disabled={draft.headers.length >= 16} onClick={() => patch({ headers: [...draft.headers, newDdnsHeader()] })}>{t('ddns.custom.addHeader')}</Button>
                        </Group>
                        {draft.headers.map((h, i) => (
                          <Group key={h.key} align="flex-start" gap="xs" wrap="wrap">
                            <TextInput className="grow" classNames={mono} aria-label={t('ddns.custom.headerName', { number: i + 1 })} placeholder={t('ddns.custom.name')} value={h.name} error={err(`headers/${i}`)}
                              onChange={(e) => { const name = e.currentTarget.value; patch({ headers: draft.headers.map((x, j) => (j === i ? { ...x, name } : x)) }); }} />
                            <TextInput className="grow" classNames={mono} aria-label={t('ddns.custom.headerValue', { number: i + 1 })} placeholder={t('ddns.custom.value')} value={h.value}
                              onChange={(e) => { const value = e.currentTarget.value; patch({ headers: draft.headers.map((x, j) => (j === i ? { ...x, value } : x)) }); }} />
                            <Button size="compact-xs" variant="subtle" color="red" mt={6} aria-label={t('ddns.custom.removeHeader', { number: i + 1 })}
                              onClick={() => patch({ headers: draft.headers.filter((_, j) => j !== i) })}>{t('common.remove')}</Button>
                          </Group>
                        ))}
                        {fieldAlert('settings/headers')}
                      </Stack>
                      {draft.method !== 'GET' && (
                        <Textarea label={t('ddns.custom.body')} classNames={mono} autosize minRows={2} maxRows={8} value={draft.body} error={err('settings/body')}
                          onChange={(e) => patch({ body: e.currentTarget.value })} />
                      )}
                      <Stack gap={4}>
                        <Input.Label>{t('ddns.custom.auth')}</Input.Label>
                        <SegmentedControl aria-label={t('ddns.custom.auth')} value={draft.auth} onChange={(value) => patch({ auth: value as DdnsDraft['auth'] })}
                          data={[{ value: 'none', label: t('ddns.custom.auth.none') }, { value: 'basic', label: t('ddns.custom.auth.basic') }, { value: 'bearer', label: t('ddns.custom.auth.bearer') }]} />
                        {fieldAlert('settings/auth')}
                      </Stack>
                      {draft.auth === 'basic' && (
                        <TextInput label={t('ddns.custom.username')} value={draft.username} error={err('settings/username')} onChange={(e) => patch({ username: e.currentTarget.value })} />
                      )}
                      {customSecrets.map((name) => secret(name, name === 'password' && draft.auth === 'basic' ? t('ddns.secret.password') : name === 'token' && draft.auth === 'bearer' ? t('ddns.custom.bearerToken') : `{secret.${name}}`))}
                      <Stack gap={4}>
                        <Input.Label>{t('ddns.custom.requests')}</Input.Label>
                        <SegmentedControl aria-label={t('ddns.custom.requests')} value={draft.requests} onChange={(value) => patch({ requests: value as DdnsDraft['requests'] })}
                          data={[{ value: 'perFamily', label: t('ddns.custom.requests.perFamily') }, { value: 'combined', label: t('ddns.custom.requests.combined') }]} />
                        {fieldAlert('settings/requests')}
                      </Stack>
                      <Stack gap={4}>
                        <Input.Label>{t('ddns.custom.success')}</Input.Label>
                        <SegmentedControl aria-label={t('ddns.custom.success')} value={draft.successMode} onChange={(value) => patch({ successMode: value as DdnsDraft['successMode'] })}
                          data={[{ value: 'any', label: t('ddns.custom.success.any') }, { value: 'contains', label: t('ddns.custom.success.contains') }, { value: 'regex', label: t('ddns.custom.success.regex') }]} />
                        {draft.successMode !== 'any' ? (
                          <TextInput classNames={mono} aria-label={draft.successMode === 'regex' ? t('ddns.custom.successRegex') : t('ddns.custom.successText')} placeholder={draft.successMode === 'regex' ? examples.regex : examples.text}
                            value={draft.success} error={err('settings/success')} onChange={(e) => patch({ success: e.currentTarget.value })} />
                        ) : fieldAlert('settings/success')}
                      </Stack>
                      <Switch label={t('ddns.custom.allowHttp')} description={t('ddns.custom.allowHttpHelp')} checked={draft.allowInsecureHttp}
                        onChange={(e) => patch({ allowInsecureHttp: e.currentTarget.checked })} />
                      {draft.allowInsecureHttp && <Alert color="yellow" role="status" title={t('ddns.custom.cleartextTitle')}>{t('ddns.custom.cleartextBody')}</Alert>}
                      <Switch label={t('ddns.custom.allowPrivate')} checked={draft.allowPrivateAddress} onChange={(e) => patch({ allowPrivateAddress: e.currentTarget.checked })} />
                    </>
                  )}
                </Stack>
              </Fieldset>

              {family('ipv4', 'IPv4')}
              {family('ipv6', 'IPv6')}

              <TextInput label={t('ddns.editor.forceAfter')} description={t('ddns.editor.forceAfterHelp')}
                classNames={mono} inputMode="numeric" placeholder={t('ddns.editor.never')} value={draft.forceAfter} error={err('forceAfter')}
                onChange={(e) => patch({ forceAfter: e.currentTarget.value })} />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{saved ? t('ddns.editor.save') : t('ddns.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

