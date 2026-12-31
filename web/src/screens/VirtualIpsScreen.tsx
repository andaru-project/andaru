import { Alert, Anchor, Badge, Button, Drawer, Fieldset, Group, Modal, NativeSelect, ScrollArea, Stack, Table, Text, Textarea, TextInput, Title, VisuallyHidden } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { t } from '../i18n';
import { useResource } from '../useResource';
import type { SavedLink, SavedObject, Segment, Session, VirtualAddress, VirtualAddressKind } from '../types';
import {
  checkVirtualIp,
  isProxyArpEligibleSegment,
  isProxyNdpHostSegment,
  isProxyNdpUplinkSegment,
  isSingleVirtualAddress,
  maxVirtualAddresses,
  staticIpv4Subnets,
  staticIpv6Subnets,
  virtualAddressFamily,
  virtualAddressKind,
  virtualAddressKindLabel,
  virtualAddressUses,
  type VirtualIpUse,
} from '../virtualIps';
import { Address } from './Address';
import { Loaded } from './Loaded';
import { SaveAlert } from './SaveAlert';

interface VirtualIpsScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

const mono = { input: 'mono-input' };
// Not prose: the link that holds the addresses, and an example address.
const vipLink = 'andaru-vip';
const ndpExample = '2001:db8:1::50';
const vipFieldPattern = /^(?:\/virtualAddresses\/\d+)?\/(name|kind|segment|hostSegment|address|description)(?:\/|$)/;

const kindOptions: Array<{ value: VirtualAddressKind; label: string }> = [
  { value: 'address', label: t('virtualIps.kindOption.address') },
  { value: 'proxyArp', label: t('virtualIps.kindOption.proxyArp') },
  { value: 'proxyNdp', label: t('virtualIps.kindOption.proxyNdp') },
];

const ipv6ModeLabels: Record<string, string> = {
  slaac: 'SLAAC',
  dhcp6: 'DHCPv6',
  delegated: t('virtualIps.ipv6Mode.delegated'),
};

function ndpSegmentLabel(s: Segment): string {
  const subnets = staticIpv6Subnets(s);
  if (subnets.length > 0) return t('virtualIps.segmentOption.detail', { name: s.name, detail: subnets.map((sub) => sub.cidr).join(', ') });
  const mode = ipv6ModeLabels[s.addressing.ipv6.mode];
  return mode ? t('virtualIps.segmentOption.detail', { name: s.name, detail: mode }) : s.name;
}

function VirtualIpEditor({
  saved,
  existingVips,
  segments,
  links,
  uses,
  onClose,
  onSessionLost,
  onRefused,
  onSave,
}: {
  saved?: SavedObject<VirtualAddress>;
  existingVips: Array<SavedObject<VirtualAddress>>;
  segments: Segment[];
  links: SavedLink[];
  uses: VirtualIpUse[];
  onClose(): void;
  onSessionLost(): void;
  onRefused(): void;
  onSave(vip: Omit<VirtualAddress, 'id'>, saved?: SavedObject<VirtualAddress>): Promise<void>;
}) {
  const [name, setName] = useState(saved?.value.name ?? '');
  const [kind, setKind] = useState<VirtualAddressKind>(saved ? virtualAddressKind(saved.value) : 'address');
  const [segment, setSegment] = useState(saved?.value.segment ?? '');
  const [hostSegment, setHostSegment] = useState(saved?.value.hostSegment ?? '');
  const [address, setAddress] = useState(saved?.value.address ?? '');
  const [description, setDescription] = useState(saved?.value.description ?? '');
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const [errorFocusTick, setErrorFocusTick] = useState(0);

  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!failure) return;
    failureRef.current?.scrollIntoView?.({ block: 'nearest' });
    if (errors.size === 0 || errors.has('')) failureRef.current?.focus?.();
  }, [failure, errors]);

  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)');
    if (invalid) {
      invalid.scrollIntoView?.({ block: 'nearest' });
      invalid.focus?.();
    }
  }, [errorFocusTick]);

  const sortedSegments = [...segments].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));

  const eligibleSegments = sortedSegments.filter(isProxyArpEligibleSegment);
  const eligibleNdpUplinks = sortedSegments.filter((s) => isProxyNdpUplinkSegment(s, links));
  const eligibleNdpHosts = sortedSegments.filter((s) => isProxyNdpHostSegment(s, links));

  const segmentOptions = (() => {
    const items = eligibleSegments.map((s) => ({
      value: s.id,
      label: `${s.name} (${staticIpv4Subnets(s).filter((sub) => sub.prefix.bits < 32).map((sub) => sub.cidr).join(', ')})`,
    }));
    if (segment && !eligibleSegments.some((s) => s.id === segment)) {
      const found = segments.find((s) => s.id === segment);
      items.unshift({
        value: segment,
        label: found ? t('virtualIps.segmentOption.noStaticIpv4', { name: found.name }) : t('virtualIps.segmentOption.missing', { id: segment }),
      });
    }
    if (!segment) {
      items.unshift({
        value: '',
        label: eligibleSegments.length === 0 ? t('virtualIps.segmentOption.none') : t('virtualIps.segmentOption.choose'),
      });
    }
    return items;
  })();

  const ndpSegmentOptions = (
    eligible: Segment[],
    selectedId: string,
    emptyLabel: string,
    noneLabel: string,
    ineligibleNote: string,
  ) => {
    const items = eligible.map((s) => ({ value: s.id, label: ndpSegmentLabel(s) }));
    if (selectedId && !eligible.some((s) => s.id === selectedId)) {
      const found = segments.find((s) => s.id === selectedId);
      items.unshift({
        value: selectedId,
        label: found ? t('virtualIps.segmentOption.detail', { name: found.name, detail: ineligibleNote }) : t('virtualIps.segmentOption.missing', { id: selectedId }),
      });
    }
    if (!selectedId) {
      items.unshift({ value: '', label: eligible.length === 0 ? noneLabel : emptyLabel });
    }
    return items;
  };

  function changeKind(next: VirtualAddressKind) {
    setKind(next);
    if (
      next === 'proxyArp'
      && segment
      && !eligibleSegments.some((s) => s.id === segment)
      && !(saved && virtualAddressKind(saved.value) === 'proxyArp' && saved.value.segment === segment)
    ) {
      setSegment('');
    }
    if (
      next === 'proxyNdp'
      && segment
      && !eligibleNdpUplinks.some((s) => s.id === segment)
      && !(saved && virtualAddressKind(saved.value) === 'proxyNdp' && saved.value.segment === segment)
    ) {
      setSegment('');
    }
    setFailure('');
    setErrors((prev) => {
      if (!prev.has('kind') && !prev.has('segment') && !prev.has('hostSegment') && !prev.has('address')) return prev;
      const copy = new Map(prev);
      copy.delete('kind');
      copy.delete('segment');
      copy.delete('hostSegment');
      copy.delete('address');
      return copy;
    });
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setFailure('');
    const { errors: localErrors, stale } = checkVirtualIp(name, address, existingVips, saved?.value.id, {
      kind,
      segment,
      hostSegment,
      segments,
      links,
    });
    if (localErrors.size > 0) {
      setErrors(localErrors);
      setErrorFocusTick((tick) => tick + 1);
      if (stale) onRefused();
      return;
    }

    setBusy(true);
    setErrors(new Map());
    const body: Omit<VirtualAddress, 'id'> = {
      name: name.trim(),
      ...(kind === 'proxyArp' ? { kind: 'proxyArp', segment: segment.trim() } : {}),
      ...(kind === 'proxyNdp' ? { kind: 'proxyNdp', segment: segment.trim(), hostSegment: hostSegment.trim() } : {}),
      address: address.trim(),
      ...(description.trim() ? { description: description.trim() } : {}),
    };
    try {
      await onSave(body, saved);
      if (open.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!open.current) return;
      const fields = fieldErrors(error, (path) => {
        const field = vipFieldPattern.exec(path)?.[1] ?? '';
        if (field === 'segment' && kind === 'address') return '';
        if (field === 'hostSegment' && kind !== 'proxyNdp') return '';
        return field;
      });
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('virtualIps.noun')));
      if (fields.size > 0 && !fields.has('')) setErrorFocusTick((tick) => tick + 1);
    } finally {
      if (open.current) setBusy(false);
    }
  }

  const addressLocks = uses.filter((u) => u.locksAddress);
  const usedByDns = uses.some((u) => u.key === 'dns');
  const isProxyArp = kind === 'proxyArp';
  const isProxyNdp = kind === 'proxyNdp';
  const isHeldBlockDraft = kind === 'address'
    && virtualAddressFamily({ kind: 'address', address }) !== undefined
    && !isSingleVirtualAddress({ kind: 'address', address });

  return (
    <Drawer
      opened
      onClose={() => { if (!busy) onClose(); }}
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      withCloseButton={!busy}
      position="right"
      size="md"
      title={saved ? t('virtualIps.editor.editTitle', { name: saved.value.name }) : t('virtualIps.add')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close') }}
    >
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} tabIndex={-1} title={t('virtualIps.editor.notSaved')}>{failure}</SaveAlert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput
                data-autofocus
                label={t('virtualIps.field.name')}
                maxLength={128}
                required
                value={name}
                error={errors.get('name')}
                onChange={(event) => setName(event.currentTarget.value)}
              />
              <NativeSelect
                label={t('virtualIps.field.kind')}
                description={isProxyArp
                  ? t('virtualIps.field.kind.proxyArp')
                  : isProxyNdp
                    ? t('virtualIps.field.kind.proxyNdp')
                    : t('virtualIps.field.kind.address')}
                data={kindOptions}
                value={kind}
                error={errors.get('kind')}
                onChange={(event) => changeKind(event.currentTarget.value as VirtualAddressKind)}
              />
              {isProxyArp && (
                <NativeSelect
                  label={t('virtualIps.field.segment')}
                  description={t('virtualIps.field.segment.description')}
                  required
                  data={segmentOptions}
                  value={segment}
                  error={errors.get('segment')}
                  onChange={(event) => setSegment(event.currentTarget.value)}
                />
              )}
              {isProxyNdp && (
                <>
                  <NativeSelect
                    label={t('virtualIps.field.uplink')}
                    description={t('virtualIps.field.uplink.description')}
                    required
                    data={ndpSegmentOptions(eligibleNdpUplinks, segment, t('virtualIps.field.uplink.choose'), t('virtualIps.field.uplink.none'), t('virtualIps.field.uplink.ineligible'))}
                    value={segment}
                    error={errors.get('segment')}
                    onChange={(event) => setSegment(event.currentTarget.value)}
                  />
                  <NativeSelect
                    label={t('virtualIps.field.hostSegment')}
                    description={t('virtualIps.field.hostSegment.description')}
                    required
                    data={ndpSegmentOptions(eligibleNdpHosts, hostSegment, t('virtualIps.field.hostSegment.choose'), t('virtualIps.field.hostSegment.none'), t('virtualIps.field.hostSegment.ineligible'))}
                    value={hostSegment}
                    error={errors.get('hostSegment')}
                    onChange={(event) => setHostSegment(event.currentTarget.value)}
                  />
                </>
              )}
              <TextInput
                classNames={mono}
                label={isProxyNdp ? t('virtualIps.field.address') : t('virtualIps.field.addressOrPrefix')}
                description={isProxyArp
                  ? t('virtualIps.field.address.proxyArp')
                  : isProxyNdp
                    ? t('virtualIps.field.address.proxyNdp')
                    : t('virtualIps.field.address.address')}
                placeholder={isProxyArp ? t('virtualIps.field.address.placeholder.proxyArp') : isProxyNdp ? ndpExample : t('virtualIps.field.address.placeholder.address')}
                maxLength={64}
                required
                value={address}
                error={errors.get('address')}
                onChange={(event) => setAddress(event.currentTarget.value)}
              />
              {isProxyNdp && (
                <Alert color="blue" role="note" title={t('virtualIps.hostConfig.title')}>
                  {t('virtualIps.hostConfig.before')} <Text span ff="monospace" inherit>/128</Text> {t('virtualIps.hostConfig.middle')} <Text span ff="monospace" inherit>/64</Text> {t('virtualIps.hostConfig.after')}
                </Alert>
              )}
              {saved && usedByDns && (isProxyArp || isProxyNdp || isHeldBlockDraft) && (
                <Alert
                  color="yellow"
                  role="status"
                  title={t('virtualIps.dnsInUse.title')}
                >
                  {isProxyArp || isProxyNdp ? (
                    <>
                      {t('virtualIps.dnsInUse.kind.before')}{' '}
                      <Anchor component={Link} to="/network/dns" size="sm" onClick={onClose}>{t('virtualIps.use.dns')}</Anchor>{' '}
                      {t('virtualIps.dnsInUse.kind.after', { kind: virtualAddressKindLabel[isProxyArp ? 'proxyArp' : 'proxyNdp'] })}
                    </>
                  ) : (
                    <>
                      {t('virtualIps.dnsInUse.block.before')}{' '}
                      <Anchor component={Link} to="/network/dns" size="sm" onClick={onClose}>{t('virtualIps.use.dns')}</Anchor>{' '}
                      {t('virtualIps.dnsInUse.block.after')}
                    </>
                  )}
                </Alert>
              )}
              {saved && addressLocks.length > 0 && (
                <Alert
                  color="yellow"
                  role="status"
                  title={t('virtualIps.portForwardLock.title', { count: addressLocks.length })}
                >
                  {t('virtualIps.portForwardLock.body', { count: addressLocks.length, uses: addressLocks.map((u) => u.label).join(', ') })}
                </Alert>
              )}
              <Textarea
                autosize
                label={t('virtualIps.field.description')}
                maxLength={4096}
                minRows={2}
                maxRows={4}
                value={description}
                error={errors.get('description')}
                onChange={(event) => setDescription(event.currentTarget.value)}
              />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('virtualIps.cancel')}</Button>
            <Button loading={busy} type="submit">{saved ? t('virtualIps.save') : t('virtualIps.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

// Held firewall virtual IP addresses/blocks (on andaru-vip), IPv4 proxy ARP entries, and IPv6 proxy NDP entries.
export function VirtualIpsScreen({ api, session, onSaved, onSessionLost }: VirtualIpsScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  // Retry up to twice when a save lands between the two reads so virtual IPs and snapshot match versions.
  const load = useCallback(async () => {
    for (let tries = 0; ; tries++) {
      const [virtualAddresses, snapshot] = await Promise.all([api.virtualAddresses(), api.config()]);
      if (virtualAddresses.savedVersion === snapshot.savedVersion || tries === 2) return { virtualAddresses, snapshot };
    }
  }, [api]);
  const resource = useResource(load, onSessionLost);

  const [filter, setFilter] = useState('');
  const [editing, setEditing] = useState<SavedObject<VirtualAddress> | 'new'>();
  const [deletingId, setDeletingId] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  if (deletingId && resource.data && !resource.data.virtualAddresses.items.some((item) => item.value.id === deletingId)) {
    setDeletingId(undefined);
  }

  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  async function remove(item: SavedObject<VirtualAddress>) {
    if (!canWrite || busy) return;
    setBusy(true);
    setError('');
    let sessionLost = false;
    try {
      await api.deleteVirtualAddress(item.value.id, item.version);
      onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 401) {
        sessionLost = true;
        onSessionLost();
      } else if (mounted.current) {
        if (requestError instanceof ApiError && requestError.status === 412) {
          setError(t('virtualIps.delete.changed', { name: item.value.name }));
        } else if (requestError instanceof ApiError && requestError.status === 404) {
          setError(t('virtualIps.delete.gone', { name: item.value.name }));
        } else if (requestError instanceof ApiError && requestError.status === 422) {
          const portForwardDetail = requestError.details.find((d) => d.path === '/id' && d.message)?.message;
          setError(portForwardDetail ?? t('virtualIps.delete.inUse', { name: item.value.name }));
        } else {
          reportError(requestError, onSessionLost, setError);
        }
      }
    } finally {
      if (!sessionLost && mounted.current) {
        await resource.reload();
      }
      if (mounted.current) {
        setDeletingId(undefined);
        setBusy(false);
      }
    }
  }

  const atLimit = (resource.data?.virtualAddresses.items.length ?? 0) >= maxVirtualAddresses;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div>
          <Title order={2}>{t('virtualIps.title')}</Title>
          <Text c="dimmed">
            {t('virtualIps.intro.before')} <Text span ff="monospace" inherit>{vipLink}</Text> {t('virtualIps.intro.after')}
          </Text>
        </div>
        <Group gap="xs">
          <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('virtualIps.refresh')}</Button>
          {canWrite && (
            <Button size="xs" disabled={!resource.data || atLimit} onClick={() => setEditing('new')}>{t('virtualIps.add')}</Button>
          )}
        </Group>
      </Group>

      {error && <Alert color="red" role="alert" title={t('virtualIps.notChanged')} withCloseButton onClose={() => setError('')}>{error}</Alert>}

      <Loaded resource={resource} what={t('virtualIps.what')}>
        {({ virtualAddresses, snapshot }) => {
          const segmentById = new Map(snapshot.value.segments.map((s) => [s.id, s]));
          const sorted = [...virtualAddresses.items].sort((a, b) => a.value.name.localeCompare(b.value.name, undefined, { sensitivity: 'base' }));
          const words = filter.trim().toLowerCase().split(/\s+/).filter(Boolean);
          const rows = sorted.map((item) => {
            const kind = virtualAddressKind(item.value);
            const segmentName = kind !== 'address' && item.value.segment
              ? (segmentById.get(item.value.segment)?.name ?? item.value.segment)
              : undefined;
            const hostSegmentName = kind === 'proxyNdp' && item.value.hostSegment
              ? (segmentById.get(item.value.hostSegment)?.name ?? item.value.hostSegment)
              : undefined;
            return {
              item,
              kind,
              segmentName,
              hostSegmentName,
              family: virtualAddressFamily(item.value),
              uses: virtualAddressUses(item.value, snapshot),
            };
          });
          const shown = words.length === 0 ? rows : rows.filter(({ item, kind, segmentName, hostSegmentName, family, uses }) => {
            const v = item.value;
            const haystack = [
              v.name,
              virtualAddressKindLabel[kind],
              kind,
              segmentName ?? '',
              hostSegmentName ?? '',
              v.address,
              family ?? '',
              v.description ?? '',
              ...uses.map((u) => u.label),
            ].join(' ').toLowerCase();
            return words.every((w) => haystack.includes(w));
          });
          const deletingRow = deletingId ? rows.find((r) => r.item.value.id === deletingId) : undefined;
          const deleting = deletingRow?.item;
          const blockers = deletingRow?.uses ?? [];
          const editingSaved = editing && editing !== 'new' ? editing : undefined;
          const editingUses = editingSaved
            ? (rows.find((r) => r.item.value.id === editingSaved.value.id)?.uses ?? [])
            : [];

          return (
            <Stack>
              {canWrite && atLimit && (
                <Alert role="status" title={t('virtualIps.limit.title')}>
                  {t('virtualIps.limit.body', { max: maxVirtualAddresses })}
                </Alert>
              )}

              {sorted.length > 0 && (
                <TextInput
                  label={t('virtualIps.filter.label')}
                  placeholder={t('virtualIps.filter.placeholder')}
                  value={filter}
                  onChange={(event) => setFilter(event.currentTarget.value)}
                />
              )}

              {shown.length === 0 ? (
                <Alert role="status" title={t('virtualIps.empty.title')}>
                  {sorted.length === 0
                    ? (canWrite
                      ? t('virtualIps.empty.writable')
                      : t('virtualIps.empty.readOnly'))
                    : t('virtualIps.empty.filtered')}
                </Alert>
              ) : (
                <ScrollArea type="auto">
                  <Table className="data-table" verticalSpacing="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('virtualIps.column.name')}</Table.Th>
                        <Table.Th>{t('virtualIps.column.kind')}</Table.Th>
                        <Table.Th>{t('virtualIps.column.address')}</Table.Th>
                        <Table.Th>{t('virtualIps.column.segment')}</Table.Th>
                        <Table.Th>{t('virtualIps.column.usedBy')}</Table.Th>
                        {canWrite && <Table.Th><VisuallyHidden>{t('virtualIps.column.actions')}</VisuallyHidden></Table.Th>}
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {shown.map(({ item, kind, segmentName, hostSegmentName, family, uses }) => {
                        const v = item.value;
                        const segmentLabel = kind === 'proxyNdp'
                          ? (segmentName || hostSegmentName ? `${segmentName ?? '—'} → ${hostSegmentName ?? '—'}` : undefined)
                          : segmentName;
                        return (
                          <Table.Tr key={v.id}>
                            <Table.Td data-label={t('virtualIps.column.name')}>
                              <Stack gap={2} align="flex-start">
                                <Text size="sm" fw={600}>{v.name}</Text>
                                {v.description && <Text size="xs" c="dimmed">{v.description}</Text>}
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('virtualIps.column.kind')} data-column="kind">
                              <Badge size="xs" variant="light" color={kind === 'proxyArp' ? 'teal' : kind === 'proxyNdp' ? 'indigo' : 'gray'}>
                                {virtualAddressKindLabel[kind]}
                              </Badge>
                            </Table.Td>
                            <Table.Td data-label={t('virtualIps.column.address')}>
                              <Group gap="xs" wrap="wrap">
                                <Address value={v.address} />
                                {family && <Badge size="xs" variant="light" color={family === 'IPv6' ? 'violet' : 'blue'}>{family}</Badge>}
                              </Group>
                            </Table.Td>
                            <Table.Td data-label={t('virtualIps.column.segment')}>
                              {segmentLabel ? (
                                <Text size="sm">{segmentLabel}</Text>
                              ) : (
                                <Text size="sm" c="dimmed">—</Text>
                              )}
                            </Table.Td>
                            <Table.Td data-label={t('virtualIps.column.usedBy')}>
                              {uses.length === 0 ? (
                                <Text size="sm" c="dimmed">{t('virtualIps.notUsed')}</Text>
                              ) : (
                                <Group gap="xs" wrap="wrap">
                                  {uses.map((u) => (
                                    <Anchor key={u.key} component={Link} to={u.to} size="sm">{u.label}</Anchor>
                                  ))}
                                </Group>
                              )}
                            </Table.Td>
                            {canWrite && (
                              <Table.Td>
                                <Group gap="xs" justify="flex-end" wrap="nowrap">
                                  <Button size="compact-xs" variant="subtle" aria-label={t('virtualIps.edit.label', { name: v.name })} onClick={() => setEditing(item)}>{t('virtualIps.edit')}</Button>
                                  <Button size="compact-xs" variant="subtle" color="red" aria-label={t('virtualIps.delete.label', { name: v.name })} onClick={() => setDeletingId(v.id)}>{t('virtualIps.delete')}</Button>
                                </Group>
                              </Table.Td>
                            )}
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              )}

              {editing && (
                <VirtualIpEditor
                  key={editing === 'new' ? 'new' : editing.value.id}
                  saved={editingSaved}
                  existingVips={virtualAddresses.items}
                  segments={snapshot.value.segments}
                  links={snapshot.value.links}
                  uses={editingUses}
                  onClose={() => setEditing(undefined)}
                  onSessionLost={onSessionLost}
                  onRefused={() => { if (mounted.current) void resource.reload(); }}
                  onSave={async (vip, saved) => {
                    try {
                      await api.saveVirtualAddress(vip, saved);
                    } catch (requestError) {
                      if (!(requestError instanceof ApiError && requestError.status === 401) && mounted.current) {
                        await resource.reload();
                      }
                      throw requestError;
                    }
                    onSaved();
                    if (!saved && mounted.current) setFilter('');
                    if (mounted.current) await resource.reload();
                  }}
                />
              )}

              <Modal
                opened={Boolean(deleting)}
                onClose={() => { if (!busy) setDeletingId(undefined); }}
                closeOnClickOutside={!busy}
                closeOnEscape={!busy}
                withCloseButton={!busy}
                title={t('virtualIps.delete.title')}
                centered
                lockScroll={false}
                closeButtonProps={{ 'aria-label': t('common.close') }}
              >
                {deleting && (blockers.length > 0 ? (
                  <Stack>
                    <Text>
                      <strong>{deleting.value.name}</strong> (<Text span ff="monospace" inherit>{deleting.value.address}</Text>) {t('virtualIps.delete.blocked')}
                    </Text>
                    <ul className="fixed-rules">
                      {blockers.map((use) => (
                        <li key={use.key}>
                          <Anchor component={Link} to={use.to} size="sm" onClick={() => setDeletingId(undefined)}>{use.label}</Anchor>
                        </li>
                      ))}
                    </ul>
                    <Group justify="flex-end">
                      <Button variant="default" onClick={() => setDeletingId(undefined)}>{t('virtualIps.delete.keep')}</Button>
                    </Group>
                  </Stack>
                ) : (
                  <Stack>
                    <Text>
                      {t('virtualIps.delete.confirm.before')} <strong>{deleting.value.name}</strong> (<Text span ff="monospace" inherit>{deleting.value.address}</Text>){t('virtualIps.delete.confirm.after')}
                    </Text>
                    <Group justify="flex-end">
                      <Button variant="default" disabled={busy} onClick={() => setDeletingId(undefined)}>{t('virtualIps.cancel')}</Button>
                      <Button color="red" loading={busy} onClick={() => void remove(deleting)}>{t('virtualIps.delete.title')}</Button>
                    </Group>
                  </Stack>
                ))}
              </Modal>
            </Stack>
          );
        }}
      </Loaded>
    </Stack>
  );
}
