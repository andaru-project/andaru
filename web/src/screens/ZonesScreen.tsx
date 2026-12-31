import { Alert, Anchor, Button, CheckIcon, ColorSwatch, Drawer, Fieldset, Group, Modal, ScrollArea, Stack, Table, Text, Textarea, TextInput, Title, Tooltip, UnstyledButton } from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import { Link } from 'react-router';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { t } from '../i18n';
import { useResource } from '../useResource';
import type { SavedObject, Session, Snapshot, Zone, ZoneColor } from '../types';
import { zoneColor, zoneColors } from '../zones';
import { Loaded } from './Loaded';
import { SaveAlert } from './SaveAlert';
import { ZoneBadge, ZonePill } from './ZoneBadge';

interface ZonesScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

interface Use {
  key: string;
  label: string;
  to?: string;
}

const colorLabel = (color: ZoneColor) => t(`zones.color.${color}`);

const colorOptions: ReadonlyArray<ZoneColor | ''> = ['', ...zoneColors];

const zoneFieldPattern = /^(?:\/zones\/\d+)?\/(name|description|color)(?:\/|$)/;

// Where a saved zone is named across interfaces, firewall rules, NAT and VPNs.
function zoneUses(id: string, snapshot: Snapshot): Use[] {
  const found: Use[] = [];
  for (const segment of snapshot.value.segments) {
    if (segment.zone === id) found.push({ key: `seg:${segment.id}`, label: t('zones.use.interface', { name: segment.name }), to: '/network/interfaces' });
  }
  (snapshot.value.rules ?? []).forEach((rule, index) => {
    if (rule.from.zones.includes(id) || rule.to.zones.includes(id)) {
      found.push({ key: `rul:${rule.id}`, label: t('zones.use.rule', { position: index + 1, name: rule.name }), to: '/firewall/rules' });
    }
  });
  (snapshot.value.nat?.portForwards ?? []).forEach((pf, index) => {
    if (pf.ingressZones.includes(id)) {
      found.push({ key: `pfw:${pf.id}`, label: t('zones.use.portForward', { position: index + 1, name: pf.name }), to: '/firewall/nat' });
    }
  });
  (snapshot.value.nat?.oneToOne ?? []).forEach((entry, index) => {
    if (entry.zone === id) {
      found.push({ key: `o2o:${entry.id}`, label: t('zones.use.oneToOne', { position: index + 1, name: entry.name }), to: '/firewall/nat' });
    }
  });
  for (const wg of snapshot.value.vpn?.wireguard ?? []) {
    if (wg.zone === id) found.push({ key: `wg:${wg.id}`, label: t('zones.use.wireguard', { name: wg.name }), to: '/vpn/wireguard' });
  }
  for (const c of snapshot.value.vpn?.ipsec ?? []) {
    if (c.zone === id) found.push({ key: `ips:${c.id}`, label: t('zones.use.ipsec', { name: c.name }), to: '/vpn/ipsec' });
  }
  for (const o of snapshot.value.vpn?.openvpn ?? []) {
    if (o.zone === id) found.push({ key: `ovpn:${o.id}`, label: t('zones.use.openvpn', { name: o.name }), to: '/vpn/openvpn' });
  }
  return found;
}

function ZoneEditor({
  saved,
  existingZones,
  onClose,
  onSessionLost,
  onAbandoned,
  onRefused,
  onSave,
}: {
  saved?: SavedObject<Zone>;
  existingZones: Array<SavedObject<Zone>>;
  onClose(): void;
  onSessionLost(): void;
  onAbandoned(message: string): void;
  onRefused(): void;
  onSave(zone: Omit<Zone, 'id'>, saved?: SavedObject<Zone>): Promise<void>;
}) {
  const initialColor = saved?.value.color && zoneColors.includes(saved.value.color) ? saved.value.color : '';
  const [name, setName] = useState(saved?.value.name ?? '');
  const [description, setDescription] = useState(saved?.value.description ?? '');
  const [color, setColor] = useState<ZoneColor | ''>(initialColor);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);

  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  const failureRef = useRef<HTMLDivElement>(null);
  const radioRefs = useRef<Array<HTMLButtonElement | null>>([]);
  useEffect(() => {
    if (!failure) return;
    failureRef.current?.scrollIntoView?.({ block: 'nearest' });
    if (errors.size === 0 || errors.has('')) failureRef.current?.focus?.();
  }, [failure, errors]);

  function onColorKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const idx = colorOptions.indexOf(color);
    let nextIdx = -1;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') nextIdx = (idx + 1) % colorOptions.length;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') nextIdx = (idx - 1 + colorOptions.length) % colorOptions.length;
    else if (event.key === 'Home') nextIdx = 0;
    else if (event.key === 'End') nextIdx = colorOptions.length - 1;
    if (nextIdx < 0) return;
    event.preventDefault();
    setColor(colorOptions[nextIdx]);
    radioRefs.current[nextIdx]?.focus();
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setFailure('');
    const trimmed = name.trim();
    if (!trimmed) {
      setErrors(new Map([['name', t('zones.editor.nameRequired')]]));
      return;
    }
    if (existingZones.some((z) => z.value.id !== saved?.value.id && z.value.name === trimmed)) {
      setErrors(new Map([['name', t('zones.editor.nameTaken')]]));
      onRefused();
      return;
    }
    setBusy(true);
    setErrors(new Map());
    const body: Omit<Zone, 'id'> = {
      name: trimmed,
      ...(description.trim() ? { description: description.trim() } : {}),
      ...(color ? { color } : {}),
    };
    try {
      await onSave(body, saved);
      if (open.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!open.current) return onAbandoned(saveFailure(error, new Map(), t('zones.noun')));
      const fields = fieldErrors(error, zoneFieldPattern);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('zones.noun')));
    } finally {
      if (open.current) setBusy(false);
    }
  }

  const previewName = name.trim() || t('zones.editor.preview');
  const autoShade = zoneColor(previewName);

  return (
    <Drawer
      opened
      onClose={onClose}
      position="right"
      size="md"
      title={saved ? t('zones.editor.editTitle', { name: saved.value.name }) : t('zones.add')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close') }}
    >
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} tabIndex={-1} title={t('zones.editor.notSaved')}>{failure}</SaveAlert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput
                data-autofocus
                label={t('zones.editor.name')}
                maxLength={128}
                required
                value={name}
                error={errors.get('name')}
                onChange={(event) => setName(event.currentTarget.value)}
              />
              <Textarea
                autosize
                label={t('common.description')}
                maxLength={4096}
                minRows={2}
                maxRows={4}
                value={description}
                error={errors.get('description')}
                onChange={(event) => setDescription(event.currentTarget.value)}
              />
              <Stack gap="xs">
                <Group justify="space-between" align="center">
                  <Text size="sm" fw={500}>{t('zones.colour')}</Text>
                  <ZonePill name={previewName} color={color || undefined} />
                </Group>
                <Text size="xs" c="dimmed">
                  {t('zones.editor.colourHelp', { shade: colorLabel(autoShade) })}
                </Text>
                <Group gap="xs" role="radiogroup" aria-label={t('zones.editor.colourGroup')} onKeyDown={onColorKeyDown}>
                  <Button
                    ref={(el) => { radioRefs.current[0] = el; }}
                    type="button"
                    size="compact-xs"
                    variant={color === '' ? 'filled' : 'default'}
                    role="radio"
                    aria-checked={color === ''}
                    tabIndex={color === '' ? 0 : -1}
                    onClick={() => setColor('')}
                  >
                    {t('zones.automatic')}
                  </Button>
                  {zoneColors.map((shade, index) => {
                    const selected = color === shade;
                    return (
                      <Tooltip key={shade} label={colorLabel(shade)}>
                        <UnstyledButton
                          ref={(el) => { radioRefs.current[index + 1] = el; }}
                          type="button"
                          role="radio"
                          aria-checked={selected}
                          aria-label={colorLabel(shade)}
                          tabIndex={selected ? 0 : -1}
                          onClick={() => setColor(shade)}
                          style={{
                            padding: 2,
                            borderRadius: 999,
                            // A shadow, as the outline is the focus's.
                            boxShadow: selected ? `0 0 0 2px var(--mantine-color-${shade}-filled)` : undefined,
                            outlineOffset: 3,
                          }}
                        >
                          <ColorSwatch color={`var(--mantine-color-${shade}-7)`} size={22}>
                            {selected && <CheckIcon aria-hidden="true" style={{ width: 11, height: 11, color: shade === 'lime' ? '#111' : '#fff' }} />}
                          </ColorSwatch>
                        </UnstyledButton>
                      </Tooltip>
                    );
                  })}
                </Group>
                {errors.get('color') && <Text size="xs" className="error-text">{errors.get('color')}</Text>}
              </Stack>
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{t(saved ? 'zones.editor.save' : 'zones.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

// Firewall zones: security boundaries grouping interfaces for rules and NAT.
export function ZonesScreen({ api, session, onSaved, onSessionLost }: ZonesScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  // Retry up to twice when a save lands between the two reads so zones and snapshot match versions.
  const load = useCallback(async () => {
    for (let tries = 0; ; tries++) {
      const [zones, snapshot] = await Promise.all([api.zones(), api.config()]);
      if (zones.savedVersion === snapshot.savedVersion || tries === 2) return { zones, snapshot };
    }
  }, [api]);
  const resource = useResource(load, onSessionLost);

  const [filter, setFilter] = useState('');
  const [editing, setEditing] = useState<SavedObject<Zone> | 'new'>();
  const [deletingId, setDeletingId] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  if (deletingId && resource.data && !resource.data.zones.items.some((item) => item.value.id === deletingId)) {
    setDeletingId(undefined);
  }

  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  async function remove(item: SavedObject<Zone>) {
    if (!canWrite || busy) return;
    setBusy(true);
    setError('');
    try {
      await api.deleteZone(item.value.id, item.version);
      onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 412) {
        setError(t('zones.conflict', { name: item.value.name }));
      } else {
        reportError(requestError, onSessionLost, setError);
      }
      if (requestError instanceof ApiError && requestError.status === 401) return;
    }
    await resource.reload();
    if (mounted.current) {
      setDeletingId(undefined);
      setBusy(false);
    }
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div>
          <Title order={2}>{t('zones.title')}</Title>
          <Text c="dimmed">{t('zones.intro')}</Text>
        </div>
        <Group gap="xs">
          <Button size="xs" variant="default" loading={resource.loading} onClick={() => void resource.reload()}>{t('common.refresh')}</Button>
          {canWrite && <Button size="xs" onClick={() => setEditing('new')}>{t('zones.add')}</Button>}
        </Group>
      </Group>

      {error && <SaveAlert title={t('zones.notChanged')} withCloseButton onClose={() => setError('')}>{error}</SaveAlert>}

      <Loaded resource={resource} what={t('zones.what')}>
        {({ zones, snapshot }) => {
          const sorted = [...zones.items].sort((a, b) => a.value.name.localeCompare(b.value.name, undefined, { sensitivity: 'base' }));
          const words = filter.trim().toLowerCase().split(/\s+/).filter(Boolean);
          const rows = sorted.map((item) => ({ item, uses: zoneUses(item.value.id, snapshot) }));
          const shown = words.length === 0 ? rows : rows.filter(({ item, uses }) => {
            const z = item.value;
            const autoLabel = colorLabel(zoneColor(z.name, z.color));
            const haystack = [z.name, z.description ?? '', z.color ?? '', z.color ? colorLabel(z.color) : t('zones.automatic'), autoLabel, ...uses.map((u) => u.label)].join(' ').toLowerCase();
            return words.every((w) => haystack.includes(w));
          });
          const deleting = deletingId ? zones.items.find((item) => item.value.id === deletingId) : undefined;
          const blockers = deleting ? zoneUses(deleting.value.id, snapshot) : [];

          return (
            <Stack>
              {sorted.length > 0 && (
                <TextInput
                  label={t('zones.filter.label')}
                  placeholder={t('zones.filter.placeholder')}
                  value={filter}
                  onChange={(event) => setFilter(event.currentTarget.value)}
                />
              )}

              {shown.length === 0 ? (
                <Alert role="status" title={t('zones.empty.title')}>
                  {t(sorted.length === 0 ? 'zones.empty.none' : 'zones.empty.noMatch')}
                </Alert>
              ) : (
                <ScrollArea type="auto">
                  <Table className="data-table" verticalSpacing="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('zones.column.zone')}</Table.Th>
                        <Table.Th>{t('zones.colour')}</Table.Th>
                        <Table.Th>{t('zones.column.usedBy')}</Table.Th>
                        {canWrite && <Table.Th><span className="sr-only">{t('common.actions')}</span></Table.Th>}
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {shown.map(({ item, uses }) => {
                        const z = item.value;
                        const resolved = zoneColor(z.name, z.color);
                        return (
                          <Table.Tr key={z.id}>
                            <Table.Td>
                              <Stack gap={2} align="flex-start">
                                <ZoneBadge name={z.name} color={z.color} />
                                {z.description && <Text size="xs" c="dimmed">{z.description}</Text>}
                              </Stack>
                            </Table.Td>
                            <Table.Td>
                              {z.color ? (
                                <Text size="sm">{zoneColors.includes(z.color) ? colorLabel(z.color) : z.color}</Text>
                              ) : (
                                <Text size="sm" c="dimmed">{t('zones.automaticShade', { shade: colorLabel(resolved) })}</Text>
                              )}
                            </Table.Td>
                            <Table.Td>
                              {uses.length === 0 ? (
                                <Text size="sm" c="dimmed">{t('zones.notUsed')}</Text>
                              ) : (
                                <Group gap="xs" wrap="wrap">
                                  {uses.map((u) => (
                                    u.to
                                      ? <Anchor key={u.key} component={Link} to={u.to} size="sm">{u.label}</Anchor>
                                      : <Text key={u.key} size="sm">{u.label}</Text>
                                  ))}
                                </Group>
                              )}
                            </Table.Td>
                            {canWrite && (
                              <Table.Td>
                                <Group gap="xs" justify="flex-end" wrap="nowrap">
                                  <Button size="compact-xs" variant="subtle" aria-label={t('zones.row.edit', { name: z.name })} onClick={() => setEditing(item)}>{t('common.edit')}</Button>
                                  <Button size="compact-xs" variant="subtle" color="red" aria-label={t('zones.row.delete', { name: z.name })} onClick={() => setDeletingId(z.id)}>{t('common.delete')}</Button>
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
                <ZoneEditor
                  key={editing === 'new' ? 'new' : editing.value.id}
                  saved={editing === 'new' ? undefined : editing}
                  existingZones={zones.items}
                  onClose={() => setEditing(undefined)}
                  onSessionLost={onSessionLost}
                  onAbandoned={setError}
                  onRefused={() => void resource.reload()}
                  onSave={async (zone, saved) => {
                    try {
                      await api.saveZone(zone, saved);
                    } catch (requestError) {
                      if (!(requestError instanceof ApiError && requestError.status === 401)) await resource.reload();
                      throw requestError;
                    }
                    onSaved();
                    if (!saved) setFilter('');
                    await resource.reload();
                  }}
                />
              )}

              <Modal
                opened={Boolean(deleting)}
                onClose={() => setDeletingId(undefined)}
                title={t('zones.delete.title')}
                centered
                lockScroll={false}
                closeButtonProps={{ 'aria-label': t('common.close') }}
              >
                {deleting && (blockers.length > 0 ? (
                  <Stack>
                    <Text><strong>{deleting.value.name}</strong> {t('zones.delete.blocked')}</Text>
                    <ul className="fixed-rules">
                      {blockers.map((use) => (
                        <li key={use.key}>
                          {use.to ? <Anchor component={Link} to={use.to} size="sm" onClick={() => setDeletingId(undefined)}>{use.label}</Anchor> : use.label}
                        </li>
                      ))}
                    </ul>
                    <Group justify="flex-end">
                      <Button variant="default" onClick={() => setDeletingId(undefined)}>{t('zones.delete.keep')}</Button>
                    </Group>
                  </Stack>
                ) : (
                  <Stack>
                    <Text>{t('zones.delete.before')} <strong>{deleting.value.name}</strong>{t('zones.delete.after')}</Text>
                    <Group justify="flex-end">
                      <Button variant="default" disabled={busy} onClick={() => setDeletingId(undefined)}>{t('common.cancel')}</Button>
                      <Button color="red" loading={busy} onClick={() => void remove(deleting)}>{t('zones.delete.title')}</Button>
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
