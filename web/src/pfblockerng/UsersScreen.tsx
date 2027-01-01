import { Alert, Button, Drawer, Fieldset, Group, Modal, MultiSelect, ScrollArea, Stack, Table, TagsInput, Text, Textarea, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useState, type FormEvent, type ReactNode, type RefObject } from 'react';
import { isAliasLiteral } from '../aliasLiteral';
import { ApiError, type ApiClient } from '../api';
import { locale, t } from '../i18n';
import { usePanelSave, type PanelProps } from '../panelSave';
import type { PfbUser, PfbUserGroup } from '../pfblockerng';
import { AliasMultiSelect, type AliasOption } from '../screens/AliasPicker';
import { Loaded } from '../screens/Loaded';
import type { LeaseState, LeaseView, SavedList, SavedObject, Session } from '../types';
import { useResource } from '../useResource';

interface PfbUsersScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Open = { what: 'user' | 'group'; saved?: SavedObject<PfbUser> | SavedObject<PfbUserGroup>; remove?: boolean };
type SavedUser = SavedObject<PfbUser>;
type SavedGroup = SavedObject<PfbUserGroup>;

const byName = <T extends { name: string }>({ items }: SavedList<T>) => items.toSorted((a, b) => a.value.name.localeCompare(b.value.name, locale));
const names = (items: string[]) => new Intl.ListFormat(locale).format(items);
const has = (group: PfbUserGroup, user: string) => group.users?.includes(user) ?? false;

export function PfbUsersScreen({ api, session, onSaved, onSessionLost }: PfbUsersScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const [notice, setNotice] = useState('');
  const [failure, setFailure] = useState('');
  const [open, setOpen] = useState<Open>();

  const resource = useResource(useCallback(async () => {
    const [users, groups, { value }] = await Promise.all([api.pfbUsers(), api.pfbUserGroups(), api.config()]);
    return {
      users: byName(users),
      groups: byName(groups),
      policies: value.pfblockerng?.policies ?? [],
      aliases: (value.aliases?.addresses ?? []).map(({ id, name }) => ({ value: id, label: name })),
    };
  }, [api]), onSessionLost);

  function saved(message: string) {
    setNotice(message);
    setFailure('');
    onSaved();
    void resource.reload();
  }

  const panel = { api, onSaved: saved, onRefused: () => void resource.reload(), onAbandoned: (message: string) => { setNotice(''); setFailure(message); }, onSessionLost, onClose: () => setOpen(undefined) };

  return (
    <Stack>
      <div><Title order={2}>{t('page.pfblockerng.users')}</Title><Text c="dimmed">{t('pfb.users.intro')}</Text></div>
      {notice && <Alert color="green" role="status" withCloseButton closeButtonLabel={t('common.close')} onClose={() => setNotice('')}>{notice}</Alert>}
      {failure && <Alert color="red" role="alert" title={t('common.notSaved')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setFailure('')}>{failure}</Alert>}
      <Loaded resource={resource} what={t('pfb.users.what')}>
        {({ users, groups, policies, aliases }) => {
          const aliasName = new Map(aliases.map(({ value, label }) => [value, label]));
          const userName = new Map(users.map(({ value }) => [value.id, value.name]));
          const members = ({ users: of = [], networks = [], aliases: lists = [] }: PfbUserGroup) => [...of.map((id) => userName.get(id) ?? id), ...lists.map((id) => aliasName.get(id) ?? id), ...networks];
          const groupsOf = (user: string) => groups.filter(({ value }) => has(value, user)).map(({ value }) => value.name);
          const policiesOf = (group: string) => policies.filter((policy) => policy.userGroups.includes(group)).map((policy) => policy.name);
          const actions = (what: Open['what'], item: SavedUser | SavedGroup) => canWrite && (
            <Table.Td className="row-actions">
              <Group gap="xs" wrap="nowrap">
                <Button size="compact-xs" variant="default" aria-label={t(`pfb.${what}s.row.edit`, { name: item.value.name })} onClick={() => setOpen({ what, saved: item })}>{t('common.edit')}</Button>
                <Button size="compact-xs" variant="subtle" color="red" aria-label={t(`pfb.${what}s.row.delete`, { name: item.value.name })} onClick={() => setOpen({ what, saved: item, remove: true })}>{t('common.delete')}</Button>
              </Group>
            </Table.Td>
          );
          return (
            <Stack gap="xl">
              <Section id="pfb-users" title={t('pfb.users.title')} text={t('pfb.users.help')} add={canWrite && <Button size="xs" onClick={() => setOpen({ what: 'user' })}>{t('pfb.users.add')}</Button>}>
                {users.length === 0 ? <Alert role="status" title={t('pfb.users.empty')}>{t(canWrite ? 'pfb.users.empty.add' : 'pfb.empty.readOnly')}</Alert> : (
                  <Rows label={t('pfb.users.title')} columns={[t('common.name'), t('pfb.users.addresses'), t('pfb.groups.title')]} actions={canWrite}>
                    {users.map((item) => (
                      <Table.Tr key={item.value.id}>
                        <Name {...item.value} />
                        <Table.Td className="labelled" data-label={t('pfb.users.addresses')}><Text size="sm">{item.value.identifiers.join(', ')}</Text></Table.Td>
                        <Table.Td className="labelled" data-label={t('pfb.groups.title')}><Names of={groupsOf(item.value.id)} none={t('pfb.users.noGroup')} /></Table.Td>
                        {actions('user', item)}
                      </Table.Tr>
                    ))}
                  </Rows>
                )}
              </Section>
              <Section id="pfb-groups" title={t('pfb.groups.title')} text={t('pfb.groups.help')} add={canWrite && <Button size="xs" onClick={() => setOpen({ what: 'group' })}>{t('pfb.groups.add')}</Button>}>
                {groups.length === 0 ? <Alert role="status" title={t('pfb.groups.empty')}>{t(canWrite ? 'pfb.groups.empty.add' : 'pfb.empty.readOnly')}</Alert> : (
                  <Rows label={t('pfb.groups.title')} columns={[t('common.name'), t('pfb.groups.members'), t('pfb.groups.usedBy')]} actions={canWrite}>
                    {groups.map((item) => (
                      <Table.Tr key={item.value.id}>
                        <Name {...item.value} />
                        <Table.Td className="labelled" data-label={t('pfb.groups.members')}><Names of={members(item.value)} none={t('pfb.groups.nobody')} /></Table.Td>
                        <Table.Td className="labelled" data-label={t('pfb.groups.usedBy')}><Names of={policiesOf(item.value.id)} none={t('pfb.groups.noPolicy')} /></Table.Td>
                        {actions('group', item)}
                      </Table.Tr>
                    ))}
                  </Rows>
                )}
              </Section>
              {open && !open.remove && open.what === 'user' && <UserEditor {...panel} session={session} saved={open.saved as SavedUser | undefined} users={users} groups={groups} />}
              {open && !open.remove && open.what === 'group' && <GroupEditor {...panel} saved={open.saved as SavedGroup | undefined} users={users} aliases={aliases} />}
              {open?.saved && open.remove && <DeletePanel {...panel} what={open.what} saved={open.saved} usedBy={(open.what === 'user' ? groupsOf : policiesOf)(open.saved.value.id)} />}
            </Stack>
          );
        }}
      </Loaded>
    </Stack>
  );
}

function Section({ id, title, text, add, children }: { id: string; title: string; text: string; add: ReactNode; children: ReactNode }) {
  return (
    <Stack component="section" gap="sm" aria-labelledby={id}>
      <Group justify="space-between" align="flex-end">
        <div><Title order={3} size="h4" id={id}>{title}</Title><Text size="sm" c="dimmed">{text}</Text></div>
        {add}
      </Group>
      {children}
    </Stack>
  );
}

function Rows({ label, columns, actions, children }: { label: string; columns: string[]; actions: boolean; children: ReactNode }) {
  return (
    <ScrollArea>
      <Table className="data-table compact" verticalSpacing="xs" aria-label={label}>
        <Table.Thead><Table.Tr>{columns.map((column) => <Table.Th key={column}>{column}</Table.Th>)}{actions && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
        <Table.Tbody>{children}</Table.Tbody>
      </Table>
    </ScrollArea>
  );
}

function Name({ name, description }: { name: string; description?: string }) {
  return <Table.Td data-label={t('common.name')}><Text size="sm" fw={600}>{name}</Text>{description && <Text size="sm" c="dimmed">{description}</Text>}</Table.Td>;
}

function Names({ of, none }: { of: string[]; none: string }) {
  return of.length > 0 ? <Text size="sm">{names(of)}</Text> : <Text size="sm" c="dimmed">{none}</Text>;
}

// listErrors is what the engine said about the entries of the list at path, each after the entry it is about.
function listErrors(errors: Map<string, string>, path: string, entries: string[]) {
  return [...errors].flatMap(([at, message]) => {
    if (at === path) return [message];
    const [list, index] = at.split('/');
    return list === path ? [t('pfb.users.entryError', { entry: entries[Number(index)] ?? '', message })] : [];
  }).join(' ');
}

const without = (errors: Map<string, string>, ...lists: string[]) => new Map([...errors].filter(([path]) => !lists.includes(path.split('/')[0])));

interface Device { mac: string; name: string; address: string }

// devicesOf is each device that has a lease, once, with its IPv4 address when it has one: active leases go before old ones.
function devicesOf({ v4, v6 }: LeaseView) {
  const devices = new Map<string, Device>();
  const old = ({ state }: { state: LeaseState }) => Number(state !== 'active');
  for (const { mac, hostname, address } of [...v4, ...v6].toSorted((a, b) => old(a) - old(b))) {
    if (!mac) continue;
    const known = devices.get(mac.toLowerCase());
    if (!known) devices.set(mac.toLowerCase(), { mac: mac.toLowerCase(), name: hostname, address });
    else known.name ||= hostname;
  }
  return devices;
}

function UserEditor({ session, saved, users, groups: now, ...panel }: PanelProps & { session: Session; saved?: SavedUser; users: SavedUser[]; groups: SavedGroup[] }) {
  const { api, onClose, onSessionLost } = panel;
  // The versions that the panel opened on: the page may read newer ones behind it.
  const [groups] = useState(now);
  const [name, setName] = useState(saved?.value.name ?? '');
  const [description, setDescription] = useState(saved?.value.description ?? '');
  const [identifiers, setIdentifiers] = useState(saved?.value.identifiers ?? []);
  const [member, setMember] = useState(() => groups.filter(({ value }) => saved && has(value, saved.value.id)).map(({ value }) => value.id));
  const [devices, setDevices] = useState(new Map<string, Device>());
  const { form, errors, alert, busy, save, refuse, setErrors } = usePanelSave(/^\/operations\/0\/value\/(name|description|identifiers(?:\/\d+)?)$/, (error) => t(error instanceof ApiError && error.collection === 'pfblockerng.userGroups' ? 'pfb.groups.noun' : 'pfb.users.noun'), panel);

  // The leases only suggest: without them an address is typed.
  const canSuggest = session.capabilities.includes('status.read');
  useEffect(() => {
    if (!canSuggest) return undefined;
    let open = true;
    api.leases().then((leases) => { if (open) setDevices(devicesOf(leases)); }, (error: unknown) => { if (open && error instanceof ApiError && error.status === 401) onSessionLost(); });
    return () => { open = false; };
    // Once, as the panel opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const free = (device: Device) => !taken.has(device.mac) && !taken.has(device.address);
  const taken = new Set(users.filter(({ value }) => value.id !== saved?.value.id).flatMap(({ value }) => value.identifiers));

  // An entry may hold several addresses, as pasted or left in the field, or be part of the name of one device.
  const read = (entries: string[]) => [...new Set(entries.flatMap((entry) => entry.split(/[\s,]+/)).filter(Boolean).map((entry) => {
    const named = /[.:]/.test(entry) ? [] : [...devices.values()].filter((device) => free(device) && device.name.toLowerCase().includes(entry.toLowerCase()));
    return named.length === 1 ? named[0].mac : entry;
  }))];

  function submit(event: FormEvent) {
    event.preventDefault();
    const missing = new Map<string, string>();
    if (!name.trim()) missing.set('name', t('pfb.users.nameRequired'));
    if (identifiers.length === 0) missing.set('identifiers', t('pfb.users.addressRequired'));
    if (missing.size > 0) return refuse(missing);
    const user = { name: name.trim(), ...(description.trim() ? { description: description.trim() } : {}), identifiers };
    const changed = groups.map((group) => ({ saved: group, member: member.includes(group.value.id) })).filter((group) => group.member !== (saved !== undefined && has(group.saved.value, saved.value.id)));
    void save(() => api.savePfbUser(user, saved, changed), t('pfb.users.saved', { name: user.name }));
  }

  return (
    <EditorDrawer title={saved ? t('common.editNamed', { name: saved.value.name }) : t('pfb.users.add')} submitLabel={t('pfb.users.save')} {...{ form, alert, busy, onClose, submit }}>
      <TextInput data-autofocus label={t('common.name')} placeholder={t('pfb.users.namePlaceholder')} maxLength={128} required value={name} error={errors.get('name')} onChange={(event) => setName(event.currentTarget.value)} />
      <Textarea autosize label={t('common.description')} maxLength={4096} minRows={1} maxRows={4} value={description} error={errors.get('description')} onChange={(event) => setDescription(event.currentTarget.value)} />
      <TagsInput
        label={t('pfb.users.addresses')}
        description={t('pfb.users.addresses.help')}
        required
        clearable
        splitChars={[',', ' ', '\t', '\n', '\r']}
        data={[...devices.values()].filter(free).map(({ mac }) => mac)}
        filter={({ options, search }) => options.filter((option) => {
          const device = 'value' in option && devices.get(option.value);
          return device && !identifiers.includes(device.mac) && `${device.name} ${device.mac} ${device.address}`.toLowerCase().includes(search.trim().toLowerCase());
        })}
        renderOption={({ option }) => {
          const device = devices.get(option.value);
          return <div><Text size="sm">{device?.name || option.value}</Text><Text size="xs" c="dimmed">{device?.name ? `${option.value} · ${device.address}` : device?.address}</Text></div>;
        }}
        value={identifiers}
        error={listErrors(errors, 'identifiers', identifiers)}
        onChange={(next) => { setIdentifiers(read(next)); setErrors(without(errors, 'identifiers')); }}
      />
      <MultiSelect label={t('pfb.groups.title')} description={t('pfb.users.groups.help')} searchable clearable data={groups.map(({ value }) => ({ value: value.id, label: value.name }))} nothingFoundMessage={t('pfb.groups.noneFound')} value={member} onChange={setMember} />
    </EditorDrawer>
  );
}

function GroupEditor({ saved, users, aliases, ...panel }: PanelProps & { saved?: SavedGroup; users: SavedUser[]; aliases: AliasOption[] }) {
  const { api, onClose, onSessionLost } = panel;
  const [name, setName] = useState(saved?.value.name ?? '');
  const [description, setDescription] = useState(saved?.value.description ?? '');
  const [who, setWho] = useState(saved?.value.users ?? []);
  const [addresses, setAddresses] = useState([...(saved?.value.aliases ?? []), ...(saved?.value.networks ?? [])]);
  const { form, errors, alert, busy, save, refuse, setErrors } = usePanelSave(/^\/(name|description|(?:users|networks|aliases)(?:\/\d+)?)$/, t('pfb.groups.noun'), panel);
  const networks = addresses.filter((entry) => isAliasLiteral('addresses', entry));
  const named = addresses.filter((entry) => !networks.includes(entry));
  const aliasNames = named.map((id) => aliases.find(({ value }) => value === id)?.label ?? id);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!name.trim()) return refuse(new Map([['name', t('pfb.groups.nameRequired')]]));
    const group = { name: name.trim(), ...(description.trim() ? { description: description.trim() } : {}), users: who, networks, aliases: named };
    void save(() => api.savePfbUserGroup(group, saved), t('pfb.groups.saved', { name: group.name }));
  }

  return (
    <EditorDrawer title={saved ? t('common.editNamed', { name: saved.value.name }) : t('pfb.groups.add')} submitLabel={t('pfb.groups.save')} {...{ form, alert, busy, onClose, submit }}>
      <TextInput data-autofocus label={t('common.name')} placeholder={t('pfb.groups.namePlaceholder')} maxLength={128} required value={name} error={errors.get('name')} onChange={(event) => setName(event.currentTarget.value)} />
      <Textarea autosize label={t('common.description')} maxLength={4096} minRows={1} maxRows={4} value={description} error={errors.get('description')} onChange={(event) => setDescription(event.currentTarget.value)} />
      <MultiSelect label={t('pfb.users.title')} searchable clearable data={users.map(({ value }) => ({ value: value.id, label: value.name }))} nothingFoundMessage={t('pfb.users.noneFound')} value={who} error={listErrors(errors, 'users', who.map((id) => users.find(({ value }) => value.id === id)?.value.name ?? id))} onChange={(next) => { setWho(next); setErrors(without(errors, 'users')); }} />
      <AliasMultiSelect
        api={api}
        aliasType="addresses"
        excludeRanges
        nothingFoundMessage={t('pfb.groups.addresses.none')}
        label={t('pfb.groups.addresses')}
        description={t('pfb.groups.addresses.help')}
        initialOptions={aliases}
        clearable
        value={addresses}
        error={[listErrors(errors, 'aliases', aliasNames), listErrors(errors, 'networks', networks)].filter(Boolean).join(' ')}
        onChange={(next) => { setAddresses(next); setErrors(without(errors, 'networks', 'aliases')); }}
        onSessionLost={onSessionLost}
      />
    </EditorDrawer>
  );
}

function EditorDrawer({ title, submitLabel, form, alert, busy, onClose, submit, children }: { title: string; submitLabel: string; form: RefObject<HTMLFormElement | null>; alert: ReactNode; busy: boolean; onClose(): void; submit(event: FormEvent): void; children: ReactNode }) {
  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={title} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={form} onSubmit={submit} noValidate>
        <Stack>
          {alert}
          <Fieldset variant="unstyled" disabled={busy}><Stack>{children}</Stack></Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{submitLabel}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

function DeletePanel({ what, saved, usedBy, ...panel }: PanelProps & { what: Open['what']; saved: SavedUser | SavedGroup; usedBy: string[] }) {
  const { api, onClose } = panel;
  const { alert, busy, save } = usePanelSave(/^$/, t(`pfb.${what}s.noun`), panel);
  const { id, name } = saved.value;
  const used = usedBy.length > 0;
  const remove = () => (what === 'user' ? api.deletePfbUser(id, saved.version) : api.deletePfbUserGroup(id, saved.version));
  return (
    <Modal opened onClose={onClose} centered lockScroll={false} title={t(used ? 'pfb.users.delete.cannot' : 'pfb.users.delete.title', { name })} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <Stack>
        {/* A group or a policy may have begun to use it: once the page has read that, the text below says so. */}
        {!used && alert}
        <Text size="sm">{used ? t(`pfb.${what}s.delete.used`, { count: usedBy.length, name, names: names(usedBy) }) : t(`pfb.${what}s.delete.text`)}</Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>{t(used ? 'common.close' : 'common.cancel')}</Button>
          {!used && <Button color="red" loading={busy} onClick={() => void save(remove, t(`pfb.${what}s.deleted`, { name }))}>{t('common.delete')}</Button>}
        </Group>
      </Stack>
    </Modal>
  );
}
