import { arrayMove } from '@dnd-kit/sortable';
import { ActionIcon, Alert, Anchor, Badge, Button, Checkbox, Group, List, Modal, MultiSelect, NumberInput, Radio, Select, Stack, Switch, Table, TagsInput, Text, Textarea, TextInput, Title } from '@mantine/core';
import { useCallback, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router';
import { ApiError, saveFailure, type ApiClient } from '../api';
import { t } from '../i18n';
import { usePanelSave, type PanelProps } from '../panelSave';
import type { PfbPolicy } from '../pfblockerng';
import { scheduleActive, useMinute } from '../schedules';
import { Loaded } from '../screens/Loaded';
import { ActiveBadge } from '../screens/SchedulesScreen';
import type { PfbBlocks, SavedObject, Schedule, Session } from '../types';
import { useResource } from '../useResource';
import { names } from './catalogText';
import { responses, type PfbResponse } from './dnsApi';
import { DohServers } from './DohServers';
import { listErrors, without } from './lists';
import { EditorDrawer, Name, Names, Rows } from './parts';

interface PfbPoliciesScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type SavedPolicy = SavedObject<PfbPolicy>;
interface Named { id: string; name: string }
interface DnsGroup extends Named { enabled: boolean; policyOnly?: boolean }

function withoutID(policy: PfbPolicy) {
  const { id: _id, ...rest } = policy;
  void _id;
  return rest;
}
const nameIn = (items: Named[]) => (id: string) => items.find((item) => item.id === id)?.name ?? id;
// A policy that is off does not keep its DNS groups from being deleted.
const groupIn = (groups: DnsGroup[]) => (id: string) => groups.find((group) => group.id === id)?.name ?? t('pfb.policies.dnsLists.deleted');
const options = (items: Named[]) => items.map(({ id, name }) => ({ value: id, label: name }));

// forEveryone is what the DNS settings block or change by themselves, without what is off.
const forEveryone = ({ tldAllow, idn, safeSearch, youtube, blockDoh }: PfbBlocks) => whatItDoes({
  tldAllow: tldAllow || undefined, safeSearch: safeSearch || undefined, blockDoh: blockDoh || undefined,
  idn: idn === 'off' ? undefined : idn, youtube: youtube === 'off' ? undefined : youtube,
});

// The settings that are on or off, as the list and the editor name them.
const switches = ['safeSearch', 'blockDoh', 'tldAllow', 'cnameValidation', 'wildcard', 'top1m'] as const;
type Switchable = typeof switches[number];
const labels = {
  safeSearch: t('pfb.dns.settings.safeSearch'), blockDoh: t('pfb.dns.settings.blockDoh'), tldAllow: t('pfb.dns.settings.tldAllow'), cnameValidation: t('pfb.dns.settings.cname'),
  wildcard: t('pfb.dns.settings.wildcard'), top1m: t('pfb.dns.top1m'), noAaaa: t('pfb.dns.action.noAaaa'),
};
const helps = {
  safeSearch: t('pfb.dns.settings.safeSearch.help'), blockDoh: t('pfb.dns.settings.blockDoh.help'), tldAllow: t('pfb.dns.settings.tldAllow.help'), cnameValidation: t('pfb.dns.settings.cname.help'),
  wildcard: t('pfb.policies.wildcard.help'), top1m: t('pfb.policies.top1m.help'),
};

// whatItDoes is each setting of the policy in a few words, its DNS groups aside.
function whatItDoes(policy: Partial<PfbPolicy>) {
  return [
    ...(policy.youtube ? [t(`pfb.policies.youtube.does.${policy.youtube}`)] : []),
    ...(policy.idn ? [t(`pfb.policies.idn.does.${policy.idn}`)] : []),
    ...([...switches, 'noAaaa'] as const).flatMap((key) => (policy[key] === undefined ? [] : [t(policy[key] ? 'pfb.policies.state.on' : 'pfb.policies.state.off', { name: labels[key] })])),
  ];
}

export function PfbPoliciesScreen({ api, session, onSaved, onSessionLost }: PfbPoliciesScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const now = useMinute();
  const [notice, setNotice] = useState('');
  const [failure, setFailure] = useState('');
  // changing: a change of the list is being saved. reading: the list is being read again after a save.
  const [changing, setChanging] = useState(false);
  const [reading, setReading] = useState(false);
  const busy = changing || reading;
  const [editing, setEditing] = useState<SavedPolicy | 'new'>();
  const [deleting, setDeleting] = useState<SavedPolicy>();

  const resource = useResource(useCallback(async () => {
    const [policies, { value }] = await Promise.all([api.pfbPolicies(), api.config()]);
    const pfb = value.pfblockerng;
    return {
      policies,
      userGroups: pfb?.userGroups ?? [],
      dnsGroups: pfb?.dnsLists ?? [],
      settings: forEveryone(pfb?.dnsSettings ?? {}),
      schedules: value.schedules ?? [],
      zone: value.clock?.timeZone ?? 'UTC',
      answers: (value.dns?.segments.length ?? 0) > 0,
    };
  }, [api]), onSessionLost);

  function saved(message: string) {
    setNotice(message);
    setFailure('');
    onSaved();
    setReading(true);
    void resource.reload().finally(() => setReading(false));
  }

  // A change in the list itself. The list waits for it, so that each one goes by what the last one saved.
  async function change(run: () => Promise<unknown>, message: string) {
    setChanging(true);
    setNotice('');
    setFailure('');
    try {
      await run();
      saved(message);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      const stale = error instanceof ApiError && [404, 412].includes(error.status);
      setFailure(stale ? t('pfb.policies.changedElsewhere') : saveFailure(error, new Map(), t('pfb.policies.noun')));
      setReading(true);
      void resource.reload().finally(() => setReading(false));
    }
    setChanging(false);
  }

  const panel = { api, onSaved: saved, onRefused: () => void resource.reload(), onAbandoned: (message: string) => { setNotice(''); setFailure(message); }, onSessionLost };

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div><Title order={2}>{t('pfb.policies.title')}</Title><Text c="dimmed">{t('pfb.policies.intro')}</Text></div>
        {canWrite && resource.data && resource.data.userGroups.length > 0 && <Button size="xs" disabled={changing} onClick={() => setEditing('new')}>{t('pfb.policies.add')}</Button>}
      </Group>
      {notice && <Alert color="green" role="status" withCloseButton closeButtonLabel={t('common.close')} onClose={() => setNotice('')}>{notice}</Alert>}
      {failure && <Alert color="red" role="alert" title={t('common.notSaved')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setFailure('')}>{failure}</Alert>}
      <Loaded resource={resource} what={t('pfb.policies.what')}>
        {({ policies: { items, version }, userGroups, dnsGroups, settings, schedules, zone, answers }) => {
          const ids = items.map(({ value }) => value.id);
          const move = (name: string, from: number, to: number) => void change(() => api.orderPfbPolicies(arrayMove(ids, from, to), version), t('pfb.policies.moved', { name, position: to + 1 }));
          const toggle = (item: SavedPolicy) => {
            const { enabled, name } = item.value;
            void change(() => api.savePfbPolicy({ ...withoutID(item.value), enabled: !enabled }, item), t(enabled ? 'pfb.policies.turnedOff' : 'pfb.policies.turnedOn', { name }));
          };
          const everyone = dnsGroups.filter(({ enabled, policyOnly }) => enabled && !policyOnly).map(({ name }) => name);
          return (
            <Stack>
              {!answers && items.length > 0 && <Alert color="yellow" role="status">{t('pfb.policies.dnsOff')} <Anchor component={Link} to="/network/dns" size="sm">{t('pfb.policies.dnsOff.link')}</Anchor></Alert>}
              {userGroups.length === 0 && canWrite && <Alert role="status" title={t('pfb.policies.noUserGroups')}>{t('pfb.policies.noUserGroups.text')} <Anchor component={Link} to="/pfblockerng/users" size="sm">{t('pfb.policies.noUserGroups.link')}</Anchor></Alert>}
              {items.length === 0 && (userGroups.length > 0 || !canWrite) && <Alert role="status" title={t('pfb.policies.empty')}>{t(canWrite ? 'pfb.policies.empty.add' : 'pfb.empty.readOnly')}</Alert>}
              {items.length > 0 && (
                <>
                  <Rows label={t('pfb.policies.title')} columns={[t('pfb.policies.order'), t('common.name'), t('pfb.policies.for'), t('pfb.policies.when'), t('pfb.policies.does'), t('pfb.policies.on')]} actions={canWrite}>
                    {items.map((item, index) => {
                      const policy = item.value;
                      const { id, name } = policy;
                      const schedule = schedules.find((one) => one.id === policy.schedule);
                      return (
                        <Table.Tr key={id} id={id} className="rule">
                          <Table.Td className={canWrite ? 'beside' : 'labelled'} data-label={t('pfb.policies.order')}>
                            <Group gap={4} wrap="nowrap">
                              <Text size="sm">{index + 1}</Text>
                              {canWrite && <ActionIcon size="sm" variant="subtle" aria-label={t('pfb.policies.row.up', { name })} disabled={busy || index === 0} onClick={() => move(name, index, index - 1)}>↑</ActionIcon>}
                              {canWrite && <ActionIcon size="sm" variant="subtle" aria-label={t('pfb.policies.row.down', { name })} disabled={busy || index === items.length - 1} onClick={() => move(name, index, index + 1)}>↓</ActionIcon>}
                            </Group>
                          </Table.Td>
                          <Name {...policy} />
                          <Table.Td className="labelled" data-label={t('pfb.policies.for')}><Names of={policy.userGroups.map(nameIn(userGroups))} none="" /></Table.Td>
                          <Table.Td className="labelled" data-label={t('pfb.policies.when')}>
                            {schedule ? <Group gap="xs"><Text size="sm">{schedule.name}</Text>{policy.enabled && <ActiveBadge active={scheduleActive(schedule.ranges, zone, now)} />}</Group> : <Text size="sm">{t('pfb.policies.always')}</Text>}
                          </Table.Td>
                          <Table.Td className="labelled" data-label={t('pfb.policies.does')}>{policy.bypass ? <Text size="sm">{t('pfb.policies.blocksNothing')}</Text> : <Does groups={policy.dnsLists?.map(groupIn(dnsGroups)) ?? []} settings={whatItDoes(policy)} />}</Table.Td>
                          <Table.Td className="labelled" style={{ alignItems: 'center' }} data-label={t('pfb.policies.on')}>
                            {canWrite
                              ? <Switch checked={policy.enabled} disabled={busy} aria-label={t('pfb.policies.row.on', { name })} onChange={() => toggle(item)} />
                              : <Badge variant="light" color={policy.enabled ? 'green' : 'gray'}>{t(policy.enabled ? 'pfb.policies.on' : 'pfb.policies.off')}</Badge>}
                          </Table.Td>
                          {canWrite && (
                            <Table.Td className="row-actions">
                              <Group gap="xs" wrap="nowrap">
                                <Button size="compact-xs" variant="default" disabled={changing} aria-label={t('pfb.policies.row.edit', { name })} onClick={() => setEditing(item)}>{t('common.edit')}</Button>
                                <Button size="compact-xs" variant="subtle" color="red" disabled={changing} aria-label={t('pfb.policies.row.delete', { name })} onClick={() => setDeleting(item)}>{t('common.delete')}</Button>
                              </Group>
                            </Table.Td>
                          )}
                        </Table.Tr>
                      );
                    })}
                    <Table.Tr>
                      <Table.Td className="labelled" data-label={t('pfb.policies.order')}><Text size="sm" c="dimmed">{t('pfb.policies.last')}</Text></Table.Td>
                      <Name name={t('pfb.policies.settings')} />
                      <Table.Td className="labelled" data-label={t('pfb.policies.for')}><Text size="sm">{t('pfb.policies.everyone')}</Text></Table.Td>
                      <Table.Td className="labelled" data-label={t('pfb.policies.when')}><Text size="sm">{t('pfb.policies.always')}</Text></Table.Td>
                      <Table.Td className="labelled" data-label={t('pfb.policies.does')}>{everyone.length + settings.length > 0 ? <Does groups={everyone} settings={settings} /> : <Text size="sm">{t('pfb.policies.blocksNothing')}</Text>}</Table.Td>
                      <Table.Td />
                      {canWrite && <Table.Td />}
                    </Table.Tr>
                  </Rows>
                  <HowPoliciesDecide />
                </>
              )}
              {editing && <PolicyEditor key={editing === 'new' ? 'new' : editing.value.id} {...panel} saved={editing === 'new' ? undefined : editing} userGroups={userGroups} dnsGroups={dnsGroups} schedules={schedules} onClose={() => setEditing(undefined)} />}
              {deleting && <DeletePolicy {...panel} saved={deleting} onClose={() => setDeleting(undefined)} />}
            </Stack>
          );
        }}
      </Loaded>
    </Stack>
  );
}

function Does({ groups, settings }: { groups: string[]; settings: string[] }) {
  return (
    <div>
      {groups.length > 0 && <Text size="sm">{t('pfb.policies.dnsGroups', { names: names(groups) })}</Text>}
      {settings.length > 0 && <Text size="sm">{settings.join(' · ')}</Text>}
    </div>
  );
}

function HowPoliciesDecide() {
  return (
    <Stack component="section" gap={4} aria-labelledby="pfb-policies-how">
      <Title order={3} size="h5" id="pfb-policies-how">{t('pfb.policies.how')}</Title>
      <Text size="sm">{t('pfb.policies.how.strength')}</Text>
      <List type="ordered" size="sm">
        <List.Item>{t('pfb.policies.how.own')}</List.Item>
        <List.Item>{t('pfb.policies.how.settings')}</List.Item>
        <List.Item>{t('pfb.policies.how.feeds')}</List.Item>
      </List>
      <Text size="sm">{t('pfb.policies.how.order')}</Text>
    </Stack>
  );
}

// What a policy says of a setting: nothing, and then the next policy decides, or on or off.
const next = 'next';

function Feature({ label, description, unset = t('pfb.policies.next'), value, choices, onChange }: { label: string; description: string; unset?: string; value: string | undefined; choices: Array<{ value: string; label: string }>; onChange(value: string | undefined): void }) {
  return <Select label={label} description={description} allowDeselect={false} data={[{ value: next, label: unset }, ...choices]} value={value ?? next} onChange={(chosen) => onChange(chosen === next ? undefined : chosen ?? undefined)} />;
}

const field = /^\/(name|description|userGroups|schedule|dnsLists|top1mCount|(?:tlds|top1mTlds|wildcardExclusions|dohServers)(?:\/\d+)?)(?:\/|$)/;
const moreSettings = ['tldAllow', 'idn', 'cnameValidation', 'wildcard', 'top1m', 'noAaaa', 'response'] as const;

// written is the policy to save. What belongs to a setting that is not on stays as it was saved, and a policy that blocks nothing has
// no settings.
function written(p: Omit<PfbPolicy, 'id'>, saved?: PfbPolicy): Omit<PfbPolicy, 'id'> {
  const head = { name: p.name.trim(), description: p.description?.trim() || undefined, enabled: p.enabled, userGroups: p.userGroups, schedule: p.schedule };
  if (p.bypass) return { ...head, bypass: true };
  const [wildcard, tlds, top1m, idn, doh] = [p.wildcard !== undefined, p.tldAllow, p.top1m, p.idn === 'confusable', p.blockDoh].map((on) => (on ? p : saved));
  // JSON leaves out what is undefined.
  return {
    ...p, ...head, bypass: undefined,
    wildcardExclusions: wildcard?.wildcardExclusions, tlds: tlds?.tlds, top1mCount: top1m?.top1mCount, top1mTlds: top1m?.top1mTlds,
    idnMalicious: idn?.idnMalicious, idnSuspicious: idn?.idnSuspicious, dohServers: doh?.dohServers,
  };
}

function PolicyEditor({ saved, userGroups, dnsGroups, schedules, ...panel }: PanelProps & { saved?: SavedPolicy; userGroups: Named[]; dnsGroups: DnsGroup[]; schedules: Schedule[] }) {
  const { api, onClose } = panel;
  const [policy, setPolicy] = useState<Omit<PfbPolicy, 'id'>>(saved ? withoutID(saved.value) : { name: '', enabled: true, userGroups: [] });
  const { form, errors, alert, busy, save, refuse, setErrors } = usePanelSave(field, t('pfb.policies.noun'), panel);
  // As typed: a number without its first digit, such as 000, is still text.
  const [count, setCount] = useState<string | number>(policy.top1mCount ?? '');
  const [more, setMore] = useState(() => moreSettings.some((key) => policy[key] !== undefined));
  const set = (change: Partial<PfbPolicy>) => { setPolicy((now) => ({ ...now, ...change })); setErrors(without(errors, ...Object.keys(change))); };

  function submit(event: FormEvent) {
    event.preventDefault();
    const missing = new Map<string, string>();
    if (!policy.name.trim()) missing.set('name', t('pfb.policies.nameRequired'));
    if (policy.userGroups.length === 0) missing.set('userGroups', t('pfb.policies.forRequired'));
    if (!policy.bypass && policy.tldAllow && !policy.tlds?.length) missing.set('tlds', t('pfb.policies.tldsRequired'));
    if (!policy.bypass && policy.top1m && !policy.top1mTlds?.length) missing.set('top1mTlds', t('pfb.policies.tldsRequired'));
    if (missing.size > 0) return refuse(missing);
    const value = written({ ...policy, top1mCount: count === '' ? undefined : Number(count) }, saved?.value);
    void save(() => api.savePfbPolicy(value, saved), t('pfb.policies.saved', { name: value.name }));
  }

  const onOff = [{ value: 'on', label: t('pfb.policies.on') }, { value: 'off', label: t('pfb.policies.off') }];
  const feature = (key: Switchable, belongs?: ReactNode) => (
    <>
      <Feature label={labels[key]} description={helps[key]} unset={key === 'wildcard' ? t('pfb.dns.group.response.settings') : undefined} choices={onOff} value={policy[key] === undefined ? undefined : policy[key] ? 'on' : 'off'} onChange={(value) => set({ [key]: value === undefined ? undefined : value === 'on' })} />
      {/* Core uses the exclusions of a policy while its Wildcard Blocking is off too, for Adblock rules. */}
      {(policy[key] || (key === 'wildcard' && policy.wildcard === false)) && belongs}
    </>
  );
  const tags = (key: 'tlds' | 'top1mTlds' | 'wildcardExclusions', required = false) => (
    <TagsInput required={required} clearable splitChars={[',', ' ', '\t', '\n', '\r']} label={t(`pfb.dns.settings.${key}`)} description={t(`pfb.policies.${key}.help`)} value={policy[key] ?? []} error={listErrors(errors, key, policy[key] ?? [])}
      onChange={(entries) => set({ [key]: [...new Set(entries.flatMap((entry) => entry.toLowerCase().split(/[\s,]+/)).map((entry) => entry.replace(/^\./, '')).filter(Boolean))] })} />
  );
  // One that is off says so: the engine refuses it in a policy that is on.
  const groupOptions = [
    ...dnsGroups.map(({ id, name, enabled }) => ({ value: id, label: enabled ? name : t('pfb.policies.dnsLists.off', { name }) })),
    ...(policy.dnsLists ?? []).filter((id) => !dnsGroups.some((group) => group.id === id)).map((id) => ({ value: id, label: t('pfb.policies.dnsLists.deleted') })),
  ];

  return (
    <EditorDrawer title={saved ? t('common.editNamed', { name: saved.value.name }) : t('pfb.policies.add')} submitLabel={t('pfb.policies.save')} {...{ form, alert, busy, onClose, submit }}>
      <TextInput data-autofocus label={t('common.name')} placeholder={t('pfb.policies.namePlaceholder')} maxLength={128} required value={policy.name} error={errors.get('name')} onChange={(event) => set({ name: event.currentTarget.value })} />
      <Textarea autosize label={t('common.description')} maxLength={4096} minRows={1} maxRows={4} value={policy.description ?? ''} error={errors.get('description')} onChange={(event) => set({ description: event.currentTarget.value })} />
      <Switch label={t('pfb.policies.enabled')} checked={policy.enabled} onChange={(event) => set({ enabled: event.currentTarget.checked })} />
      <MultiSelect label={t('pfb.groups.title')} description={t('pfb.policies.for.help')} required searchable clearable data={options(userGroups)} nothingFoundMessage={t('pfb.groups.noneFound')} value={policy.userGroups} error={errors.get('userGroups')} onChange={(chosen) => set({ userGroups: chosen })} />
      <Select label={t('pfb.policies.when')} description={t('pfb.policies.when.help')} searchable allowDeselect={false} data={[{ value: '', label: t('pfb.policies.always') }, ...options(schedules)]} value={policy.schedule ?? ''} error={errors.get('schedule')} onChange={(chosen) => set({ schedule: chosen || undefined })} />
      <Radio.Group label={t('pfb.policies.kind')} value={policy.bypass ? 'nothing' : 'change'} onChange={(chosen) => set({ bypass: chosen === 'nothing' })}>
        <Stack gap="xs" mt={4}>
          <Radio value="change" label={t('pfb.policies.kind.change')} />
          <Radio value="nothing" label={t('pfb.policies.kind.nothing')} description={t('pfb.policies.kind.nothing.help')} />
        </Stack>
      </Radio.Group>
      {!policy.bypass && (
        <>
          <MultiSelect label={t('pfb.policies.dnsLists')} description={t('pfb.policies.dnsLists.help')} searchable clearable data={groupOptions} nothingFoundMessage={t(dnsGroups.length > 0 ? 'pfb.policies.dnsLists.noneFound' : 'pfb.policies.dnsLists.none')} value={policy.dnsLists ?? []} error={errors.get('dnsLists')} onChange={(chosen) => set({ dnsLists: chosen })} />
          <div><Title order={3} size="h5">{t('pfb.policies.features')}</Title><Text size="sm" c="dimmed">{t('pfb.policies.features.help')}</Text></div>
          {feature('safeSearch')}
          <Feature label={t('pfb.dns.settings.youtube')} description={t('pfb.dns.settings.youtube.help')} choices={(['moderate', 'strict', 'off'] as const).map((value) => ({ value, label: t(`pfb.dns.youtube.${value}`) }))} value={policy.youtube} onChange={(value) => set({ youtube: value as PfbPolicy['youtube'] })} />
          {feature('blockDoh', <DohServers api={api} value={policy.dohServers ?? []} error={[...errors].filter(([path]) => path.startsWith('dohServers')).map(([, message]) => message).join(' ')} onChange={(dohServers) => set({ dohServers })} onSessionLost={panel.onSessionLost} />)}
          {!more && <Button variant="subtle" size="compact-sm" style={{ alignSelf: 'flex-start' }} onClick={() => setMore(true)}>{t('pfb.policies.more')}</Button>}
          {more && (
            <>
              {feature('tldAllow', tags('tlds', true))}
              <Feature label={t('pfb.dns.settings.idn')} description={t('pfb.dns.settings.idn.help')} choices={(['confusable', 'all', 'off'] as const).map((value) => ({ value, label: t(`pfb.dns.idn.${value}`) }))} value={policy.idn} onChange={(value) => set({ idn: value as PfbPolicy['idn'] })} />
              {policy.idn === 'confusable' && (
                <>
                  <Checkbox label={t('pfb.dns.settings.idnMalicious')} checked={policy.idnMalicious ?? true} onChange={(event) => set({ idnMalicious: event.currentTarget.checked })} />
                  <Checkbox label={t('pfb.dns.settings.idnSuspicious')} checked={policy.idnSuspicious ?? false} onChange={(event) => set({ idnSuspicious: event.currentTarget.checked })} />
                </>
              )}
              {feature('cnameValidation')}
              {feature('wildcard', tags('wildcardExclusions'))}
              {feature('top1m', (
                <>
                  <NumberInput label={t('pfb.dns.settings.top1mCount')} min={1} max={1_000_000} clampBehavior="none" allowDecimal={false} allowNegative={false} placeholder="1000" value={count} error={errors.get('top1mCount')} onChange={(value) => { setCount(value); setErrors(without(errors, 'top1mCount')); }} />
                  {tags('top1mTlds', true)}
                </>
              ))}
              <Feature label={labels.noAaaa} description={t('pfb.policies.noAaaa.help')} choices={[{ value: 'off', label: t('pfb.policies.off') }]} value={policy.noAaaa === false ? 'off' : undefined} onChange={(value) => set({ noAaaa: value ? false : undefined })} />
              <Feature label={t('pfb.dns.response')} description={t('pfb.policies.response.help')} unset={t('pfb.dns.group.response.settings')} choices={responses.map((value) => ({ value, label: t(`pfb.dns.response.${value}`) }))} value={policy.response} onChange={(value) => set({ response: value as PfbResponse | undefined })} />
            </>
          )}
        </>
      )}
    </EditorDrawer>
  );
}

function DeletePolicy({ saved, ...panel }: PanelProps & { saved: SavedPolicy }) {
  const { api, onClose } = panel;
  const { alert, busy, save } = usePanelSave(/^$/, t('pfb.policies.noun'), panel);
  const { id, name } = saved.value;
  return (
    <Modal opened onClose={onClose} centered lockScroll={false} title={t('pfb.policies.delete.title', { name })} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <Stack>
        {alert}
        <Text size="sm">{t('pfb.policies.delete.text')}</Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
          <Button color="red" loading={busy} onClick={() => void save(() => api.deletePfbPolicy(id, saved.version), t('pfb.policies.deleted', { name }))}>{t('common.delete')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
