import { Alert, Anchor, Badge, Button, Chip, Drawer, Fieldset, Group, Input, Modal, Paper, ScrollArea, Select, SimpleGrid, Stack, Switch, Table, Text, Textarea, TextInput, Title } from '@mantine/core';
import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { newRowKey } from '../dhcpEdit';
import { useFocusRefused } from '../pfbSettingsForm';
import { ApiClient, ApiError, fieldErrors, saveFailure } from '../api';
import { locale, t } from '../i18n';
import { allDay, rangeText, scheduleActive, useMinute, wallClock, weekdayName, weekdays } from '../schedules';
import { browserTimeZone, timeZoneOptions } from '../timezone';
import type { Clock, Rule, SavedObject, Schedule, ScheduleRange, Session } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';

interface SchedulesScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

export function SchedulesScreen({ api, session, onSaved, onSessionLost }: SchedulesScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const now = useMinute();
  const [notice, setNotice] = useState('');
  const [failure, setFailure] = useState('');
  const [editing, setEditing] = useState<SavedObject<Schedule> | 'new'>();
  const [zoneOpen, setZoneOpen] = useState(false);
  const [deleting, setDeleting] = useState<SavedObject<Schedule>>();

  const resource = useResource(useCallback(async () => {
    const [schedules, clock, snapshot] = await Promise.all([api.schedules(), api.clock(), api.config()]);
    return { schedules: schedules.items.toSorted((a, b) => a.value.name.localeCompare(b.value.name, locale)), clock, rules: snapshot.value.rules ?? [] };
  }, [api]), onSessionLost);

  function saved(message: string) {
    setNotice(message);
    setFailure('');
    onSaved();
    void resource.reload();
  }

  const panel = { api, onSaved: saved, onRefused: () => void resource.reload(), onAbandoned: (message: string) => { setNotice(''); setFailure(message); }, onSessionLost };

  return (
    <Stack>
      <Group justify="space-between" align="flex-end">
        <div><Title order={2}>{t('schedules.title')}</Title><Text c="dimmed">{t('schedules.intro')}</Text></div>
        {canWrite && resource.data && <Button size="xs" onClick={() => setEditing('new')}>{t('schedules.add')}</Button>}
      </Group>
      {notice && <Alert color="green" role="status" withCloseButton closeButtonLabel={t('common.close')} onClose={() => setNotice('')}>{notice}</Alert>}
      {failure && <Alert color="red" role="alert" title={t('schedules.notSaved')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setFailure('')}>{failure}</Alert>}
      <Loaded resource={resource} what={t('schedules.what')}>
        {({ schedules, clock, rules }) => {
          const zone = clock?.value.timeZone ?? 'UTC';
          const here = wallClock(zone, now);
          return (
            <Stack>
              <Paper component="section" withBorder p="md" aria-labelledby="schedules-zone">
                <Group justify="space-between">
                  <div>
                    <Title order={3} size="h5" id="schedules-zone">{t('schedules.zone.title')}</Title>
                    <Text size="sm">{here ? t('schedules.zone.now', { zone, day: weekdayName(here.weekday, 'long'), time: here.time }) : t('schedules.zone.unknown', { zone })}</Text>
                  </div>
                  {canWrite && <Button size="xs" variant="default" onClick={() => setZoneOpen(true)}>{t(clock ? 'schedules.zone.change' : 'schedules.zone.set')}</Button>}
                </Group>
                {!clock && <Alert color="yellow" role="status" mt="sm">{t('schedules.zone.unset')}</Alert>}
              </Paper>
              {schedules.length === 0 ? (
                <Alert role="status" title={t('schedules.empty.title')}>{t(canWrite ? 'schedules.empty.add' : 'schedules.empty.readOnly')}</Alert>
              ) : (
                <ScrollArea>
                  <Table className="data-table compact" verticalSpacing="xs" aria-label={t('schedules.title')}>
                    <Table.Thead><Table.Tr><Table.Th>{t('schedules.column.name')}</Table.Th><Table.Th>{t('schedules.column.times')}</Table.Th><Table.Th>{t('schedules.column.now')}</Table.Th><Table.Th>{t('schedules.column.usedBy')}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
                    <Table.Tbody>
                      {schedules.map((item) => {
                        const schedule = item.value;
                        return (
                          <Table.Tr key={schedule.id}>
                            <Table.Td data-label={t('schedules.column.name')}><Text size="sm" fw={600}>{schedule.name}</Text>{schedule.description && <Text size="sm" c="dimmed">{schedule.description}</Text>}</Table.Td>
                            <Table.Td data-label={t('schedules.column.times')}>{schedule.ranges.map((range, index) => <Text key={index} size="sm">{rangeText(range)}</Text>)}</Table.Td>
                            <Table.Td className="beside" data-label={t('schedules.column.now')}><ActiveBadge active={scheduleActive(schedule.ranges, zone, now)} /></Table.Td>
                            <Table.Td className="labelled" data-label={t('schedules.column.usedBy')}><UsedBy rules={rules.filter((rule) => rule.schedule === schedule.id)} /></Table.Td>
                            {canWrite && (
                              <Table.Td className="row-actions">
                                <Group gap="xs" wrap="nowrap">
                                  <Button size="compact-xs" variant="default" aria-label={t('schedules.row.edit', { name: schedule.name })} onClick={() => setEditing(item)}>{t('common.edit')}</Button>
                                  <Button size="compact-xs" variant="subtle" color="red" aria-label={t('schedules.row.delete', { name: schedule.name })} onClick={() => setDeleting(item)}>{t('common.delete')}</Button>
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
              {editing && <ScheduleEditor key={editing === 'new' ? 'new' : editing.value.id} {...panel} zone={zone} saved={editing === 'new' ? undefined : editing} onClose={() => setEditing(undefined)} />}
              {zoneOpen && <ZoneEditor {...panel} clock={clock} onClose={() => setZoneOpen(false)} />}
              {deleting && <DeleteSchedule {...panel} schedule={deleting} rules={rules.filter((rule) => rule.schedule === deleting.value.id)} onClose={() => setDeleting(undefined)} />}
            </Stack>
          );
        }}
      </Loaded>
    </Stack>
  );
}

function ActiveBadge({ active }: { active: boolean | undefined }) {
  if (active === undefined) return <Badge variant="light" color="gray">{t('schedules.unknown')}</Badge>;
  return <Badge variant="light" color={active ? 'green' : 'gray'}>{t(active ? 'schedules.active' : 'schedules.notActive')}</Badge>;
}

const ruleNames = (rules: Rule[]) => new Intl.ListFormat(locale).format(rules.map((rule) => rule.name));

function UsedBy({ rules }: { rules: Rule[] }) {
  if (rules.length === 0) return <Text size="sm" c="dimmed">{t('schedules.unused')}</Text>;
  return <Anchor component={Link} to="/firewall/rules" size="sm">{t('schedules.usedBy', { count: rules.length, names: ruleNames(rules) })}</Anchor>;
}

// What every panel tells the page: a save that is done, one that was refused (what is saved may have changed meanwhile),
// and the refusal of a save whose panel is closed.
interface PanelProps { api: ApiClient; onClose(): void; onSaved(message: string): void; onRefused(): void; onAbandoned(message: string): void; onSessionLost(): void }

// useSave runs a save and closes its panel: a refusal goes beside the fields it names, the rest above the form.
function useSave(field: RegExp, noun: string, { onClose, onSaved, onRefused, onAbandoned, onSessionLost }: PanelProps) {
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const [refusals, setRefusals] = useState(0);
  useFocusRefused(form, refusals);
  // Closing the panel during a save does not stop the save: an answer after that closes no other panel.
  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  async function save(run: () => Promise<unknown>, message: string) {
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      await run();
      if (open.current) onClose();
      onSaved(message);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      onRefused();
      if (!open.current) return onAbandoned(saveFailure(error, new Map(), noun));
      const fields = fieldErrors(error, field);
      setErrors(fields);
      setFailure(saveFailure(error, fields, noun));
      setBusy(false);
      setRefusals((count) => count + 1);
    }
  }
  const refuse = (next: Map<string, string>) => { setErrors(next); setFailure(''); setRefusals((count) => count + 1); };
  const alert = failure && <Alert color="red" role="alert" title={t('schedules.notSaved')}>{failure}</Alert>;
  return { form, errors, alert, busy, save, refuse, setErrors };
}

const field = /^\/(name|description|ranges(?:\/\d+\/(?:weekdays|start|end))?)(?:\/|$)/;

// All day is a choice of its own, which keeps the times entered: 00:00–00:00 may be a time half typed.
type RangeRow = ScheduleRange & { key: number; all: boolean };
const rangeOf = ({ weekdays: days, start, end, all }: RangeRow): ScheduleRange => ({ weekdays: days.toSorted((a, b) => a - b), ...(all ? { start: '00:00', end: '00:00' } : { start, end }) });
const rangeRow = (range: ScheduleRange = { weekdays: [], start: '', end: '' }): RangeRow => ({ ...range, ...(allDay(range) ? { start: '', end: '' } : {}), all: allDay(range), key: newRowKey() });

// withoutTimes takes the errors of the times at index away, and those after them move up.
function withoutTimes(errors: Map<string, string>, index: number) {
  return new Map([...errors].flatMap(([path, message]): Array<[string, string]> => {
    const [, at, rest] = /^ranges\/(\d+)(\/.*)$/.exec(path) ?? [];
    if (at === undefined || Number(at) < index) return [[path, message]];
    return Number(at) === index ? [] : [[`ranges/${Number(at) - 1}${rest}`, message]];
  }));
}

function ScheduleEditor({ zone, saved, ...panel }: PanelProps & { zone: string; saved?: SavedObject<Schedule> }) {
  const { api, onClose } = panel;
  const [name, setName] = useState(saved?.value.name ?? '');
  const [description, setDescription] = useState(saved?.value.description ?? '');
  const [ranges, setRanges] = useState(() => saved?.value.ranges.map(rangeRow) ?? [rangeRow()]);
  const id = useId();
  const { form, errors, alert, busy, save, refuse, setErrors } = useSave(field, t('schedules.noun'), panel);
  const change = (key: number, next: Partial<RangeRow>) => setRanges((all) => all.map((range) => (range.key === key ? { ...range, ...next } : range)));

  function submit(event: FormEvent) {
    event.preventDefault();
    const missing = new Map<string, string>();
    if (!name.trim()) missing.set('name', t('schedules.editor.nameRequired'));
    ranges.map(rangeOf).forEach((range, index) => {
      if (range.weekdays.length === 0) missing.set(`ranges/${index}/weekdays`, t('schedules.editor.daysRequired'));
      if (!range.start) missing.set(`ranges/${index}/start`, t('schedules.editor.timeRequired'));
      if (!range.end) missing.set(`ranges/${index}/end`, t('schedules.editor.timeRequired'));
    });
    if (missing.size > 0) return refuse(missing);
    const value = { name: name.trim(), ...(description.trim() ? { description: description.trim() } : {}), ranges: ranges.map(rangeOf) };
    void save(() => api.saveSchedule(value, saved), t('schedules.saved', { name: value.name }));
  }

  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={saved ? t('common.editNamed', { name: saved.value.name }) : t('schedules.add')} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={form} onSubmit={submit} noValidate>
        <Stack>
          {alert}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput data-autofocus label={t('common.name')} placeholder={t('schedules.editor.namePlaceholder')} maxLength={128} required value={name} error={errors.get('name')} onChange={(event) => setName(event.currentTarget.value)} />
              <Textarea autosize label={t('common.description')} maxLength={4096} minRows={1} maxRows={4} value={description} error={errors.get('description')} onChange={(event) => setDescription(event.currentTarget.value)} />
              <Text size="sm">{t('schedules.editor.zone', { zone })}</Text>
              {errors.get('ranges') && <Text size="xs" className="error-text">{errors.get('ranges')}</Text>}
              {ranges.map((row, index) => {
                const range = rangeOf(row);
                const daysError = errors.get(`ranges/${index}/weekdays`);
                const complete = range.weekdays.length > 0 && range.start && range.end;
                return (
                  <Fieldset key={row.key} legend={ranges.length > 1 ? t('schedules.editor.timesNumber', { number: index + 1 }) : t('schedules.column.times')}>
                    <Stack gap="xs">
                      <div role="group" aria-labelledby={`${id}-${row.key}`} aria-describedby={daysError && `${id}-${row.key}-error`}>
                        <Input.Label component="div" required id={`${id}-${row.key}`} mb={4}>{t('schedules.editor.days')}</Input.Label>
                        <Chip.Group multiple value={range.weekdays.map(String)} onChange={(next) => change(row.key, { weekdays: next.map(Number) })}>
                          <div className="weekdays">{weekdays.map((day) => <Chip key={day} size="xs" radius="sm" value={String(day)} icon={false} aria-invalid={daysError ? true : undefined} aria-label={weekdayName(day, 'long')}>{weekdayName(day)}</Chip>)}</div>
                        </Chip.Group>
                        {daysError && <Text id={`${id}-${row.key}-error`} size="xs" mt={4} className="error-text">{daysError}</Text>}
                      </div>
                      <Group justify="space-between">
                        <Switch styles={{ body: { alignItems: 'center' } }} label={t('schedules.editor.allDay')} checked={row.all} onChange={(event) => change(row.key, { all: event.currentTarget.checked })} />
                        {ranges.length > 1 && <Button size="compact-xs" variant="subtle" color="red" aria-label={t('schedules.editor.removeNumber', { number: index + 1 })} onClick={() => { setErrors(withoutTimes(errors, index)); setRanges((all) => all.filter((other) => other.key !== row.key)); }}>{t('common.remove')}</Button>}
                      </Group>
                      {!row.all && (
                        <SimpleGrid minColWidth="8.5rem">
                          <TextInput type="time" label={t('schedules.editor.start')} required value={range.start} error={errors.get(`ranges/${index}/start`)} onChange={(event) => change(row.key, { start: event.currentTarget.value })} />
                          <TextInput type="time" label={t('schedules.editor.end')} required value={range.end} error={errors.get(`ranges/${index}/end`)} onChange={(event) => change(row.key, { end: event.currentTarget.value })} />
                        </SimpleGrid>
                      )}
                      <Text size="sm" c="dimmed" aria-live="polite">{complete ? rangeText(range) : t('schedules.editor.nightHint')}</Text>
                    </Stack>
                  </Fieldset>
                );
              })}
              <Group><Button size="xs" variant="default" onClick={() => setRanges((all) => [...all, rangeRow()])}>{t('schedules.editor.addTimes')}</Button></Group>
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{t('schedules.editor.save')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

function ZoneEditor({ clock, ...panel }: PanelProps & { clock: SavedObject<Clock> | null }) {
  const { api, onClose } = panel;
  const here = browserTimeZone();
  // The engine takes UTC and the names with an area.
  const named = (name: string) => name === 'UTC' || name.includes('/');
  // The version that the panel opened on: the page may read a newer one behind it.
  const [version] = useState(clock?.version ?? '0');
  const [zone, setZone] = useState(clock?.value.timeZone ?? (named(here) ? here : 'UTC'));
  const { form, errors, alert, busy, save } = useSave(/^\/(?:clock\/)?(timeZone)$/, t('schedules.zone.noun'), panel);
  const zones = timeZoneOptions(zone).filter(({ value }) => named(value));
  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={t('schedules.zone.title')} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={form} noValidate onSubmit={(event) => { event.preventDefault(); void save(() => api.saveClock({ timeZone: zone }, version), t('schedules.zone.saved', { zone })); }}>
        <Stack>
          {alert}
          {zone !== here && zones.some(({ value }) => value === here) && <Group><Button size="xs" variant="default" disabled={busy} onClick={() => setZone(here)}>{t('schedules.zone.useBrowser', { zone: here })}</Button></Group>}
          <Select label={t('schedules.zone.title')} description={t('schedules.zone.help')} searchable allowDeselect={false} disabled={busy} data={zones} value={zone} error={errors.get('timeZone')} nothingFoundMessage={t('schedules.zone.none')} onChange={(next) => next && setZone(next)} />
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{t('schedules.zone.save')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

function DeleteSchedule({ schedule, rules, ...panel }: PanelProps & { schedule: SavedObject<Schedule>; rules: Rule[] }) {
  const { api, onClose } = panel;
  const { alert, busy, save } = useSave(/^$/, t('schedules.noun'), panel);
  const { id, name } = schedule.value;
  return (
    <Modal opened onClose={onClose} centered lockScroll={false} title={t('schedules.delete.title', { name })} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <Stack>
        {/* A rule may have begun to use it: once the page has read that, the text below says so. */}
        {rules.length === 0 && alert}
        <Text size="sm">{rules.length > 0 ? t('schedules.delete.used', { count: rules.length, names: ruleNames(rules) }) : t('schedules.delete.text')}</Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>{t(rules.length > 0 ? 'common.close' : 'common.cancel')}</Button>
          {rules.length === 0 && <Button color="red" loading={busy} onClick={() => void save(() => api.deleteSchedule(id, schedule.version), t('schedules.deleted', { name }))}>{t('common.delete')}</Button>}
        </Group>
      </Stack>
    </Modal>
  );
}
