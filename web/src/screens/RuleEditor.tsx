import { Alert, Anchor, Button, Drawer, Fieldset, Group, MultiSelect, SegmentedControl, Select, Stack, Switch, Text, Textarea, TextInput } from '@mantine/core';
import { useEffect, useRef, useState, type Dispatch, type FormEvent, type SetStateAction } from 'react';
import { ApiClient, ApiError, fieldErrors, saveFailure } from '../api';
import { ruleLists, useDynamicAliasTracker } from '../dynamicAlias';
import { locale, t } from '../i18n';
import { firewallZone, isDynamicAddressAlias, type Rule, type RuleSide, type Snapshot } from '../types';
import { zoneColorMap } from '../zones';
import { AliasMultiSelect } from './AliasPicker';
import { ZonePill, ZoneSelectionPill } from './ZoneBadge';

interface RuleEditorProps {
  api: ApiClient;
  rule?: Rule;
  snapshot: Snapshot;
  onClose(): void;
  onSessionLost(): void;
  // A save failed after the panel was closed.
  onAbandoned(message: string): void;
  onSave(rule: Omit<Rule, 'id'>): Promise<void>;
}

const anySide: RuleSide = { zones: [], addresses: [] };

// The engine is the authority on what a rule may be: its refusals show beside the fields they name.
const field = /^\/(name|description|action|ports|schedule|(?:from|to)\/(?:zones|addresses|not))(?:\/|$)/;

// The editor is a panel beside the list, so the order stays in view while a rule is written.
export function RuleEditor({ api, rule, snapshot, onClose, onSessionLost, onAbandoned, onSave }: RuleEditorProps) {
  const [name, setName] = useState(rule?.name ?? '');
  const [description, setDescription] = useState(rule?.description ?? '');
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);
  const [action, setAction] = useState<Rule['action']>(rule?.action ?? 'accept');
  const [from, setFrom] = useState<RuleSide>(rule?.from ?? anySide);
  const [to, setTo] = useState<RuleSide>(rule?.to ?? anySide);
  const [ports, setPorts] = useState(rule?.ports ?? []);
  const [schedule, setSchedule] = useState(rule?.schedule ?? '');
  const [schedules, setSchedules] = useState(snapshot.value.schedules ?? []);
  const byName = schedules.toSorted((a, b) => a.name.localeCompare(b.name, locale));
  const [cut, setCut] = useState(rule?.cutConnections ?? true);
  const [log, setLog] = useState(rule?.log ?? false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  // A save may answer after this panel was closed and another opened: it then closes nothing.
  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  // A refusal shows above the form, which may be scrolled away from it: it comes into view once, when it arrives.
  const failureRef = useRef<HTMLDivElement>(null);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);

  const option = (item: { id: string; name: string }) => ({ value: item.id, label: item.name });
  const zones = snapshot.value.zones.map(option);
  const zoneColors = zoneColorMap(snapshot.value.zones);
  const addressAliases = [...(snapshot.value.aliases?.addresses ?? []).map((a) => ({ ...a, offered: true })), ...ruleLists(snapshot)];
  const addressById = new Map(addressAliases.map((a) => [a.id, a]));
  const portAliases = (snapshot.value.aliases?.ports ?? []).map(option);
  const toFirewall = to.zones.includes(firewallZone);

  // The link beside the field opens the Schedules in another tab: what was added there is offered here.
  function readSchedules() {
    api.schedules().then((list) => setSchedules(list.items.map((item) => item.value)), (error: unknown) => { if (error instanceof ApiError && error.status === 401) onSessionLost(); });
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!name.trim()) {
      setErrors(new Map([['name', t('rules.editor.nameRequired')]]));
      setFailure('');
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    // "Not" says something only about addresses that are named.
    const side = (value: RuleSide): RuleSide => ({ zones: value.zones, addresses: value.addresses, ...(value.not && value.addresses.length > 0 ? { not: true } : {}) });
    try {
      await onSave({ name: name.trim(), ...(description ? { description } : {}), enabled, action, from: side(from), to: side(to), ports, log,
        ...(schedule ? { schedule, ...(cut && !rule?.cutConnections ? {} : { cutConnections: cut }) } : {}) });
      if (open.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      // The panel was closed while the save was out: the page says what became of it.
      if (!open.current) return onAbandoned(saveFailure(error, new Map(), t('rules.noun')));
      const fields = fieldErrors(error, field);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('rules.noun')));
    } finally {
      setBusy(false);
    }
  }

  const { onItemsResolved, isDynamicId } = useDynamicAliasTracker(addressById);

  // One side of the rule: where, and within that, who.
  const sideFields = (key: 'from' | 'to', value: RuleSide, set: Dispatch<SetStateAction<RuleSide>>, zoneOptions: Array<{ value: string; label: string }>, zoneHelp: string) => {
    const hasDynamic = value.addresses.some(isDynamicId);
    const sideInitialOptions = addressAliases
      .filter((a) => value.addresses.includes(a.id) || (a.offered && !(value.not && isDynamicAddressAlias(a)))).map(option);
    return (
      <Fieldset legend={t(`rules.column.${key}`)}>
        <Stack gap="xs">
          <MultiSelect label={t(`rules.editor.${key}.zones`)} description={zoneHelp} data={zoneOptions} value={value.zones} error={errors.get(`${key}/zones`)} searchable clearable nothingFoundMessage={t('rules.editor.noZone')}
            renderPill={(input) => <ZoneSelectionPill {...input} colors={zoneColors} />} renderOption={({ option }) => option.value === firewallZone ? option.label : <ZonePill name={option.label} color={zoneColors.get(option.value)} />}
            // The firewall stands alone as a destination: choosing it leaves the other zones, and choosing another leaves it.
            onChange={(next) => set((prev) => ({ ...prev, zones: next.includes(firewallZone) && !prev.zones.includes(firewallZone) ? [firewallZone] : next.length > 1 ? next.filter((id) => id !== firewallZone) : next }))} />
          <AliasMultiSelect api={api} aliasType="addresses" lists={!value.not} excludeDynamic={Boolean(value.not)} label={t(`rules.editor.${key}.addresses`)} description={t('rules.editor.addresses.description')} placeholder={t('rules.editor.addresses.placeholder')} initialOptions={sideInitialOptions} value={value.addresses} error={errors.get(`${key}/addresses`)} clearable onItemsResolved={onItemsResolved} onSessionLost={onSessionLost}
            onChange={(next) => set((prev) => ({ ...prev, addresses: next, ...(next.length === 0 ? { not: false } : {}) }))} />
          <Switch label={t(`rules.editor.${key}.except`)} description={t(hasDynamic ? 'rules.editor.except.dynamic' : 'rules.editor.except.description')} checked={Boolean(value.not)} disabled={value.addresses.length === 0 || (hasDynamic && !value.not)} error={errors.get(`${key}/not`)}
            onChange={(event) => { const checked = event.currentTarget.checked; set((prev) => ({ ...prev, not: checked })); }} />
        </Stack>
      </Fieldset>
    );
  };

  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={rule ? t('rules.editor.editTitle', { name: rule.name }) : t('rules.add')} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert ref={failureRef} color="red" role="alert" title={t('rules.editor.notSaved')}>{failure}</Alert>}
          {!rule && <Text size="sm" c="dimmed">{t('rules.editor.newHint')}</Text>}
          {/* What is sent is what the form held when Save was pressed: nothing is typed over it meanwhile. */}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
          <TextInput data-autofocus label={t('rules.column.name')} maxLength={128} required value={name} error={errors.get('name')} onChange={(event) => setName(event.currentTarget.value)} />
          <Textarea autosize label={t('common.description')} maxLength={4096} minRows={1} maxRows={4} value={description} error={errors.get('description')} onChange={(event) => setDescription(event.currentTarget.value)} />
          <Switch label={t('rules.column.enabled')} checked={enabled} onChange={(event) => setEnabled(event.currentTarget.checked)} />
          <div>
            <Text size="sm" fw={500} id="rule-action">{t('rules.column.action')}</Text>
            <SegmentedControl aria-labelledby="rule-action" value={action} onChange={(next) => setAction(next as Rule['action'])}
              data={[{ value: 'accept', label: t('rules.editor.action.accept') }, { value: 'drop', label: t('rules.editor.action.drop') }, { value: 'reject', label: t('rules.editor.action.reject') }]} />
            <Text size="xs" c="dimmed">{t('rules.editor.action.help')}</Text>
            {errors.get('action') && <Text size="xs" className="error-text">{errors.get('action')}</Text>}
          </div>
          {sideFields('from', from, setFrom, zones, t('rules.editor.from.help'))}
          {sideFields('to', to, setTo, [{ value: firewallZone, label: t('common.thisFirewall') }, ...zones], t('rules.editor.to.help'))}
          {toFirewall && <Text size="sm" c="dimmed">{t('rules.editor.toFirewall')}</Text>}
          <AliasMultiSelect api={api} aliasType="ports" label={t('rules.column.ports')} description={t('rules.editor.ports.description')} placeholder={t('rules.editor.ports.placeholder')} initialOptions={portAliases} value={ports} error={errors.get('ports')} clearable onSessionLost={onSessionLost} onChange={setPorts} />
          <Text size="xs" c="dimmed">{t('rules.editor.aliasesHint.before')} <Anchor href="/firewall/aliases" target="_blank" rel="noopener noreferrer" size="xs">{t('rules.editor.aliasesHint.link')}</Anchor> {t('rules.editor.aliasesHint.after')}</Text>
          <Select label={t('rules.editor.schedule')} description={<>{t('rules.editor.schedule.help')} <Anchor href="/firewall/schedules" target="_blank" rel="noopener noreferrer" inherit>{t('rules.editor.schedule.link')}</Anchor></>} searchable allowDeselect={false} error={errors.get('schedule')}
            data={[{ value: '', label: t('rules.editor.schedule.always') }, ...byName.map(option)]} onDropdownOpen={readSchedules} value={schedule} onChange={(next) => setSchedule(next ?? '')} />
          {schedule && <Switch label={t('rules.editor.cut')} description={t(action === 'accept' ? 'rules.editor.cut.accept' : 'rules.editor.cut.refuse')} checked={cut} onChange={(event) => setCut(event.currentTarget.checked)} />}
          <Switch label={t('rules.editor.log')} checked={log} onChange={(event) => setLog(event.currentTarget.checked)} />
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{t('rules.editor.save')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}
