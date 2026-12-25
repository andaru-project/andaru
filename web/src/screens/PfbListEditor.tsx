import { AccordionChevron, Alert, Button, Collapse, Drawer, Fieldset, Group, Input, MultiSelect, NativeSelect, SegmentedControl, Stack, Text, Textarea, TextInput } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import {
  checkList, limitOptions, narrows, familyName, listDraftOf, listErrors, listPayload, localFeeds, newFeedDraft, newHeaderDraft, pfbActions, pfbClasses, pfbEvery, pfbFeedStates, pfbFormats, signsIn, dropRowErrors,
  type PfbAction, type PfbClass, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbFeedDraft, type PfbFeedState, type PfbFormat, type PfbIPList, type PfbListDraft, type PfbPlace,
  type PfbRuleDraft, type PfbScript,
} from '../pfblockerng';
import { ruleLists } from '../dynamicAlias';
import { useFocusRefused } from '../pfbSettingsForm';
import { isDynamicAddressAlias, type SavedObject, type Snapshot } from '../types';
import { zoneColorMap } from '../zones';
import { AliasMultiSelect } from './AliasPicker';
import { CountryPicker } from './PfbCountries';
import { CredentialsModal, ScriptModal } from './PfbScriptsCredentials';
import { SlotFields, Toggle } from './PfbSettingsForm';
import { ZonePill, ZoneSelectionPill } from './ZoneBadge';

const mono = { input: 'mono-input' };
// Example values, typed as is in any language.
const examples = {
  script: 'ip_pre_example.star', asn: 'AS64496', whois: 'example.com', rsync: 'rsync://example.com/list.txt', ipv4: 'https://example.com/list.txt', ipv6: 'https://example.com/list6.txt',
  header: '{key}', field: '{field}',
};

interface PfbListEditorProps {
  api: ApiClient;
  saved?: SavedObject<PfbIPList>;
  family: PfbFamily;
  // The list's place in the collection, as the engine's refusals name it.
  index: number;
  snapshot: Snapshot;
  scripts: Array<SavedObject<PfbScript>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  place: PfbPlace;
  // Whether the settings hold the access to country data.
  countryAccess: boolean;
  onClose(): void;
  // A save met a list changed elsewhere: the page reads the lists again, so the list reopens as it is now.
  onConflict(): void;
  onSaved(): void;
  // Scripts or credentials were added from the editor: the page reads them again.
  onAdded(): void;
  onSessionLost(): void;
  // For somebody who may not change it: the list as it is, nothing to save.
  readOnly?: boolean;
  // What the form starts with, unsaved, in place of the saved list: a list made of the catalog's feeds, and what the
  // person is told of it.
  initial?: { draft: PfbListDraft; notice: string[] };
}

export function PfbListEditor({ api, saved, family, index, snapshot, scripts, credentials, place, countryAccess, onClose, onConflict, onSaved, onAdded, onSessionLost, readOnly = false, initial }: PfbListEditorProps) {
  const [draft, setDraft] = useState<PfbListDraft>(() => initial?.draft ?? listDraftOf(saved?.value, family));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  // A Deny list with Kill States off opens More options to show it, unless a narrowed rule hides the switch there.
  const [more, setMore] = useState(() => Boolean(draft.downloadFrom || draft.suppressionLimit
    || (draft.action === 'deny' && !draft.killStates && ![draft.inbound, draft.outbound].some((r) => r.on && narrows(r)))));
  // Scripts and credentials added here, before the page has read them again.
  const [addedScripts, setAddedScripts] = useState<Array<SavedObject<PfbScript>>>([]);
  const [addedCredentials, setAddedCredentials] = useState<Array<SavedObject<PfbCredentials>>>([]);
  const ownScripts = [...scripts, ...addedScripts.filter((s) => !scripts.some((x) => x.value.id === s.value.id))];
  const ownCredentials = [...credentials, ...addedCredentials.filter((c) => !credentials.some((x) => x.value.id === c.value.id))];
  const [adding, setAdding] = useState<{ kind: 'script'; feed: number } | { kind: 'credentials'; feed: number }>();
  const formRef = useRef<HTMLFormElement>(null);
  const [focusTick, setFocusTick] = useState(0);
  useFocusRefused(formRef, focusTick);

  const patch = (change: Partial<PfbListDraft>) => setDraft((d) => ({ ...d, ...change }));
  const err = (key: string) => errors.get(key);
  const inMore = (found: Map<string, string>) => ['downloadFrom', 'suppressionLimit', 'killStates'].some((key) => found.has(key));
  // A refusal under More options opens that part in the same render, so its field can take the focus.
  const refuse = (found: Map<string, string>) => {
    setErrors(found);
    if (inMore(found)) setMore(true);
    setFocusTick((n) => n + 1);
  };
  const fieldAlert = (key: string) => err(key) && <Text size="xs" className="error-text" role="alert">{err(key)}</Text>;
  const setFeed = (i: number, change: Partial<PfbFeedDraft>) => {
    setDraft((d) => ({ ...d, feeds: d.feeds.map((f, j) => (j === i ? { ...f, ...change } : f)) }));
    // A refusal of the file name is not one of the script chosen in its place.
    if (change.shipped === false) setErrors((e) => new Map([...e].filter(([key]) => key !== `feeds/${i}/script`)));
  };
  const alias = draft.action === 'alias';
  const narrowed = [draft.inbound, draft.outbound].some((r) => r.on && narrows(r));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const found = checkList(draft);
    if (found.size > 0) {
      refuse(found);
      setFailure('');
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      await api.savePfbList(listPayload(draft), saved);
      onSaved();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (error instanceof ApiError && (error.status === 412 || error.status === 404)) onConflict();
      const fields = listErrors(error, index);
      refuse(fields);
      setFailure(saveFailure(error, fields, t('pfb.list.what')));
    } finally {
      setBusy(false);
    }
  }

  // The rule of one direction, its parts folded away while none is set.
  const zones = snapshot.value.zones.map((z) => ({ value: z.id, label: z.name }));
  const zoneColors = zoneColorMap(snapshot.value.zones);
  // As the rule editor: address aliases and pfBlockerNG's lists, of which those a rule may take are offered.
  const addressAliases = [...(snapshot.value.aliases?.addresses ?? []).map((a) => ({ ...a, offered: true })), ...ruleLists(snapshot)];
  const portOptions = (snapshot.value.aliases?.ports ?? []).map((a) => ({ value: a.id, label: a.name }));
  const direction = (key: 'inbound' | 'outbound') => {
    const r = draft[key];
    const set = (change: Partial<PfbRuleDraft>) => setDraft((d) => ({ ...d, [key]: { ...d[key], ...change } }));
    return (
      <DirectionFields key={key} readOnly={readOnly} name={key} rule={r} set={set} errors={errors} api={api} zones={zones} zoneColors={zoneColors} addressAliases={addressAliases} portOptions={portOptions} onSessionLost={onSessionLost} />
    );
  };

  return (
    <Drawer className="pfb-editor" opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy && !adding} position="right" size="lg"
      title={saved ? t(readOnly ? 'pfb.list.view' : 'common.editNamed', { name: saved.value.name }) : t('pfb.list.add', { family: familyName[draft.family] })} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('pfb.list.notSaved')}>{failure}</Alert>}
          {!saved && !readOnly && <Alert role="status" color="blue" title={t('pfb.list.new.title')}>{t('pfb.list.new.text')}</Alert>}
          {initial && !readOnly && <Alert role="status" color="blue" title={t('pfb.list.added.title')}><Stack gap={4}>{initial.notice.map((line) => <Text key={line} size="sm">{line}</Text>)}</Stack></Alert>}
          <Fieldset variant="unstyled" disabled={busy || readOnly} className={readOnly ? 'pfb-read-only' : undefined}>
            <Stack>
              <TextInput data-autofocus label={t('common.name')} description={t('pfb.list.nameHelp')} required maxLength={24} classNames={mono} value={draft.name} error={err('name')} onChange={(e) => patch({ name: e.currentTarget.value })} />
              <TextInput label={t('common.description')} maxLength={4096} value={draft.description} error={err('description')} onChange={(e) => patch({ description: e.currentTarget.value })} />
              <Toggle readOnly={readOnly} label={t('pfb.list.enabled')} description={t('pfb.list.enabledHelp')} checked={draft.enabled} error={err('enabled')} onChange={(enabled) => patch({ enabled })} />

              <Fieldset legend={t('pfb.list.action')}>
                <Stack gap="sm">
                  <SegmentedControl fullWidth aria-label={t('pfb.list.action')} value={draft.action} data={pfbActions.map((a) => ({ value: a, label: t(`pfb.action.${a}`) }))}
                    onChange={(value) => patch({ action: value as PfbAction, ...(value === 'alias' ? {} : !draft.inbound.on && !draft.outbound.on ? { inbound: { ...draft.inbound, on: true } } : {}) })} />
                  <Text size="sm" c="dimmed">{alias ? t('pfb.action.alias.help', { place: t('pfb.page.rules') }) : t(`pfb.action.${draft.action as Exclude<PfbAction, 'alias'>}.help`)}</Text>
                  {fieldAlert('action')}
                  {draft.action === 'permit' && draft.inbound.on && <Alert color="yellow" role="status" title={t('pfb.list.permit.title')}>{t('pfb.list.permit.text', { place: t('pfb.page.rules') })}</Alert>}
                  {draft.action === 'deny' && place !== 'listsFirst' && <Alert color="yellow" role="status" title={t('pfb.list.place.title')}>{t('pfb.list.place.text')}</Alert>}
                  {alias && (
                    <>
                      <NativeSelect label={t('pfb.list.contents')} description={t('pfb.list.contentsHelp')} data={pfbClasses.map((c) => ({ value: c, label: t(`pfb.class.${c}`) }))}
                        value={draft.contents} error={err('contents')} onChange={(e) => patch({ contents: e.currentTarget.value as PfbClass })} />
                    </>
                  )}
                  {!alias && (
                    <>
                      {direction('inbound')}
                      {direction('outbound')}
                    </>
                  )}
                </Stack>
              </Fieldset>

              <Fieldset legend={t('pfb.list.feeds')}>
                <Stack gap="sm">
                  <Text size="sm" c="dimmed">{t('pfb.list.feedsHelp')}</Text>
                  {draft.feeds.map((f, i) => (
                    <FeedFields key={f.key} readOnly={readOnly} feed={f} index={i} family={draft.family} errors={errors} credentials={ownCredentials} scripts={ownScripts}
                      onChange={(change) => setFeed(i, change)} onRemove={() => { patch({ feeds: draft.feeds.filter((_, j) => j !== i) }); setErrors((e) => dropRowErrors(e, i)); }}
                      onNewCredentials={() => setAdding({ kind: 'credentials', feed: i })} onNewScript={() => setAdding({ kind: 'script', feed: i })} />
                  ))}
                  {draft.feeds.length === 0 && <Text size="sm" c="dimmed">{t('pfb.list.noFeeds')}</Text>}
                  {fieldAlert('feeds')}
                  {!readOnly && <Group><Button size="xs" variant="light" disabled={draft.feeds.length >= 500} onClick={() => patch({ feeds: [...draft.feeds, newFeedDraft()] })}>{t('pfb.feed.add')}</Button></Group>}
                </Stack>
              </Fieldset>

              <Fieldset legend={t('pfb.list.countries')}>
                <Stack gap="sm">
                  <Text size="sm" c="dimmed">{t('pfb.list.countriesHelp')}</Text>
                  {draft.countries.length > 0 && !countryAccess && <Alert color="yellow" role="status" title={t('pfb.countries.noAccess.title')}>{t('pfb.countries.noAccess.list', { place: t('pfb.page.geoip') })}</Alert>}
                  <CountryPicker api={api} label={t('pfb.list.countries')} value={draft.countries} readOnly={readOnly} error={err('countries')} onChange={(countries) => patch({ countries })} onSessionLost={onSessionLost} />
                </Stack>
              </Fieldset>

              <Fieldset legend={t('pfb.list.entries')}>
                <Stack gap="sm">
                  <Textarea aria-label={t('pfb.list.entries')} description={t('pfb.list.entriesHelp')} classNames={mono} autosize minRows={3} maxRows={12} spellCheck={false}
                    value={draft.entries} error={err('entries')} onChange={(e) => patch({ entries: e.currentTarget.value })} />
                  <Toggle readOnly={readOnly} label={t('pfb.list.resolve')} description={t('pfb.list.resolveHelp')} checked={draft.resolveEntries} error={err('resolveEntries')}
                    onChange={(resolveEntries) => patch({ resolveEntries })} />
                </Stack>
              </Fieldset>

              <Fieldset legend={t('pfb.list.when')}>
                <Stack gap="sm">
                  <NativeSelect label={t('pfb.list.every')} data={pfbEvery.map((e) => ({ value: e, label: t(`pfb.every.${e}`) }))} value={draft.every} error={err('update/every') ?? err('update')}
                    onChange={(e) => patch({ every: e.currentTarget.value as PfbEvery })} w="fit-content" />
                  {draft.every === 'never' && <Text size="sm" c="dimmed">{t('pfb.list.never')}</Text>}
                  {draft.every !== 'never' && (
                    <>
                      <Toggle readOnly={readOnly} label={t('pfb.list.ownTime')} description={t('pfb.list.ownTimeHelp', { place: t('page.pfblockerng.general') })} checked={draft.ownTime} onChange={(ownTime) => patch({ ownTime })} />
                      {draft.ownTime && (
                        <SlotFields slot={draft.at} weekday={draft.every === 'weekly'} hour={draft.every !== '1h'} onChange={(at) => patch({ at })} />
                      )}
                      {fieldAlert('update/at')}
                    </>
                  )}
                </Stack>
              </Fieldset>

              <div>
                {!readOnly && <Button variant="subtle" size="xs" px={0} aria-expanded={more} aria-controls="pfb-list-more" leftSection={<AccordionChevron className="nav-chevron" data-open={more || undefined} aria-hidden />} onClick={() => setMore(!more)}>{t(more ? 'pfb.list.lessOptions' : 'pfb.list.moreOptions')}</Button>}
                <Collapse id="pfb-list-more" expanded={readOnly || more} transitionDuration={inMore(errors) ? 0 : undefined}>
                  <Stack gap="sm" mt="xs">
                    <TextInput label={t('pfb.list.downloadFrom')} description={t('pfb.list.downloadFromHelp')} classNames={mono} maxLength={64}
                      value={draft.downloadFrom} error={err('downloadFrom')} onChange={(e) => patch({ downloadFrom: e.currentTarget.value })} />
                    {draft.family === 'ipv4' && (
                      <NativeSelect label={t('pfb.list.suppressionLimit')} description={t('pfb.list.suppressionLimitHelp', { place: t('pfb.page.ipGeneral') })} w="fit-content"
                        data={limitOptions(t('pfb.list.suppressionLimit.global'), 32)} value={String(draft.suppressionLimit)} error={err('suppressionLimit')}
                        onChange={(e) => patch({ suppressionLimit: Number(e.currentTarget.value) })} />
                    )}
                    {draft.action === 'deny' && (narrowed ? <Text size="sm" c="dimmed">{t('pfb.list.killStates.narrowed')}</Text> : (
                      <Toggle readOnly={readOnly} label={t('pfb.list.killStates')} description={t('pfb.list.killStatesHelp', { place: t('pfb.page.ipGeneral') })} checked={draft.killStates} error={err('killStates')}
                        onChange={(killStates) => patch({ killStates })} />
                    ))}
                  </Stack>
                </Collapse>
              </div>
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            {readOnly ? <Button variant="default" onClick={onClose}>{t('common.close')}</Button> : (
              <>
                <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
                <Button type="submit" loading={busy}>{saved ? t('common.save') : t('pfb.list.create')}</Button>
              </>
            )}
          </Group>
        </Stack>
      </form>
      {adding?.kind === 'script' && (
        <ScriptModal api={api} index={ownScripts.length} onClose={() => setAdding(undefined)} onConflict={onConflict} onSessionLost={onSessionLost}
          onSaved={(s) => { setAddedScripts((all) => [...all, s]); setFeed(adding.feed, { script: s.value.id, shipped: false }); setAdding(undefined); onAdded(); }} />
      )}
      {adding?.kind === 'credentials' && (
        <CredentialsModal api={api} index={ownCredentials.length} onClose={() => setAdding(undefined)} onConflict={onConflict} onSessionLost={onSessionLost}
          onSaved={(c) => { const feed = adding.feed; setAddedCredentials((all) => [...all, c]); setFeed(feed, { signIn: true, credential: c.value.id, ...keptFields(draft.feeds[feed], c.value) }); setAdding(undefined); onAdded(); }} />
      )}
    </Drawer>
  );
}

function DirectionFields({ readOnly, name, rule, set, errors, api, zones, zoneColors, addressAliases, portOptions, onSessionLost }: {
  readOnly: boolean; name: 'inbound' | 'outbound'; rule: PfbRuleDraft; set(change: Partial<PfbRuleDraft>): void; errors: Map<string, string>; api: ApiClient;
  zones: Array<{ value: string; label: string }>; zoneColors: Map<string, string>; addressAliases: Array<{ id: string; name: string; kind?: string; offered: boolean }>; portOptions: Array<{ value: string; label: string }>;
  onSessionLost(): void;
}) {
  const narrowed = narrows(rule);
  const [open, setOpen] = useState(narrowed);
  const err = (k: string) => errors.get(`${name}/${k}`);
  const addressOptions = addressAliases
    .filter((a) => rule.addresses.includes(a.id) || (a.offered && !(rule.not && isDynamicAddressAlias(a)))).map((a) => ({ value: a.id, label: a.name }));
  const refused = Boolean(err('zones') || err('addresses') || err('not') || err('ports') || errors.get(name));
  return (
    <Stack gap={4}>
      <Toggle readOnly={readOnly} label={t(`pfb.list.${name}`)} description={!rule.on ? t(`pfb.list.${name}.help`) : narrowed ? t('pfb.list.narrowed') : t(`pfb.list.${name}.all`)}
        checked={rule.on} onChange={(on) => set({ on })} />
      {rule.on && (
        <Stack gap={4} pl={{ base: 0, xs: 50 }} /* under the switch's label */>
          {!readOnly && <div><Button variant="subtle" size="compact-xs" px={0} aria-expanded={open || refused} leftSection={<AccordionChevron className="nav-chevron" data-open={open || refused || undefined} aria-hidden />} onClick={() => setOpen(!open)}>{t(open || refused ? 'pfb.list.narrow.hide' : 'pfb.list.narrow.show')}</Button></div>}
          <Collapse expanded={readOnly || open || refused} transitionDuration={refused ? 0 : undefined}>
            <Stack gap="xs">
              <MultiSelect label={t(`pfb.list.${name}.zones`)} description={t('pfb.list.zonesHelp')} data={zones} value={rule.zones} error={err('zones')} searchable clearable readOnly={readOnly}
                renderPill={(input) => <ZoneSelectionPill {...input} colors={zoneColors} />} renderOption={({ option }) => <ZonePill name={option.label} color={zoneColors.get(option.value)} />}
                onChange={(zones) => set({ zones })} />
              <AliasMultiSelect api={api} aliasType="addresses" lists={!rule.not} excludeDynamic={rule.not} label={t(`pfb.list.${name}.addresses`)} description={t('pfb.list.addressesHelp')}
                initialOptions={addressOptions} value={rule.addresses} error={err('addresses')} clearable readOnly={readOnly} onSessionLost={onSessionLost}
                onChange={(addresses) => set({ addresses, ...(addresses.length === 0 ? { not: false } : {}) })} />
              <Toggle readOnly={readOnly} label={t('pfb.list.not')} description={t('pfb.list.notHelp')} checked={rule.not} disabled={rule.addresses.length === 0} error={err('not')} onChange={(not) => set({ not })} />
              <AliasMultiSelect api={api} aliasType="ports" label={t('pfb.list.ports')} description={t('pfb.list.portsHelp')} initialOptions={portOptions} value={rule.ports} error={err('ports')}
                clearable readOnly={readOnly} onSessionLost={onSessionLost} onChange={(ports) => set({ ports })} />
              {errors.get(name) && <Text size="xs" className="error-text" role="alert">{errors.get(name)}</Text>}
            </Stack>
          </Collapse>
        </Stack>
      )}
    </Stack>
  );
}

// keptFields are the field names of feed that credentials c have, as a catalog's feed names them; the others are cleared.
const keptFields = (feed: PfbFeedDraft, c: PfbCredentials | undefined) => ({
  userField: c && Object.hasOwn(c.secrets ?? {}, feed.userField) ? feed.userField : '',
  passwordField: c && Object.hasOwn(c.secrets ?? {}, feed.passwordField) ? feed.passwordField : '',
});

function FeedFields({ readOnly, feed, index, family, errors, credentials, scripts, onChange, onRemove, onNewCredentials, onNewScript }: {
  readOnly: boolean; feed: PfbFeedDraft; index: number; family: PfbFamily; errors: Map<string, string>; credentials: Array<SavedObject<PfbCredentials>>; scripts: Array<SavedObject<PfbScript>>;
  onChange(change: Partial<PfbFeedDraft>): void; onRemove(): void; onNewCredentials(): void; onNewScript(): void;
}) {
  const err = (k: string) => errors.get(`feeds/${index}/${k}`);
  // The field names the feed came with: credentials chosen after others that lacked them take them again.
  const [named] = useState(() => ({ userField: feed.userField, passwordField: feed.passwordField }));
  const chosen = credentials.find((c) => c.value.id === feed.credential)?.value;
  const fieldOptions = [{ value: '', label: t('pfb.feed.field.none') }, ...Object.keys(chosen?.secrets ?? {}).sort().map((f) => ({ value: f, label: f }))];
  // A script that is none of the administrator's own is one that pfBlockerNG ships.
  const shipped = feed.shipped || (feed.script !== '' && !scripts.some((s) => s.value.id === feed.script));
  const http = /^https?:\/\//i.test(feed.source.trim());
  const local = feed.source.trim().toLowerCase().startsWith('file://');
  return (
    <Fieldset legend={feed.name.trim() ? t('pfb.feed.legendNamed', { number: index + 1, name: feed.name.trim() }) : t('pfb.feed.legend', { number: index + 1 })}>
      <Stack gap="xs">
        <Group align="flex-start" gap="xs" wrap="wrap">
          <TextInput className="grow" label={t('pfb.feed.name')} description={t('pfb.feed.nameHelp')} required classNames={mono} maxLength={128} value={feed.name} error={err('name')}
            onChange={(e) => onChange({ name: e.currentTarget.value })} />
          <NativeSelect label={t('pfb.feed.state')} data={pfbFeedStates.map((s) => ({ value: s, label: t(`pfb.feedState.${s}`) }))} value={feed.state} error={err('state')}
            onChange={(e) => onChange({ state: e.currentTarget.value as PfbFeedState })} />
        </Group>
        {feed.state !== 'enabled' && <Text size="xs" c="dimmed">{t(`pfb.feedState.${feed.state}.help`)}</Text>}
        <NativeSelect label={t('pfb.feed.format')} description={t(`pfb.format.${feed.format}.help`)} data={pfbFormats.map((f) => ({ value: f, label: t(`pfb.format.${f}`) }))}
          value={feed.format} error={err('format')} w="fit-content" onChange={(e) => onChange({ format: e.currentTarget.value as PfbFormat })} />
        <TextInput label={t('pfb.feed.source')} description={t(`pfb.feed.source.${feed.format}`, { folder: localFeeds })} classNames={mono} maxLength={2048}
          placeholder={feed.format === 'asn' ? examples.asn : feed.format === 'whois' ? examples.whois : feed.format === 'rsync' ? examples.rsync : examples[family]}
          value={feed.source} error={err('source')} onChange={(e) => onChange({ source: e.currentTarget.value })} />
        {local && <Text size="xs" c="dimmed">{t('pfb.feed.local')}</Text>}
        {signsIn(feed) && (
          <>
            <Toggle readOnly={readOnly} label={t('pfb.feed.signIn')} description={t('pfb.feed.signInHelp')} checked={feed.signIn} onChange={(signIn) => onChange({ signIn })} />
            {feed.signIn && (
              <Stack gap="xs" pl={{ base: 0, xs: 'xl' }}>
                <Group gap="xs" align="flex-end" wrap="wrap">
                  <NativeSelect className="grow" label={t('pfb.feed.credential')} error={err('credential')}
                    data={[{ value: '', label: t('pfb.feed.credential.choose') }, ...credentials.map((c) => ({ value: c.value.id, label: c.value.name }))]}
                    value={feed.credential} onChange={(e) => onChange({ credential: e.currentTarget.value, ...keptFields({ ...feed, userField: feed.userField || named.userField, passwordField: feed.passwordField || named.passwordField }, credentials.find((c) => c.value.id === e.currentTarget.value)?.value) })} />
                  {!readOnly && <Button size="xs" variant="default" onClick={onNewCredentials}>{t('pfb.credentials.add')}</Button>}
                </Group>
                {feed.credential && (
                  <>
                    <Text size="xs" c="dimmed">{t('pfb.feed.placeholders', { example: examples.field })}</Text>
                    <Group gap="xs" align="flex-start" wrap="wrap">
                      <NativeSelect label={t('pfb.feed.userField')} data={fieldOptions} value={feed.userField} error={err('userField')} onChange={(e) => onChange({ userField: e.currentTarget.value })} />
                      <NativeSelect label={t('pfb.feed.passwordField')} data={fieldOptions} value={feed.passwordField} error={err('passwordField')} onChange={(e) => onChange({ passwordField: e.currentTarget.value })} />
                    </Group>
                    {(http || feed.headers.length > 0) && (
                      <Stack gap={4}>
                        <Group justify="space-between">
                          <Input.Label>{t('pfb.feed.headers')}</Input.Label>
                          <Button size="compact-xs" variant="light" disabled={feed.headers.length >= 16} onClick={() => onChange({ headers: [...feed.headers, newHeaderDraft()] })}>{t('pfb.feed.addHeader')}</Button>
                        </Group>
                        {feed.headers.map((h, i) => {
                          // The engine counts only the headers sent: those with a name or a value.
                          const sent = feed.headers.slice(0, i).filter((x) => x.name.trim() || x.value).length;
                          const at = (part: 'name' | 'value') => err(`headers/${sent}/${part}`);
                          return (
                          <Group key={h.key} align="flex-start" gap="xs" wrap="wrap">
                            <TextInput className="grow" classNames={mono} aria-label={t('pfb.feed.headerName', { number: i + 1 })} placeholder={t('pfb.feed.headerNamePlaceholder')} value={h.name}
                              error={at('name')} aria-invalid={at('name') ? true : undefined}
                              onChange={(e) => { const name = e.currentTarget.value; onChange({ headers: feed.headers.map((x, j) => (j === i ? { ...x, name } : x)) }); }} />
                            <TextInput className="grow" classNames={mono} aria-label={t('pfb.feed.headerValue', { number: i + 1 })} placeholder={t('pfb.feed.headerValuePlaceholder', { example: examples.header })} value={h.value}
                              error={at('value')} aria-invalid={at('value') ? true : undefined}
                              onChange={(e) => { const value = e.currentTarget.value; onChange({ headers: feed.headers.map((x, j) => (j === i ? { ...x, value } : x)) }); }} />
                            <Button size="compact-xs" variant="subtle" color="red" mt={6} aria-label={t('pfb.feed.removeHeader', { number: i + 1 })}
                              onClick={() => onChange({ headers: feed.headers.filter((_, j) => j !== i) })}>{t('common.remove')}</Button>
                          </Group>
                          );
                        })}
                        {err('headers') && <Text size="xs" className="error-text" role="alert">{err('headers')}</Text>}
                      </Stack>
                    )}
                  </>
                )}
              </Stack>
            )}
          </>
        )}
        <Group gap="xs" align="flex-end" wrap="wrap">
          <NativeSelect className="grow" label={t('pfb.feed.script')} description={t('pfb.feed.scriptHelp')} error={shipped ? undefined : err('script')}
            data={[{ value: '', label: t('pfb.feed.script.none') }, ...scripts.map((s) => ({ value: s.value.id, label: s.value.name })), { value: 'shipped', label: t('pfb.feed.script.shipped') }]}
            value={shipped ? 'shipped' : feed.script}
            onChange={(e) => { const v = e.currentTarget.value; onChange(v === 'shipped' ? { script: '', shipped: true } : { script: v, shipped: false }); }} />
          {!readOnly && <Button size="xs" variant="default" onClick={onNewScript}>{t('pfb.script.add')}</Button>}
        </Group>
        {shipped && (
          <TextInput label={t('pfb.feed.script.file')} description={t('pfb.feed.script.fileHelp')} required classNames={mono} placeholder={examples.script}
            value={feed.script} error={err('script')} onChange={(e) => onChange({ script: e.currentTarget.value.trim(), shipped: true })} />
        )}
        {!readOnly && <Group justify="flex-end">
          <Button size="compact-xs" variant="subtle" color="red" aria-label={t('pfb.feed.removeNamed', { number: index + 1 })} onClick={onRemove}>{t('pfb.feed.remove')}</Button>
        </Group>}
      </Stack>
    </Fieldset>
  );
}
