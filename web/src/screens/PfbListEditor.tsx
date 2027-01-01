import { AccordionChevron, Alert, Badge, Button, Collapse, Drawer, Fieldset, Group, MultiSelect, NativeSelect, SegmentedControl, Select, Stack, Switch, Text, TextInput } from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import { useCallback, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { feedOfCatalog, feedTitle, heldBack, knownAs, type PfbAddition, type PfbCatalogFeed } from '../pfbCatalog';
import { names } from '../pfblockerng/catalogText';
import { countryName } from '../pfbCountries';
import {
  asNumber, checkList, limitOptions, narrows, familyName, listDraftOf, listErrors, listPayload, hasRule, pfbActions, pfbClasses, dropRowErrors, placeFeed,
  type PfbAction, type PfbClass, type PfbCredentials, type PfbEntry, type PfbFamily, type PfbFeed, type PfbIPList, type PfbListDraft, type PfbPlace, type PfbRuleDraft, type PfbScript,
} from '../pfblockerng';
import { ruleLists } from '../dynamicAlias';
import { useFocusRefused } from '../pfbSettingsForm';
import { isDynamicAddressAlias, type SavedObject, type Snapshot } from '../types';
import { useResource } from '../useResource';
import { zoneColorMap } from '../zones';
import { AliasMultiSelect } from './AliasPicker';
import { CountryPicker } from './PfbCountries';
import { PfbFeedEditor } from './PfbFeedEditor';
import { Toggle } from './PfbSettingsForm';
import { ReloadButton } from './ReloadButton';
import { ZonePill, ZoneSelectionPill } from './ZoneBadge';

const mono = { input: 'mono-input' };
// An example value, typed as is in any language.
const exampleASN = 'AS64496';

interface PfbListEditorProps {
  api: ApiClient;
  saved?: SavedObject<PfbIPList>;
  family: PfbFamily;
  // The list's place in the collection, as the engine's refusals name it.
  index: number;
  snapshot: Snapshot;
  lists: Array<SavedObject<PfbIPList>>;
  feeds: Array<SavedObject<PfbFeed>>;
  scripts: Array<SavedObject<PfbScript>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  place: PfbPlace;
  // Whether the settings hold the access to country data.
  missingAccess?: string; // the source of country data whose access is not saved
  onClose(): void;
  // A save met a list changed elsewhere: the page reads the lists again, so the list reopens as it is now.
  onConflict(): void;
  onSaved(): void;
  // A feed, a script or credentials were saved from the editor: the page reads them again.
  onAdded(): void;
  onSessionLost(): void;
  // For somebody who may not change it: the list as it is, nothing to save.
  readOnly?: boolean;
  // What the form starts with, unsaved: a new list, or the saved one, with a feed of the catalog in it (known), and that
  // feed when it is to be added with the list.
  initial?: PfbAddition & { known: PfbCatalogFeed };
}

export function PfbListEditor({ api, saved, family, index, snapshot, lists, feeds, scripts, credentials, place, missingAccess, onClose, onConflict, onSaved, onAdded, onSessionLost, readOnly = false, initial }: PfbListEditorProps) {
  const [draft, setDraft] = useState<PfbListDraft>(() => initial?.draft ?? listDraftOf(saved?.value, family));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  // A Deny list with Kill States off opens More options to show it, unless a narrowed rule hides the switch there.
  const [more, setMore] = useState(() => Boolean(draft.cidrLimit
    || (draft.action === 'deny' && !draft.killStates && ![draft.inbound, draft.outbound].some((r) => r.on && narrows(r)))));
  // Feeds of the catalog to add with the list, and feeds saved here, before the page has read them again.
  const [added, setAdded] = useState(initial?.added ?? []);
  const [savedHere, setSavedHere] = useState<Array<SavedObject<PfbFeed>>>([]);
  const [editingFeed, setEditingFeed] = useState<{ feed: PfbFeed | { family: PfbFamily; kind: PfbFeed['kind'] }; saved?: SavedObject<PfbFeed> }>();
  const catalog = useResource(useCallback(() => api.pfbCatalog(), [api]), onSessionLost);
  const [number, setNumber] = useState('');
  const [numberError, setNumberError] = useState('');
  const formRef = useRef<HTMLFormElement>(null);
  const [focusTick, setFocusTick] = useState(0);
  useFocusRefused(formRef, focusTick);

  const patch = (change: Partial<PfbListDraft>) => setDraft((d) => ({ ...d, ...change }));
  const err = (key: string) => errors.get(key);
  const inMore = (found: Map<string, string>) => ['cidrLimit', 'killStates'].some((key) => found.has(key));
  // A refusal under More options opens that part in the same render, so its field can take the focus.
  const refuse = (found: Map<string, string>) => {
    setErrors(found);
    if (inMore(found)) setMore(true);
    setFocusTick((n) => n + 1);
  };
  const fieldAlert = (key: string) => err(key) && <Text size="xs" className="error-text" role="alert">{err(key)}</Text>;
  // Of a feed saved here, the page may still have an answer from before: the newer version is the feed.
  const newer = savedHere.filter((f) => !feeds.some((x) => x.value.id === f.value.id && Number(x.version) >= Number(f.version)));
  const savedFeeds = [...newer, ...feeds.filter((f) => !newer.some((x) => x.value.id === f.value.id))];
  const familyFeeds = savedFeeds.map((f) => f.value).filter((f) => f.family === draft.family);
  const feedOf = (id: string) => familyFeeds.find((f) => f.id === id) ?? added.find((f) => f.id === id);
  const setEntries = (change: (entries: PfbEntry[]) => PfbEntry[]) => setDraft((d) => ({ ...d, entries: change(d.entries) }));
  const entryFields = (kind: 'feed' | 'country' | 'asn') => draft.entries.flatMap((entry, i) => (entry.kind !== kind ? [] : [{
    entry, error: err(`entries/${i}`), onToggle: () => setEntries((all) => all.map((e, j) => (j === i ? { ...e, enabled: !e.enabled } : e))),
    onRemove: () => { setEntries((all) => all.filter((_, j) => j !== i)); setErrors((e) => dropRowErrors(e, i)); },
  }]));
  const countries = entryFields('country');
  // Open at first when one of them is off; from then on as the person has it.
  const [countriesOpen] = useState(() => countries.some((c) => !c.entry.enabled));
  // withNumber is the list with the AS number that is typed, or undefined when it is none, which its field then says.
  const withNumber = (): PfbListDraft | undefined => {
    const ref = asNumber(number);
    if (!ref) { setNumberError(t('pfb.list.asn.check')); return undefined; }
    setNumberError('');
    setNumber('');
    const next: PfbListDraft = held(ref) ? draft : { ...draft, entries: [...draft.entries, { kind: 'asn', ref, enabled: true }] };
    setDraft(next);
    return next;
  };
  // What can still be put in the list: the feeds that are there, and those of the catalog that are not yet. One that cannot
  // download without credentials is shown, and says so.
  const held = (id: string) => draft.entries.some((e) => e.ref === id);
  const catalogOptions = (catalog.data?.[draft.family] ?? []).flatMap((known) => {
    const back = heldBack(known, credentials);
    if (held(known.id) || back?.why === 'discontinued' || familyFeeds.some((f) => f.id === known.id)) return [];
    const label = back?.why === 'fields' ? t('pfb.list.pick.needsField', { feed: known.name, credentials: back.credentials, fields: back.fields.join(', '), place: t('pfb.page.feedsCredentials') })
      : back ? t('pfb.list.pick.needsCredentials', { feed: known.name, place: t('pfb.page.feedsCredentials') }) : known.name;
    return [{ value: known.id, label, disabled: Boolean(back), known }];
  });
  const pick = (id: string | null) => {
    if (!id) return;
    const of = catalogOptions.find((o) => o.value === id);
    if (of) {
      // One that was taken out of the list again is not added, and leaves its name free.
      const kept = added.filter((f) => held(f.id));
      setAdded([...kept, feedOfCatalog(of.known, draft.family, [...familyFeeds, ...kept], credentials)]);
    }
    setEntries((all) => placeFeed(all, id));
  };
  // What there is to know of a feed of the catalog, here as the entry ref, before it is saved in the list, as the list is now.
  const notes = (known: PfbCatalogFeed, ref: string) => {
    const warnings = (known.info ?? []).filter((i) => i.warning).map((i) => i.text);
    if (!draft.entries.some((e) => e.ref === ref && e.enabled)) return warnings;
    // Another entry with the same list has its entries too.
    const includedIn = draft.entries.filter((e) => e.enabled && e.ref !== ref).flatMap((e) => {
      const feed = feedOf(e.ref);
      const other = feed && knownAs(catalog.data, feed);
      return other && !other.discontinued && (other.id === known.id || known.includedIn?.includes(other.id)) ? [feedTitle(catalog.data, feed)] : [];
    });
    return [
      ...warnings, ...(includedIn.length > 0 ? [t('pfb.list.added.included', { feeds: names(includedIn) })] : []),
      ...(known.permit && draft.action === 'deny' ? [t('pfb.list.added.blocksGood')] : []), ...(!known.permit && (draft.action === 'permit' || draft.action === 'exempt') ? [t('pfb.list.added.permitsBad')] : []),
    ];
  };
  const notice = !initial ? [] : [
    ...(held(initial.known.id) ? [t(saved ? 'pfb.list.added.feed' : 'pfb.list.added.feedNew', { name: initial.known.name }), ...notes(initial.known, initial.known.id)] : []),
    ...(!saved && !draft.enabled && draft.action === 'permit' ? [t('pfb.list.added.permit')] : []), t('pfb.list.added.review'),
  ];
  // The same of the feeds chosen here, where they were chosen.
  const chosen = draft.entries.filter((e) => e.ref !== initial?.known.id && !saved?.value.entries?.some((x) => x.ref === e.ref))
    .flatMap(({ ref }) => {
      const feed = feedOf(ref);
      const known = feed && knownAs(catalog.data, feed);
      const lines = known ? notes(known, ref) : [];
      return feed && lines.length > 0 ? [{ ref, title: feedTitle(catalog.data, feed), lines }] : [];
    });
  const alias = draft.action === 'alias';
  const exempt = draft.action === 'exempt';
  // As in styles.css: the actions stand one under the other where a row of them would cut their names.
  const phone = useMediaQuery('(max-width: 36em)', false, { getInitialValueInEffect: false });
  const narrowed = [draft.inbound, draft.outbound].some((r) => r.on && narrows(r));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    // A number that was typed and not added yet is meant for the list.
    const list = number.trim() ? withNumber() : draft;
    const found = checkList(list ?? draft);
    if (!list || found.size > 0) {
      refuse(found);
      setFailure('');
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    const adding = added.filter((f) => held(f.id) && !familyFeeds.some((x) => x.id === f.id));
    try {
      await api.savePfbList(listPayload(list), saved, adding);
      onSaved();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      // Also when somebody else has added the feed of the catalog meanwhile: the next save takes theirs.
      if (error instanceof ApiError && (error.status === 412 || error.status === 404 || error.details.some((d) => /^\/operations\/\d+\/value\/id$/.test(d.path ?? '')))) onConflict();
      const fields = listErrors(error, index, list.entries, adding);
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
    <Drawer className="pfb-editor" opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy && !editingFeed} position="right" size="lg"
      title={saved ? t(readOnly ? 'pfb.list.view' : 'common.editNamed', { name: saved.value.name }) : t('pfb.list.add', { family: familyName[draft.family] })} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('pfb.list.notSaved')}>{failure}</Alert>}
          {(!saved || initial) && !readOnly && (
            <Alert role="status" color="blue" title={t(initial ? 'pfb.list.added.title' : 'pfb.list.new.title')}>
              <Stack gap={4}>{[...notice, ...(saved ? [] : [t('pfb.list.new.text')])].map((line) => <Text key={line} size="sm">{line}</Text>)}</Stack>
            </Alert>
          )}
          <Fieldset variant="unstyled" disabled={busy || readOnly} className={readOnly ? 'pfb-read-only' : undefined}>
            <Stack>
              <TextInput data-autofocus label={t('common.name')} description={t('pfb.list.nameHelp')} required maxLength={24} classNames={mono} value={draft.name} error={err('name')} onChange={(e) => patch({ name: e.currentTarget.value })} />
              <TextInput label={t('common.description')} maxLength={4096} value={draft.description} error={err('description')} onChange={(e) => patch({ description: e.currentTarget.value })} />
              <Toggle readOnly={readOnly} label={t('pfb.list.enabled')} description={t('pfb.list.enabledHelp')} checked={draft.enabled} error={err('enabled')} onChange={(enabled) => patch({ enabled })} />

              <Fieldset legend={t('pfb.list.action')}>
                <Stack gap="sm">
                  <SegmentedControl fullWidth orientation={phone ? 'vertical' : 'horizontal'} aria-label={t('pfb.list.action')} value={draft.action} data={pfbActions.map((a) => ({ value: a, label: t(`pfb.action.${a}`) }))}
                    onChange={(value) => patch({ action: value as PfbAction, ...(hasRule(value) && !draft.inbound.on && !draft.outbound.on ? { inbound: { ...draft.inbound, on: true } } : {}) })} />
                  <Text size="sm" c="dimmed">{alias ? t('pfb.action.alias.help', { place: t('pfb.page.rules') }) : t(`pfb.action.${draft.action as Exclude<PfbAction, 'alias'>}.help`)}</Text>
                  {exempt && <Text size="sm" c="dimmed">{t('pfb.list.exempt.limits', { widest: draft.family === 'ipv4' ? '/8' : '/32' })}</Text>}
                  {fieldAlert('action')}
                  {draft.action === 'permit' && draft.inbound.on && <Alert color="yellow" role="status" title={t('pfb.list.permit.title')}>{t('pfb.list.permit.text', { place: t('pfb.page.rules') })}</Alert>}
                  {draft.action === 'deny' && place !== 'listsFirst' && <Alert color="yellow" role="status" title={t('pfb.list.place.title')}>{t('pfb.list.place.text')}</Alert>}
                  {alias && (
                    <>
                      <NativeSelect label={t('pfb.list.contents')} description={t('pfb.list.contentsHelp')} data={pfbClasses.map((c) => ({ value: c, label: t(`pfb.class.${c}`) }))}
                        value={draft.contents} error={err('contents')} onChange={(e) => patch({ contents: e.currentTarget.value as PfbClass })} />
                    </>
                  )}
                  {hasRule(draft.action) && (
                    <>
                      {direction('inbound')}
                      {direction('outbound')}
                      <Toggle readOnly={readOnly} label={t('pfb.list.log')} description={t('pfb.list.logHelp', { place: t('pfb.page.logs') })} checked={draft.log} error={err('log')} onChange={(log) => patch({ log })} />
                    </>
                  )}
                </Stack>
              </Fieldset>

              <Fieldset legend={t('pfb.list.entries')}>
                <Stack gap="lg">
                  {fieldAlert('entries')}
                  <Stack gap="xs" role="group" aria-label={t('pfb.list.feeds')}>
                    <Text size="sm" fw={600}>{t('pfb.list.feeds')}</Text>
                    {entryFields('feed').map(({ entry, ...row }) => {
                      const feed = feedOf(entry.ref);
                      const item = savedFeeds.find((f) => f.value.id === entry.ref);
                      return (
                        <EntryRow key={entry.ref} {...row} enabled={entry.enabled} readOnly={readOnly} name={feed ? feedTitle(catalog.data, feed) : t('pfb.list.unknownFeed')} note={feed?.kind === 'custom' ? t('pfb.feeds.kind.custom') : undefined}
                          onEdit={item && (() => setEditingFeed({ feed: item.value, saved: item }))} />
                      );
                    })}
                    {!draft.entries.some((e) => e.kind === 'feed') && <Text size="sm" c="dimmed">{t('pfb.list.noFeeds')}</Text>}
                    {!readOnly && (
                      <>
                        <Select label={t('pfb.list.pick')} description={t('pfb.list.pickHelp')} placeholder={t('common.search')} searchable value={null} onChange={pick} nothingFoundMessage={t('pfb.list.pick.none')} maxDropdownHeight={320}
                          data={[
                            { group: t('pfb.feeds.yours'), items: familyFeeds.filter((f) => !held(f.id)).map((f) => ({ value: f.id, label: feedTitle(catalog.data, f) })) },
                            { group: t('pfb.feeds.known'), items: catalogOptions.map(({ value, label, disabled }) => ({ value, label, disabled })) },
                          ].filter((g) => g.items.length > 0)} />
                        {/* There from the start, so that a screen reader says what comes into it. */}
                        <div role="status" aria-label={t('pfb.list.pick')}>
                          {chosen.length > 0 && (
                            <Stack gap="xs">
                              {chosen.map(({ ref, title, lines }) => (
                                <Alert key={ref} role="group" color="blue" title={title}><Stack gap={4}>{lines.map((line) => <Text key={line} size="sm">{line}</Text>)}</Stack></Alert>
                              ))}
                            </Stack>
                          )}
                        </div>
                        {catalog.error && (
                          <Group gap="xs">
                            <Text size="xs" className="error-text" role="alert">{t('pfb.feeds.catalogMissing')}</Text>
                            <ReloadButton size="compact-xs" resource={catalog}>{t('pfb.countries.retry')}</ReloadButton>
                          </Group>
                        )}
                        <Group gap="xs">
                          <Button size="xs" variant="light" onClick={() => setEditingFeed({ feed: { family: draft.family, kind: 'download' } })}>{t('pfb.feed.add')}</Button>
                          <Button size="xs" variant="light" onClick={() => setEditingFeed({ feed: { family: draft.family, kind: 'custom' } })}>{t('pfb.feed.addCustom')}</Button>
                        </Group>
                      </>
                    )}
                  </Stack>
                  <Part title={t('pfb.list.countries')} folds={!readOnly && countries.length === 0} show={countries.some((c) => c.error)}>
                    {countries.length > 0 && missingAccess && <Alert color="yellow" role="status" title={t('pfb.countries.noAccess.title', { source: missingAccess })}>{t('pfb.countries.noAccess.list', { source: missingAccess, place: t('pfb.page.geoip') })}</Alert>}
                    <CountryPicker api={api} label={t('pfb.list.countries')} value={countries.map((c) => c.entry.ref)} readOnly={readOnly} error={countries.map((c) => c.error).filter(Boolean).join(' ') || undefined} onSessionLost={onSessionLost}
                      onChange={(codes) => { setErrors((e) => new Map([...e].filter(([key]) => !key.startsWith('entries')))); setEntries((all) => [
                        ...all.filter((e) => e.kind !== 'country' || codes.includes(e.ref)), ...codes.filter((c) => !all.some((e) => e.ref === c)).map((ref): PfbEntry => ({ kind: 'country', ref, enabled: true })),
                      ]); }} />
                    {countries.length > 0 && (
                      <details className="feed-notes" open={countriesOpen}>
                        <summary>{t('pfb.list.countries.each')}</summary>
                        <Stack gap={4} mt="xs">{countries.map(({ entry, onToggle }) => <EntryRow key={entry.ref} enabled={entry.enabled} readOnly={readOnly} name={countryName(entry.ref)} words onToggle={onToggle} />)}</Stack>
                      </details>
                    )}
                  </Part>
                  <Part title={t('pfb.list.asns')} folds={!readOnly && !draft.entries.some((e) => e.kind === 'asn')} show={Boolean(numberError)}>
                    {entryFields('asn').map(({ entry, ...row }) => <EntryRow key={entry.ref} {...row} enabled={entry.enabled} readOnly={readOnly} name={entry.ref} />)}
                    {readOnly ? !draft.entries.some((e) => e.kind === 'asn') && <Text size="sm" c="dimmed">{t('pfb.list.asns.none')}</Text> : (
                      <TextInput label={t('pfb.list.asn')} description={t('pfb.list.asnHelp', { place: t('pfb.page.geoip') })} classNames={mono} placeholder={exampleASN} maxLength={16} value={number} error={numberError || undefined}
                          onChange={(e) => { setNumber(e.currentTarget.value); setNumberError(''); }} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); /* not the form's save */ withNumber(); } }}
                        inputContainer={(input) => <Group gap="xs" wrap="wrap"><div className="grow">{input}</div><Button size="xs" variant="light" onClick={withNumber}>{t('pfb.list.asn.add')}</Button></Group>} />
                    )}
                  </Part>
                </Stack>
              </Fieldset>

              {!exempt && (draft.family === 'ipv4' || draft.action === 'deny') && <div>
                {!readOnly && <Button variant="subtle" size="xs" px={0} aria-expanded={more} aria-controls="pfb-list-more" leftSection={<AccordionChevron className="nav-chevron" data-open={more || undefined} aria-hidden />} onClick={() => setMore(!more)}>{t(more ? 'pfb.list.lessOptions' : 'pfb.list.moreOptions')}</Button>}
                <Collapse id="pfb-list-more" expanded={readOnly || more} transitionDuration={inMore(errors) ? 0 : undefined}>
                  <Stack gap="sm" mt="xs">
                    {draft.family === 'ipv4' && (
                      <NativeSelect label={t('pfb.list.cidrLimit')} description={t('pfb.list.cidrLimitHelp', { place: t('pfb.page.ipGeneral') })} w="fit-content"
                        data={limitOptions(t('pfb.list.cidrLimit.global'), 32)} value={String(draft.cidrLimit)} error={err('cidrLimit')}
                        onChange={(e) => patch({ cidrLimit: Number(e.currentTarget.value) })} />
                    )}
                    {draft.action === 'deny' && (narrowed ? <Text size="sm" c="dimmed">{t('pfb.list.killStates.narrowed')}</Text> : (
                      <Toggle readOnly={readOnly} label={t('pfb.list.killStates')} description={t('pfb.list.killStatesHelp', { place: t('pfb.page.ipGeneral') })} checked={draft.killStates} error={err('killStates')}
                        onChange={(killStates) => patch({ killStates })} />
                    ))}
                  </Stack>
                </Collapse>
              </div>}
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
      {editingFeed && (
        <PfbFeedEditor api={api} feed={editingFeed.feed} saved={editingFeed.saved} feeds={savedFeeds} lists={lists} fromList={{ id: saved?.value.id }} catalog={catalog} scripts={scripts} credentials={credentials} readOnly={readOnly}
          onClose={() => setEditingFeed(undefined)} onConflict={onConflict} onAdded={onAdded} onSessionLost={onSessionLost}
          onSaved={(feed, from) => { setSavedHere((all) => [...all.filter((f) => f.value.id !== feed.value.id), feed]); setEntries((all) => placeFeed(all, feed.value.id, from)); setEditingFeed(undefined); onAdded(); }} />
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

// Part is a part of a list's entries under its title. One that folds, as the list had nothing in it when the form opened, is
// closed until it is asked for, or show says that something in it needs attention, which takes the focus: so it opens at once.
function Part({ title, folds, show = false, children }: { title: string; folds: boolean; show?: boolean; children: ReactNode }) {
  const [folded] = useState(folds);
  const [open, setOpen] = useState(!folds);
  if (show && !open) setOpen(true);
  const id = useId();
  return (
    <Stack gap="xs">
      {folded ? (
        <div><Button variant="subtle" color="gray" size="compact-sm" px={0} aria-expanded={open} aria-controls={id} leftSection={<AccordionChevron className="nav-chevron" data-open={open || undefined} aria-hidden />} onClick={() => setOpen(!open)}>{title}</Button></div>
      ) : <Text size="sm" fw={600}>{title}</Text>}
      <Collapse id={id} expanded={open} transitionDuration={0}><Stack gap="xs">{children}</Stack></Collapse>
    </Stack>
  );
}

// EntryRow is an entry of a list: its switch, and what can be done with it. words says that its name is no identifier.
function EntryRow({ name, note, words, enabled, readOnly, error, onToggle, onEdit, onRemove }: { name: string; note?: string; words?: boolean; enabled: boolean; readOnly: boolean; error?: string; onToggle(): void; onEdit?(): void; onRemove?(): void }) {
  return (
    <Stack gap={0}>
      <Group gap="xs" justify="space-between" wrap="nowrap">
        <Group gap="xs" wrap="wrap" miw={0}>
          {readOnly ? <Text size="xs" c="dimmed">{t(enabled ? 'common.on' : 'common.off')}</Text> : <Switch checked={enabled} aria-label={t('pfb.list.entry.enable', { name })} aria-invalid={error ? true : undefined} onChange={onToggle} />}
          <Text size="sm" ff={words ? undefined : 'monospace'} c={enabled ? undefined : 'dimmed'} style={{ overflowWrap: 'anywhere' }}>{name}</Text>
          {note && <Badge size="xs" variant="light" color="gray">{note}</Badge>}
        </Group>
        <Group gap={4} wrap="nowrap">
          {onEdit && <Button size="compact-xs" variant="default" aria-label={t(readOnly ? 'pfb.scripts.view' : 'common.editNamed', { name })} onClick={onEdit}>{t(readOnly ? 'common.view' : 'common.edit')}</Button>}
          {!readOnly && onRemove && <Button size="compact-xs" variant="subtle" color="red" aria-label={t('pfb.list.entry.remove', { name })} onClick={onRemove}>{t('common.remove')}</Button>}
        </Group>
      </Group>
      {error && <Text size="xs" className="error-text" role="alert">{error}</Text>}
    </Stack>
  );
}
