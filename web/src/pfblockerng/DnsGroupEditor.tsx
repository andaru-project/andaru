import { AccordionChevron, Alert, Button, Collapse, Drawer, Fieldset, Group, NativeSelect, Select, Stack, Text, TextInput } from '@mantine/core';
import { useCallback, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { feedOfCatalog, feedTitle, knownAs, letsThrough, type PfbCatalogFeed } from '../pfbCatalog';
import { addedErrors, dropRowErrors, placeFeed, type PfbCredentials, type PfbFeed, type PfbScript } from '../pfblockerng';
import { useFocusRefused } from '../pfbSettingsForm';
import { PfbFeedEditor } from '../screens/PfbFeedEditor';
import { Toggle } from '../screens/PfbSettingsForm';
import type { SavedObject } from '../types';
import { useResource } from '../useResource';
import { categories, categoryName } from './categories';
import { dnsFeedEntry, responses, saveDnsList, type PfbDNSAction, type PfbDNSEntry, type PfbDNSList, type PfbResponse } from './dnsApi';
import { EntryRow } from './EntryRow';
import { feedNotes } from './feedNotes';
import { FeedPicker } from './FeedPicker';

const mono = { input: 'mono-input' };
const groupName = /^[A-Za-z0-9_]{1,64}$/;
const groupField = /^(name|description|enabled|response|top1m|policyOnly|entries\/\d+|entries)(?:\/|$)/;

// takesNoAaaa says whether the action No AAAA can stand at a feed, which needs plain names: a Custom List of domains or TLDs.
const takesNoAaaa = (feed: PfbFeed | undefined) => feed?.kind === 'custom' && feed.content !== 'regex';

type GroupDraft = Omit<PfbDNSList, 'id'> & { entries: PfbDNSEntry[] };

interface DnsGroupEditorProps {
  api: ApiClient;
  saved?: SavedObject<PfbDNSList>;
  // The group with a feed of the catalog added, unsaved.
  initial?: { draft: GroupDraft; added: PfbFeed[]; known: PfbCatalogFeed };
  lists: Array<SavedObject<PfbDNSList>>;
  feeds: Array<SavedObject<PfbFeed>>;
  scripts: Array<SavedObject<PfbScript>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  // For somebody who may not change it: the group as it is, nothing to save.
  // Whether the settings have TOP1M on.
  top1m: boolean;
  readOnly: boolean;
  onClose(): void;
  // A save met a group changed elsewhere: the page reads the groups again.
  onConflict(): void;
  onSaved(): void;
  // A feed, a script or credentials were saved from the editor: the page reads them again.
  onAdded(): void;
  onSessionLost(): void;
}

export function DnsGroupEditor({ api, saved, initial, lists, feeds, scripts, credentials, top1m, readOnly, onClose, onConflict, onSaved, onAdded, onSessionLost }: DnsGroupEditorProps) {
  const [draft, setDraft] = useState<GroupDraft>(() => initial?.draft ?? ({ name: '', enabled: true, family: 'dns', ...saved?.value, entries: saved?.value.entries ?? [] }));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  // Feeds of the catalog to add with the group, and feeds saved here, before the page has read them again.
  const [added, setAdded] = useState(initial?.added ?? []);
  const [savedHere, setSavedHere] = useState<Array<SavedObject<PfbFeed>>>([]);
  const [editingFeed, setEditingFeed] = useState<{ feed: PfbFeed | { family: 'dns'; kind: PfbFeed['kind'] }; saved?: SavedObject<PfbFeed> }>();
  const catalog = useResource(useCallback(() => api.pfbCatalog(), [api]), onSessionLost);
  const [more, setMore] = useState(Boolean(saved?.value.response || saved?.value.top1m));
  const formRef = useRef<HTMLFormElement>(null);
  const [focusTick, setFocusTick] = useState(0);
  useFocusRefused(formRef, focusTick);

  const refuse = (found: Map<string, string>) => { setErrors(found); setFocusTick((n) => n + 1); };
  // Of a feed saved here, the page may still have an answer from before: the newer version is the feed.
  const newer = savedHere.filter((f) => !feeds.some((x) => x.value.id === f.value.id && Number(x.version) >= Number(f.version)));
  const savedFeeds = [...newer, ...feeds.filter((f) => !newer.some((x) => x.value.id === f.value.id))];
  const known = savedFeeds.map((f) => f.value);
  const feedOf = (id: string) => known.find((f) => f.id === id) ?? added.find((f) => f.id === id);
  const held = (id: string) => draft.entries.some((e) => e.ref === id);
  const patch = (change: Partial<PfbDNSList>) => setDraft((d) => ({ ...d, ...change }));
  const setEntries = (change: (entries: PfbDNSEntry[]) => PfbDNSEntry[]) => setDraft((d) => ({ ...d, entries: change(d.entries) }));
  const setEntry = (index: number, change: Partial<PfbDNSEntry>) => setEntries((all) => all.map((e, i) => (i === index ? { ...e, ...change } : e)));

  const inMore = errors.has('response') || errors.has('top1m');
  const open = readOnly || more || inMore;

  const pick = (id: string, of?: PfbCatalogFeed) => {
    if (of) {
      // One that was taken out of the group again is not added, and leaves its name free.
      const kept = added.filter((f) => held(f.id));
      setAdded([...kept, feedOfCatalog(of, 'dns', [...known, ...kept], credentials)]);
    }
    const feed = feedOf(id);
    const permit = of ? of.permit : feed && letsThrough(catalog.data, feed);
    setEntries((all) => placeFeed(all, id, '', dnsFeedEntry(id, permit ? 'permit' : 'deny')));
  };
  const notice = initial && held(initial.known.id) ? [t(saved ? 'pfb.list.added.feed' : 'pfb.list.added.feedNew', { name: initial.known.name }), ...feedNotes(catalog.data, initial.known, initial.known.id, draft.entries.filter((e) => e.action === draft.entries.find((x) => x.ref === initial.known.id)?.action), feedOf)] : [];
  // What there is to know of the feeds chosen here, where they were chosen.
  const chosen = draft.entries.filter((e) => e.ref !== initial?.known.id && !saved?.value.entries?.some((x) => x.ref === e.ref)).flatMap(({ ref, action }) => {
    const feed = feedOf(ref);
    const of = feed && knownAs(catalog.data, feed);
    const lines = of ? feedNotes(catalog.data, of, ref, draft.entries.filter((e) => e.action === action), feedOf) : [];
    return feed && lines.length > 0 ? [{ ref, title: feedTitle(catalog.data, feed), lines }] : [];
  });

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const found = new Map<string, string>();
    if (!groupName.test(draft.name.trim())) found.set('name', t('pfb.dns.group.check.name'));
    if (draft.enabled && !draft.entries.some((e) => e.enabled)) found.set('entries', t('pfb.dns.group.check.empty'));
    refuse(found);
    setFailure('');
    if (found.size > 0) return;
    setBusy(true);
    const adding = added.filter((f) => held(f.id) && !known.some((x) => x.id === f.id));
    try {
      await saveDnsList(api, { ...draft, name: draft.name.trim(), description: draft.description?.trim() || undefined }, saved, adding);
      onSaved();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      // Also when somebody else has added the feed of the catalog meanwhile: the next save takes theirs.
      if (error instanceof ApiError && (error.status === 412 || error.status === 404 || error.details.some((d) => /^\/operations\/\d+\/value\/id$/.test(d.path ?? '')))) onConflict();
      const fields = addedErrors(error, groupField, draft.entries, adding);
      refuse(fields);
      setFailure(saveFailure(error, fields, t('pfb.list.what')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer className="pfb-editor" opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy && !editingFeed} position="right" size="lg"
      title={saved ? t(readOnly ? 'pfb.list.view' : 'common.editNamed', { name: saved.value.name }) : t('pfb.dns.group.add')} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('pfb.list.notSaved')}>{failure}</Alert>}
          {(!saved || initial) && (
            <Alert role="status" color="blue" title={t(initial ? 'pfb.list.added.title' : 'pfb.list.new.title')}>
              <Stack gap={4}>{[...notice, ...(initial ? [t('pfb.list.added.review')] : []), ...(saved ? [] : [t('pfb.list.new.text')])].map((line) => <Text key={line} size="sm">{line}</Text>)}</Stack>
            </Alert>
          )}
          <Fieldset variant="unstyled" disabled={busy || readOnly} className={readOnly ? 'pfb-read-only' : undefined}>
            <Stack>
              <TextInput data-autofocus label={t('common.name')} description={t('pfb.dns.group.nameHelp')} required maxLength={64} classNames={mono} value={draft.name} error={errors.get('name')} onChange={(e) => patch({ name: e.currentTarget.value })} />
              <TextInput label={t('common.description')} maxLength={4096} value={draft.description ?? ''} error={errors.get('description')} onChange={(e) => patch({ description: e.currentTarget.value })} />
              <Toggle readOnly={readOnly} label={t('pfb.list.enabled')} description={t('pfb.list.enabledHelp')} checked={draft.enabled} error={errors.get('enabled')} onChange={(enabled) => patch({ enabled })} />
              <Toggle readOnly={readOnly} label={t('pfb.dns.group.policyOnly')} description={t('pfb.dns.group.policyOnly.help')} checked={Boolean(draft.policyOnly)} error={errors.get('policyOnly')} onChange={(on) => patch({ policyOnly: on || undefined })} />
              <Fieldset legend={t('pfb.list.entries')}>
                <Stack gap="sm">
                  <Text size="sm" c="dimmed">{t('pfb.dns.group.entriesHelp')}</Text>
                  {errors.get('entries') && <Text size="xs" className="error-text" role="alert">{errors.get('entries')}</Text>}
                  {draft.entries.map((entry, i) => {
                    const category = entry.kind === 'category';
                    const feed = category ? undefined : feedOf(entry.ref);
                    const item = category ? undefined : savedFeeds.find((f) => f.value.id === entry.ref);
                    const name = category ? categoryName(entry.ref) : feed ? feedTitle(catalog.data, feed) : t('pfb.list.unknownFeed');
                    const actions: PfbDNSAction[] = ['deny', 'permit', ...(takesNoAaaa(feed) || entry.action === 'noAaaa' ? ['noAaaa' as const] : [])];
                    return (
                      <EntryRow key={`${entry.kind}/${entry.ref}`} stackActionsOnPhone name={name} note={category ? t('pfb.dns.group.category') : feed?.kind === 'custom' ? t('pfb.feeds.kind.custom') : undefined} enabled={entry.enabled} readOnly={readOnly} error={errors.get(`entries/${i}`)}
                        onToggle={() => setEntry(i, { enabled: !entry.enabled })} onEdit={item && (() => setEditingFeed({ feed: item.value, saved: item }))}
                        onRemove={() => { setEntries((all) => all.filter((_, j) => j !== i)); setErrors((e) => dropRowErrors(e, i)); }}>
                        {readOnly ? <Text size="sm">{t(`pfb.dns.action.${entry.action}`)}</Text> : (
                          <NativeSelect size="xs" aria-label={t('pfb.dns.group.actionOf', { name })} data={actions.map((a) => ({ value: a, label: t(`pfb.dns.action.${a}`) }))} value={entry.action} error={errors.has(`entries/${i}`)}
                            onChange={(e) => setEntry(i, { action: e.currentTarget.value as PfbDNSAction })} />
                        )}
                      </EntryRow>
                    );
                  })}
                  {draft.entries.length === 0 && <Text size="sm" c="dimmed">{t('pfb.list.noFeeds')}</Text>}
                  {draft.entries.some((e) => e.action === 'noAaaa') && <Text size="sm" c="dimmed">{t('pfb.dns.action.noAaaa.help')}</Text>}
                  {!readOnly && (
                    <>
                      <FeedPicker family="dns" feeds={known} held={held} catalog={catalog} credentials={credentials} onPick={pick} />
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
                      <Group gap="xs">
                        <Button size="xs" variant="light" onClick={() => setEditingFeed({ feed: { family: 'dns', kind: 'download' } })}>{t('pfb.feed.add')}</Button>
                        <Button size="xs" variant="light" onClick={() => setEditingFeed({ feed: { family: 'dns', kind: 'custom' } })}>{t('pfb.feed.addCustom')}</Button>
                      </Group>
                      <Select label={t('pfb.dns.group.pickCategory')} description={t('pfb.dns.group.pickCategory.help')} onKeyDown={(e) => { if (e.key === 'Enter') e.preventDefault(); }} placeholder={t('common.search')} searchable value={null} nothingFoundMessage={t('pfb.dns.group.pickCategory.none')} maxDropdownHeight={320}
                        data={categories().filter((c) => !held(c.value))} onChange={(ref) => { if (ref) setEntries((all) => [...all, { kind: 'category', ref, enabled: true, action: 'deny' }]); }} />
                    </>
                  )}
                </Stack>
              </Fieldset>
              <div>
                {!readOnly && <Button variant="subtle" size="xs" px={0} aria-expanded={open} aria-controls="pfb-dns-group-more" leftSection={<AccordionChevron className="nav-chevron" data-open={open || undefined} aria-hidden />} onClick={() => setMore(!open)}>{t(open ? 'pfb.list.lessOptions' : 'pfb.list.moreOptions')}</Button>}
                <Collapse id="pfb-dns-group-more" expanded={open} transitionDuration={inMore ? 0 : undefined}>
                  <Stack gap="sm" mt="xs">
                    <NativeSelect label={t('pfb.dns.response')} w="fit-content" maw="100%" value={draft.response ?? ''} error={errors.get('response')} data={[{ value: '', label: t('pfb.dns.group.response.settings') }, ...responses.map((v) => ({ value: v, label: t(`pfb.dns.response.${v}`) }))]}
                      onChange={(e) => patch({ response: (e.currentTarget.value || undefined) as PfbResponse | undefined })} />
                    {/* A policy goes by its own TOP1M, whatever its groups say. */}
                    {!draft.policyOnly && <Toggle readOnly={readOnly} label={t('pfb.dns.top1m')} description={t(top1m ? 'pfb.dns.group.top1m.help' : 'pfb.dns.group.top1m.off')} checked={Boolean(draft.top1m)} error={errors.get('top1m')} onChange={(on) => patch({ top1m: on || undefined })} />}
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
      {editingFeed && (
        <PfbFeedEditor api={api} feed={editingFeed.feed} saved={editingFeed.saved} feeds={savedFeeds} lists={lists} fromList={{ id: saved?.value.id }} catalog={catalog} scripts={scripts} credentials={credentials} readOnly={readOnly}
          onClose={() => setEditingFeed(undefined)} onConflict={onConflict} onAdded={onAdded} onSessionLost={onSessionLost}
          onSaved={(feed, from) => { setSavedHere((all) => [...all.filter((f) => f.value.id !== feed.value.id), feed]); setEntries((all) => placeFeed(all, feed.value.id, from ?? '', dnsFeedEntry(feed.value.id))); setEditingFeed(undefined); onAdded(); }} />
      )}
    </Drawer>
  );
}
