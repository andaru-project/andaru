import { AccordionChevron, Alert, Button, Collapse, Drawer, Fieldset, Group, Input, List, MultiSelect, NativeSelect, Stack, Text, TextInput } from '@mantine/core';
import { useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { catalogFeed, feedTitle, followCatalog, freeName, letsThrough, type PfbCatalog } from '../pfbCatalog';
import {
  authenticates, checkFeed, familyName, feedDraftOf, feedEntry, feedErrors, feedPayload, hasCredentials, isSentHeader, isSentMirror, localFeeds, looksUp, newHeaderDraft, newMirrorDraft, pfbContents, pfbEvery, pfbFeedStates, pfbFormats, placeFeed, signsIn, weakTlsSettings,
  type PfbCredentials, type PfbEvery, type PfbFeed, type PfbFeedDraft, type PfbFeedState, type PfbContent, type PfbFormat, type PfbGroup, type PfbIPList, type PfbScript,
} from '../pfblockerng';
import { dnsFeedEntry, saveDnsFeed, type PfbDNSList } from '../pfblockerng/dnsApi';
import { LinesField } from '../pfblockerng/LinesField';
import { useFocusRefused } from '../pfbSettingsForm';
import type { SavedObject } from '../types';
import type { Resource } from '../useResource';
import { CredentialsModal, ScriptModal } from './PfbScriptsCredentials';
import { SlotFields, Toggle } from './PfbSettingsForm';
import { ReloadButton } from './ReloadButton';

const mono = { input: 'mono-input' };
// As many headers as the engine takes for a feed.
const maxHeaders = 16;
// And as many mirrors.
const maxMirrors = 16;
// Example values, typed as is in any language.
const examples = {
  script: 'ip_pre_example.star', rsync: 'rsync://example.com/list.txt', ipv4: 'https://example.com/list.txt', ipv6: 'https://example.com/list6.txt', dns: 'https://example.com/domains.txt', header: '{key}', field: '{field}',
  textIPv4: '192.0.2.1\n192.0.2.0/24\n192.0.2.1-192.0.2.9\nexample.com', textIPv6: '2001:db8::1\n2001:db8::/32\nexample.com',
  domains: 'ads.example.com\n.example.net\n||example.org^', regex: '^ads?[0-9]*\\.', tlds: 'zip\nco.uk', dnsScript: 'dnsbl_pre_example.star',
};

// contentNotes are what else there is to know of the lines of a Custom List of names, as pfBlockerNG's own page says it.
const contentNotes = (content: PfbContent) => (content === 'domains'
  ? [t('pfb.dns.feed.content.domains.adblock'), t('pfb.dns.feed.content.domains.regex'), t('pfb.dns.feed.content.domains.psl'), t('pfb.dns.feed.content.domains.tlds'), t('pfb.dns.feed.content.domains.wildcard'), t('pfb.dns.feed.content.domains.header')]
  : content === 'regex' ? [t('pfb.dns.feed.content.regex.lookaround'), t('pfb.dns.feed.content.regex.name'), t('pfb.dns.feed.content.regex.limits')] : []);

interface PfbFeedEditorProps {
  api: ApiClient;
  // The feed the form starts from: a new one, or, with saved, a saved one.
  feed: PfbFeed | { family: PfbFeed['family']; kind: PfbFeed['kind'] };
  saved?: SavedObject<PfbFeed>;
  feeds: Array<SavedObject<PfbFeed>>;
  // The groups of the feed's kind, and of others, which do not count.
  lists: Array<SavedObject<PfbGroup>>;
  // Opened from a list that is being edited, which takes the feed itself: the feed's other lists are only named.
  fromList?: { id?: string };
  // Without its data, a saved feed that may be one of it is fixed where it would follow it.
  catalog: Pick<Resource<PfbCatalog>, 'data' | 'error' | 'loading' | 'reload'>;
  scripts: Array<SavedObject<PfbScript>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  readOnly?: boolean;
  onClose(): void;
  onConflict(): void;
  // from is the ID of the feed of the catalog that feed is a version of, when it was made here.
  onSaved(feed: SavedObject<PfbFeed>, from?: string): void;
  // Scripts or credentials were added from the editor: the page reads them again.
  onAdded(): void;
  onSessionLost(): void;
}

export function PfbFeedEditor({ api, feed, saved, feeds, lists, fromList, catalog, scripts, credentials, readOnly = false, onClose, onConflict, onSaved, onAdded, onSessionLost }: PfbFeedEditorProps) {
  const known = 'id' in feed ? catalogFeed(catalog.data, feed.family, feed.id) : undefined;
  // Only the catalog can tell a feed of its own from another one, but for a Custom Source and a version of one's own.
  const unsure = Boolean(saved && saved.value.kind !== 'custom' && !saved.value.catalogFeed && !catalog.data);
  const start = () => ('id' in feed ? feedDraftOf(known ? followCatalog(feed, known, credentials) : feed, feed.family) : feedDraftOf(undefined, feed.family, feed.kind));
  const [draft, setDraft] = useState<PfbFeedDraft>(start);
  // The feed of the catalog that this one was made a version of here: lists chosen take the version in its place.
  const [from, setFrom] = useState('');
  // The catalog came, or has something else for the feed, after the editor opened: what follows it is taken anew, and the
  // other edits stay.
  const follows = unsure ? 'unsure' : JSON.stringify(known);
  const [followed, setFollowed] = useState(follows);
  if (follows !== followed && !from) {
    setFollowed(follows);
    const { source, mirrors, format, signIn, credential, userField, passwordField, headers, script } = start();
    setDraft((d) => ({ ...d, source, mirrors, format, signIn, credential, userField, passwordField, headers, script }));
  }
  // The lists as they were when the editor opened, with their versions of then, so that a save never overwrites what somebody
  // else has changed since.
  const [opened] = useState(lists);
  const familyLists = opened.filter((l) => l.value.family === draft.family);
  const holding = (id: string) => familyLists.filter((l) => l.value.entries?.some((e) => e.ref === id)).map((l) => l.value.id);
  const [had] = useState(() => holding(draft.id));
  const [chosen, setChosen] = useState(had);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const [more, setMore] = useState(Boolean(draft.downloadFrom || (draft.kind === 'custom' && draft.script)));
  // Scripts and credentials added here, before the page has read them again.
  const [addedScripts, setAddedScripts] = useState<Array<SavedObject<PfbScript>>>([]);
  const [addedCredentials, setAddedCredentials] = useState<Array<SavedObject<PfbCredentials>>>([]);
  const ownScripts = [...scripts, ...addedScripts.filter((s) => !scripts.some((x) => x.value.id === s.value.id))];
  const ownCredentials = [...credentials, ...addedCredentials.filter((c) => !credentials.some((x) => x.value.id === c.value.id))];
  const [adding, setAdding] = useState<'script' | 'credentials'>();
  const formRef = useRef<HTMLFormElement>(null);
  const [focusTick, setFocusTick] = useState(0);
  useFocusRefused(formRef, focusTick);

  const custom = draft.kind === 'custom';
  const dns = draft.family === 'dns';
  const locked = (Boolean(known) && !from) || unsure;
  const err = (key: string) => errors.get(key);
  const inMore = (found: Map<string, string>) => found.has('downloadFrom') || (custom && found.has('script'));
  const change = (values: Partial<PfbFeedDraft>) => {
    setDraft((d) => ({ ...d, ...values }));
    // A refusal of a script is not one of the script chosen in its place, and one of a header or a mirror is of its place among those sent.
    // That of a line may be gone with what was typed.
    if (values.text !== undefined) setErrors((e) => (e.has('text') ? new Map([...e].filter(([key]) => key !== 'text')) : e));
    if (values.script !== undefined) setErrors((e) => new Map([...e].filter(([key]) => key !== 'script')));
    if (values.headers && values.headers.filter(isSentHeader).length !== draft.headers.filter(isSentHeader).length) setErrors((e) => new Map([...e].filter(([key]) => !key.startsWith('headers'))));
    if (values.mirrors && values.mirrors.filter(isSentMirror).length !== draft.mirrors.filter(isSentMirror).length) setErrors((e) => new Map([...e].filter(([key]) => !key.startsWith('mirrors'))));
  };
  const refuse = (found: Map<string, string>) => {
    setErrors(found);
    if (inMore(found)) setMore(true);
    setFocusTick((n) => n + 1);
  };
  const listNames = (ids: string[]) => familyLists.filter((l) => ids.includes(l.value.id) && l.value.id !== fromList?.id).map((l) => l.value.name);
  const others = listNames(holding(draft.id));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const found = checkFeed(draft);
    if (found.size > 0) {
      refuse(found);
      setFailure('');
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    const written = feedPayload(draft);
    // In another group it does what it does in the first one that has it.
    const acts = (dns ? familyLists as Array<SavedObject<PfbDNSList>> : []).flatMap((l) => l.value.entries ?? []).find((e) => e.ref === draft.id || e.ref === from)?.action;
    const changed = fromList ? [] : familyLists.flatMap((l) => {
      const entries = l.value.entries ?? [];
      // A version made here is in no list yet, and leaves those not chosen to the feed it is made of.
      if (chosen.includes(l.value.id) === (!from && had.includes(l.value.id))) return [];
      return [{ ...l, value: { ...l.value, entries: chosen.includes(l.value.id) ? placeFeed(entries, draft.id, from, dns ? dnsFeedEntry(draft.id, acts ?? (letsThrough(catalog.data, written) ? 'permit' : 'deny')) : feedEntry(draft.id)) : entries.filter((e) => e.ref !== draft.id) } }];
    });
    try {
      const before = from ? undefined : saved;
      const result = dns ? await saveDnsFeed(api, written, before, changed as Array<SavedObject<PfbDNSList>>) : await api.savePfbFeed(written, before, changed as Array<SavedObject<PfbIPList>>);
      const version = result.items?.find((i) => i.collection === (dns ? 'pfblockerng.dnsFeeds' : 'pfblockerng.ipFeeds') && i.id === written.id)?.version;
      onSaved({ value: written, version: version ?? result.savedVersion }, from || undefined);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (error instanceof ApiError && (error.status === 412 || error.status === 404)) onConflict();
      // A locked feed shows no headers and no field names, and its format only while its kind is not known.
      const fields = feedErrors(error, (field) => !locked || !(/^(headers|userField|passwordField)/.test(field) || (field === 'format' && !unsure)));
      refuse(fields);
      setFailure(saveFailure(error, fields, t(error instanceof ApiError && (error.collection === 'pfblockerng.ipLists' || error.collection === 'pfblockerng.dnsLists') ? 'pfb.list.what' : 'pfb.feed.what')));
    } finally {
      setBusy(false);
    }
  }

  const ownVersion = () => {
    setFrom(draft.id);
    change({ id: crypto.randomUUID(), catalogFeed: draft.id, name: freeName(draft.name, draft.family, feeds.map((f) => f.value)) });
  };
  const origin = draft.catalogFeed && (catalogFeed(catalog.data, draft.family, draft.catalogFeed)?.name ?? feeds.find((f) => f.value.id === draft.catalogFeed)?.value.name);
  const lookedUp = looksUp(draft);
  // On hold, a feed's schedule downloads nothing.
  const updates = (custom ? lookedUp : draft.state !== 'hold') || Boolean(err('update') || err('update/at'));
  const title = saved && !from ? t(readOnly ? 'pfb.list.view' : 'common.editNamed', { name: feedTitle(catalog.data, saved.value) }) : t(custom ? 'pfb.feed.addCustomFamily' : 'pfb.feed.addFamily', { family: familyName[draft.family] });

  return (
    <Drawer className="pfb-editor" opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy && !adding} position="right" size="lg" title={title} lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('pfb.feed.notSaved')}>{failure}</Alert>}
          {unsure && (
            <Alert role="status" color="orange" title={t('pfb.feed.unsure.title')}>
              <Stack gap="xs" align="flex-start">
                {t('pfb.feed.unsure.text')}
                {catalog.error}
                {catalog.error && <ReloadButton resource={catalog}>{t('pfb.countries.retry')}</ReloadButton>}
              </Stack>
            </Alert>
          )}
          {locked && !unsure && (
            <Alert role="status" color="blue" title={t('pfb.feed.catalog.title')}>
              <Stack gap="xs" align="flex-start">
                {t('pfb.feed.catalog.text')}
                {!readOnly && <Button size="xs" variant="default" disabled={busy} onClick={ownVersion}>{t('pfb.feed.ownVersion')}</Button>}
              </Stack>
            </Alert>
          )}
          {draft.catalogFeed && <Text size="sm" c="dimmed">{t('pfb.feed.version', { name: origin || draft.catalogFeed })}</Text>}
          <Fieldset variant="unstyled" disabled={busy || readOnly} className={readOnly ? 'pfb-read-only' : undefined}>
            <Stack>
              <TextInput data-autofocus label={t('common.name')} description={t(dns ? 'pfb.dns.feed.nameHelp' : 'pfb.feed.nameHelp')} required classNames={mono} maxLength={dns ? 117 : 128} value={draft.name} error={err('name')}
                onChange={(e) => change({ name: e.currentTarget.value })} />
              <TextInput label={t('common.description')} maxLength={4096} value={draft.description} error={err('description')} onChange={(e) => change({ description: e.currentTarget.value })} />
              {custom && dns && (
                <NativeSelect label={t('pfb.dns.feed.content')} data={pfbContents.map((c) => ({ value: c, label: t(`pfb.dns.feed.content.${c}`) }))} value={draft.content} error={err('content')} w="fit-content"
                  onChange={(e) => change({ content: e.currentTarget.value as PfbContent })} />
              )}
              {custom ? (
                <>
                  <LinesField api={api} label={t('pfb.feed.text')} description={dns ? t(`pfb.dns.feed.content.${draft.content}.help`) : t('pfb.feed.textHelp', { family: familyName[draft.family] })} readOnly={readOnly}
                    example={dns ? examples[draft.content] : draft.family === 'ipv4' ? examples.textIPv4 : examples.textIPv6} value={draft.text} error={err('text')} onChange={(text) => change({ text })}
                    feed={{ id: draft.id, family: draft.family, ...(dns ? { content: draft.content } : {}) }} lists={fromList ? holding(draft.id) : chosen} disabled={busy} />
                  {dns && contentNotes(draft.content).length > 0 && (
                    <Text component="details" size="sm" c="dimmed">
                      <summary>{t('pfb.dns.feed.content.more')}</summary>
                      <List size="sm" mt={4} spacing={2}>{contentNotes(draft.content).map((note) => <List.Item key={note}>{note}</List.Item>)}</List>
                    </Text>
                  )}
                </>
              ) : (
                <SourceFields readOnly={readOnly} locked={locked} unsure={unsure} feed={draft} errors={errors} credentials={ownCredentials} onChange={change} onNewCredentials={() => setAdding('credentials')} />
              )}

              {!custom && <ScriptFields readOnly={readOnly || locked} feed={draft} error={err('script')} scripts={ownScripts} onChange={change} onNew={() => setAdding('script')} />}

              {fromList ? others.length > 0 && <Text size="sm" className="warning-text">{t('pfb.feed.alsoIn', { lists: others.join(', ') })}</Text> : (
                <MultiSelect label={t('pfb.feed.lists')} description={familyLists.length === 0 ? t('pfb.feed.listsNone', { family: familyName[draft.family] }) : t(from && holding(from).length > 0 ? 'pfb.feed.listsVersion' : 'pfb.feed.listsHelp')} searchable readOnly={readOnly} error={err('lists')}
                  data={familyLists.map((l) => ({ value: l.value.id, label: l.value.enabled ? l.value.name : t('pfb.feed.listOff', { list: l.value.name }) }))} value={chosen} onChange={setChosen} />
              )}

              {updates && (
                <Fieldset legend={t(custom ? 'pfb.feed.lookups' : 'pfb.feed.when')}>
                  <Stack gap="sm">
                    <NativeSelect label={t('pfb.feed.every')} data={pfbEvery.filter((e) => !custom || e !== 'never').map((e) => ({ value: e, label: t(`pfb.every.${e}`) }))} value={draft.every}
                      description={custom ? t('pfb.feed.lookupsHelp') : draft.every === 'never' ? t('pfb.feed.never') : undefined} inputWrapperOrder={below}
                      error={err('update')} onChange={(e) => change({ every: e.currentTarget.value as PfbEvery })} w="fit-content" />
                    {draft.every !== 'never' && (
                      <>
                        <Toggle readOnly={readOnly} label={t('pfb.feed.ownTime')} description={t('pfb.feed.ownTimeHelp', { place: t('page.pfblockerng.general') })} checked={draft.ownTime} onChange={(ownTime) => change({ ownTime })} />
                        {draft.ownTime && <SlotFields slot={draft.at} weekday={draft.every === 'weekly'} hour={draft.every !== '1h'} onChange={(at) => change({ at })} />}
                        {err('update/at') && <Text size="xs" className="error-text" role="alert">{err('update/at')}</Text>}
                      </>
                    )}
                  </Stack>
                </Fieldset>
              )}

              <div>
                {!readOnly && <Button variant="subtle" size="xs" px={0} aria-expanded={more} aria-controls="pfb-feed-more" leftSection={<AccordionChevron className="nav-chevron" data-open={more || undefined} aria-hidden />} onClick={() => setMore(!more)}>{t(more ? 'pfb.list.lessOptions' : 'pfb.list.moreOptions')}</Button>}
                <Collapse id="pfb-feed-more" expanded={readOnly || more} transitionDuration={inMore(errors) ? 0 : undefined}>
                  <Stack gap="sm" mt="xs">
                    {custom ? <ScriptFields readOnly={readOnly} feed={draft} error={err('script')} scripts={ownScripts} onChange={change} onNew={() => setAdding('script')} /> : (
                      <TextInput label={t('pfb.feed.downloadFrom')} description={t('pfb.feed.downloadFromHelp')} classNames={mono} maxLength={64} value={draft.downloadFrom} error={err('downloadFrom')}
                        onChange={(e) => change({ downloadFrom: e.currentTarget.value })} />
                    )}
                  </Stack>
                </Collapse>
              </div>
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            {readOnly ? <Button variant="default" onClick={onClose}>{t('common.close')}</Button> : (
              <>
                <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
                <Button type="submit" loading={busy}>{t('pfb.feed.save')}</Button>
              </>
            )}
          </Group>
        </Stack>
      </form>
      {adding === 'script' && (
        <ScriptModal api={api} index={ownScripts.length} onClose={() => setAdding(undefined)} onConflict={onConflict} onSessionLost={onSessionLost}
          kind={dns ? 'dnsbl' : 'ip'} onSaved={(s) => { setAddedScripts((all) => [...all, s]); change({ script: s.value.id, shipped: false }); setAdding(undefined); onAdded(); }} />
      )}
      {adding === 'credentials' && (
        <CredentialsModal api={api} index={ownCredentials.length} onClose={() => setAdding(undefined)} onConflict={onConflict} onSessionLost={onSessionLost}
          onSaved={(c) => { setAddedCredentials((all) => [...all, c]); change({ signIn: true, credential: c.value.id, ...keptFields(draft, c.value) }); setAdding(undefined); onAdded(); }} />
      )}
    </Drawer>
  );
}

// keptFields are the field names of feed that credentials c have, as a catalog's feed names them; the others are cleared.
const keptFields = (feed: Pick<PfbFeedDraft, 'userField' | 'passwordField'>, c: PfbCredentials | undefined) => ({
  userField: c && Object.hasOwn(c.secrets ?? {}, feed.userField) ? feed.userField : '',
  passwordField: c && Object.hasOwn(c.secrets ?? {}, feed.passwordField) ? feed.passwordField : '',
});

// below has a help text after its input, as it is about what is chosen there.
const below = ['label', 'input', 'description', 'error'] as Array<'label' | 'input' | 'description' | 'error'>;

// beside has a button stay next to an input, whatever stands below that one.
const beside = (button: ReactNode) => (input: ReactNode) => <Group gap="xs" wrap="wrap"><div className="grow">{input}</div>{button}</Group>;

// SourceFields are where a feed is downloaded from, and how. What the catalog says of a feed of it (locked) is only shown.
function SourceFields({ readOnly, locked, unsure, feed, errors, credentials, onChange, onNewCredentials }: {
  readOnly: boolean; locked: boolean; unsure: boolean; feed: PfbFeedDraft; errors: Map<string, string>; credentials: Array<SavedObject<PfbCredentials>>; onChange(change: Partial<PfbFeedDraft>): void; onNewCredentials(): void;
}) {
  const err = (k: string) => errors.get(k);
  // The field names the feed came with: credentials chosen after others that lacked them take them again.
  const [named] = useState(() => ({ userField: feed.userField, passwordField: feed.passwordField }));
  const chosen = credentials.find((c) => c.value.id === feed.credential)?.value;
  const fieldOptions = [{ value: '', label: t('pfb.feed.field.none') }, ...Object.keys(chosen?.secrets ?? {}).sort().map((f) => ({ value: f, label: f }))];
  const http = /^https?:\/\//i.test(feed.source.trim());
  const about = feed.family === 'dns' && feed.format !== 'rsync' ? t('pfb.dns.feed.source', { folder: localFeeds }) : t(`pfb.feed.source.${feed.format}`, { folder: localFeeds });
  const local = feed.source.trim().toLowerCase().startsWith('file://');
  const state = (
    <NativeSelect label={t('pfb.feed.state')} data={pfbFeedStates.map((s) => ({ value: s, label: t(`pfb.feedState.${s}`) }))} value={feed.state} error={err('state')} w="fit-content"
      description={feed.state === 'enabled' ? undefined : t(`pfb.feedState.${feed.state}.help`)} inputWrapperOrder={below} onChange={(e) => onChange({ state: e.currentTarget.value as PfbFeedState })} />
  );
  // Over HTTPS, the secrets of credentials go only to a server with a valid certificate and TLS 1.2.
  const signed = hasCredentials(feed);
  const weak = weakTlsSettings.map((k) => (
    <Toggle key={k} readOnly={readOnly} label={t(`pfb.feed.${k}`)} disabled={signed} checked={feed[k] && !signed} error={err(k)} onChange={(on) => onChange({ [k]: on })}
      description={signed ? t(`pfb.feed.${k}.credentials`) : <>{t(`pfb.feed.${k}.help`)} <span className={feed[k] ? 'warning-text' : undefined}>{t(`pfb.feed.${k}.warning`)}</span></>} />
  ));
  if (locked) {
    return (
      <>
        {unsure && <TextInput variant="filled" label={t('pfb.feed.format')} readOnly value={t(`pfb.format.${feed.format}`)} error={err('format')} />}
        <TextInput variant="filled" label={t('pfb.feed.source')} classNames={mono} readOnly value={feed.source} error={err('source')} />
        <MirrorFields readOnly feed={feed} errors={errors} onChange={onChange} />
        {(feed.credential || err('credential')) && <TextInput variant="filled" label={t('pfb.feed.credential')} readOnly value={chosen?.name ?? ''} error={err('credential')} />}
        {state}
        {weak}
      </>
    );
  }
  return (
    <>
      <NativeSelect label={t('pfb.feed.format')} description={feed.family === 'dns' ? t(`pfb.dns.format.${feed.format === 'rsync' ? 'rsync' : 'auto'}.help`) : t(`pfb.format.${feed.format}.help`)} data={pfbFormats.filter((f) => feed.family !== 'dns' || f !== 'regex').map((f) => ({ value: f, label: t(`pfb.format.${f}`) }))}
        value={feed.format} error={err('format')} w="fit-content" onChange={(e) => onChange({ format: e.currentTarget.value as PfbFormat })} />
      <TextInput label={t('pfb.feed.source')} description={local ? <>{about} {t('pfb.feed.local')}</> : about} required classNames={mono} maxLength={2048}
        placeholder={feed.format === 'rsync' ? examples.rsync : examples[feed.family]} value={feed.source} error={err('source')} onChange={(e) => onChange({ source: e.currentTarget.value })} />
      <MirrorFields readOnly={readOnly} feed={feed} errors={errors} onChange={onChange} />
      {state}
      {signsIn(feed) && (
        <>
          <Toggle readOnly={readOnly} label={t('pfb.feed.signIn')} description={t('pfb.feed.signInHelp')} checked={feed.signIn} onChange={(signIn) => onChange({ signIn })} />
          {feed.signIn && (
            <Stack gap="xs" pl={{ base: 0, xs: 'xl' }}>
              <NativeSelect label={t('pfb.feed.credential')} description={feed.credential ? t('pfb.feed.placeholders', { example: examples.field }) : undefined} error={err('credential')}
                inputContainer={readOnly ? undefined : beside(<Button size="xs" variant="default" onClick={onNewCredentials}>{t('pfb.credentials.add')}</Button>)}
                data={[{ value: '', label: t('pfb.feed.credential.choose') }, ...credentials.map((c) => ({ value: c.value.id, label: c.value.name }))]}
                value={feed.credential} onChange={(e) => onChange({ credential: e.currentTarget.value, ...keptFields({ userField: feed.userField || named.userField, passwordField: feed.passwordField || named.passwordField }, credentials.find((c) => c.value.id === e.currentTarget.value)?.value) })} />
              {feed.credential && (
                <>
                  <Group gap="xs" align="flex-start" wrap="wrap">
                    <NativeSelect label={t('pfb.feed.userField')} data={fieldOptions} value={feed.userField} error={err('userField')} onChange={(e) => onChange({ userField: e.currentTarget.value })} />
                    <NativeSelect label={t('pfb.feed.passwordField')} data={fieldOptions} value={feed.passwordField} error={err('passwordField')} onChange={(e) => onChange({ passwordField: e.currentTarget.value })} />
                  </Group>
                  {(http || feed.headers.length > 0) && (
                    <Stack gap={4}>
                      <Group justify="space-between">
                        <Input.Label>{t('pfb.feed.headers')}</Input.Label>
                        {!readOnly && (feed.headers.length < maxHeaders ? <Button size="compact-xs" variant="light" onClick={() => onChange({ headers: [...feed.headers, newHeaderDraft()] })}>{t('pfb.feed.addHeader')}</Button>
                          : <Text size="xs" c="dimmed">{t('pfb.feed.headersFull', { count: maxHeaders })}</Text>)}
                      </Group>
                      {feed.headers.map((h, i) => {
                        const sent = feed.headers.slice(0, i).filter(isSentHeader).length;
                        const at = (part: 'name' | 'value') => (isSentHeader(h) ? err(`headers/${sent}/${part}`) : undefined);
                        return (
                          <Group key={h.key} align="flex-start" gap="xs" wrap="wrap">
                            <TextInput className="grow" classNames={mono} aria-label={t('pfb.feed.headerName', { number: i + 1 })} placeholder={t('pfb.feed.headerNamePlaceholder')} value={h.name}
                              error={at('name')} aria-invalid={at('name') ? true : undefined}
                              onChange={(e) => { const name = e.currentTarget.value; onChange({ headers: feed.headers.map((x, j) => (j === i ? { ...x, name } : x)) }); }} />
                            <TextInput className="grow" classNames={mono} aria-label={t('pfb.feed.headerValue', { number: i + 1 })} placeholder={t('pfb.feed.headerValuePlaceholder', { example: examples.header })} value={h.value}
                              error={at('value')} aria-invalid={at('value') ? true : undefined}
                              onChange={(e) => { const value = e.currentTarget.value; onChange({ headers: feed.headers.map((x, j) => (j === i ? { ...x, value } : x)) }); }} />
                            {!readOnly && <Button size="compact-xs" variant="subtle" color="red" mt={6} aria-label={t('pfb.feed.removeHeader', { number: i + 1 })}
                              onClick={() => onChange({ headers: feed.headers.filter((_, j) => j !== i) })}>{t('common.remove')}</Button>}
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
      {weak}
    </>
  );
}

// MirrorFields are the addresses tried when that of the feed fails.
function MirrorFields({ readOnly, feed, errors, onChange }: { readOnly: boolean; feed: PfbFeedDraft; errors: Map<string, string>; onChange(change: Partial<PfbFeedDraft>): void }) {
  const { mirrors } = feed;
  if (authenticates(feed)) return mirrors.some(isSentMirror) && !readOnly ? <Text size="sm" className="warning-text">{t('pfb.feed.mirrorsSignIn')}</Text> : null;
  if (readOnly && mirrors.length === 0) return null;
  return (
    <Stack gap={4} role="group" aria-labelledby="pfb-feed-mirrors" aria-describedby="pfb-feed-mirrors-help">
      <Group justify="space-between">
        <Input.Label component="div" id="pfb-feed-mirrors">{t('pfb.feed.mirrors')}</Input.Label>
        {!readOnly && (mirrors.length < maxMirrors ? <Button size="compact-xs" variant="light" onClick={() => onChange({ mirrors: [...mirrors, newMirrorDraft()] })}>{t('pfb.feed.addMirror')}</Button>
          : <Text size="xs" c="dimmed">{t('pfb.feed.mirrorsFull', { count: maxMirrors })}</Text>)}
      </Group>
      <Input.Description id="pfb-feed-mirrors-help">{t('pfb.feed.mirrorsHelp')}</Input.Description>
      {mirrors.map((m, i) => {
        const refused = isSentMirror(m) ? errors.get(`mirrors/${mirrors.slice(0, i).filter(isSentMirror).length}`) : undefined;
        return (
          <Group key={m.key} align="flex-start" gap="xs" wrap="nowrap">
            <TextInput className="grow" variant={readOnly ? 'filled' : undefined} readOnly={readOnly} classNames={mono} maxLength={2048} aria-label={t('pfb.feed.mirror', { number: i + 1 })} value={m.url} error={refused} aria-invalid={refused ? true : undefined}
              onChange={(e) => { const url = e.currentTarget.value; onChange({ mirrors: mirrors.map((x, j) => (j === i ? { ...x, url } : x)) }); }} />
            {!readOnly && <Button size="compact-xs" variant="subtle" color="red" mt={6} aria-label={t('pfb.feed.removeMirror', { number: i + 1 })}
              onClick={() => onChange({ mirrors: mirrors.filter((_, j) => j !== i) })}>{t('common.remove')}</Button>}
          </Group>
        );
      })}
      {errors.get('mirrors') && <Text size="xs" className="error-text" role="alert">{errors.get('mirrors')}</Text>}
    </Stack>
  );
}

function ScriptFields({ readOnly, feed, error, scripts, onChange, onNew }: {
  readOnly: boolean; feed: PfbFeedDraft; error?: string; scripts: Array<SavedObject<PfbScript>>; onChange(change: Partial<PfbFeedDraft>): void; onNew(): void;
}) {
  if (readOnly) {
    return feed.script || error ? <TextInput variant="filled" label={t('pfb.feed.script')} classNames={mono} readOnly value={scripts.find((s) => s.value.id === feed.script)?.value.name ?? feed.script} error={error} /> : null;
  }
  // A feed takes the scripts for its kind: their names start with it, as Core asks.
  const dns = feed.family === 'dns';
  const fitting = scripts.filter((s) => s.value.id === feed.script || s.value.name.toLowerCase().startsWith(dns ? 'dnsbl_' : 'ip_'));
  // A script that is none of the administrator's own is one that pfBlockerNG ships.
  const shipped = feed.shipped || (feed.script !== '' && !scripts.some((s) => s.value.id === feed.script));
  return (
    <>
      <NativeSelect label={t('pfb.feed.script')} description={t(feed.kind === 'custom' ? 'pfb.feed.scriptCustomHelp' : 'pfb.feed.scriptHelp')} error={shipped ? undefined : error}
        inputContainer={beside(<Button size="xs" variant="default" onClick={onNew}>{t('pfb.script.add')}</Button>)}
        data={[{ value: '', label: t('pfb.feed.script.none') }, ...fitting.map((s) => ({ value: s.value.id, label: s.value.name })), { value: 'shipped', label: t('pfb.feed.script.shipped') }]}
        value={shipped ? 'shipped' : feed.script}
        onChange={(e) => { const v = e.currentTarget.value; onChange(v === 'shipped' ? { script: '', shipped: true } : { script: v, shipped: false }); }} />
      {shipped && (
        <TextInput label={t('pfb.feed.script.file')} description={t('pfb.feed.script.fileHelp', { example: dns ? 'dnsbl_pre_pfB_PhishTank.star' : 'ip_pre_pfB_AWS_EU.star' })} required classNames={mono} placeholder={dns ? examples.dnsScript : examples.script}
          value={feed.script} error={error} onChange={(e) => onChange({ script: e.currentTarget.value.trim(), shipped: true })} />
      )}
    </>
  );
}
