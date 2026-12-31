import { AccordionChevron, Alert, Anchor, Badge, Button, Checkbox, Collapse, Group, Menu, NativeSelect, Paper, ScrollArea, Stack, Table, Tabs, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useState } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { ApiError, saveFailure, type ApiClient } from '../api';
import { engineText, locale, t } from '../i18n';
import {
  catalogVariant, feedOfCatalog, groupDraft, heldBack, storedCredentials, type PfbCatalog, type PfbCatalogCredentials, type PfbCatalogGroup, type PfbCatalogInfo, type PfbCatalogVariant,
} from '../pfbCatalog';
import { familyName, feedAnchor, feedCheck, hasCountryAccess, holdsNames, pfbDefaultSettings, pfbEvery, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbFeed, type PfbIPList, type PfbListDraft, type PfbScript, type PfbStatus, weakTls, weakTlsSettings } from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { OrderedList, SavedObject, Session, Snapshot } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { PfbFeedEditor } from './PfbFeedEditor';
import { PfbListEditor } from './PfbListEditor';
import { CredentialsModal, CredentialsSection, DeleteModal } from './PfbScriptsCredentials';
import { SaveAlert } from './SaveAlert';

interface PfbFeedsScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = PfbFamily | 'credentials';
const tabs: Tab[] = ['ipv4', 'ipv6', 'credentials'];

interface FeedsData {
  lists: OrderedList<PfbIPList>;
  feeds: Array<SavedObject<PfbFeed>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  scripts: Array<SavedObject<PfbScript>>;
  snapshot: Snapshot;
}

// The editor open on a list, a saved one or a new one made of the catalog's feeds, unsaved, with what the person is told of
// it; or on a feed, a saved one, a new one, or one of the catalog that is not saved yet.
type Editing = { list: { saved?: SavedObject<PfbIPList>; family: PfbFamily; initial?: { draft: PfbListDraft; added: PfbFeed[]; notice: string[] } } }
  | { feed: PfbFeed | { family: PfbFamily; kind: PfbFeed['kind'] }; saved?: SavedObject<PfbFeed> };

// external are the attributes of a link out of the page; a mail address opens the mail program, not a tab.
const external = (href: string) => (href.startsWith('mailto:') ? { href } : { href, target: '_blank', rel: 'noopener noreferrer' });
const names = (all: string[]) => new Intl.ListFormat(locale).format(all);

// matcher finds texts that have every word of the filter.
function matcher(filter: string) {
  const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
  return (...texts: string[]) => {
    const text = texts.join(' ').toLowerCase();
    return words.every((w) => text.includes(w));
  };
}

export function PfbFeedsScreen({ api, session, onSaved, onSessionLost }: PfbFeedsScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  const statusRead = session.capabilities.includes('status.read');
  // pfBlockerNG › IP links to the credentials as ?tab=credentials, and a failure to its feed as feedPath has it.
  const [search] = useSearchParams();
  const { hash } = useLocation();
  // The tab chosen here counts until the address names another place.
  const [chosen, setTab] = useState<Tab>();
  const [seenHash, setSeenHash] = useState(hash);
  if (seenHash !== hash) {
    setSeenHash(hash);
    setTab(undefined);
  }
  const [editing, setEditing] = useState<Editing>();
  const [providing, setProviding] = useState<string>();
  const resource = useResource(useCallback(async () => {
    const [lists, feeds, scripts, credentials, snapshot] = await Promise.all([api.pfbLists(), api.pfbFeeds(), api.pfbScripts(), api.pfbCredentials(), api.config()]);
    return { lists, feeds: feeds.items, scripts: scripts.items, credentials: credentials.items, snapshot } satisfies FeedsData;
  }, [api]), onSessionLost);
  const linked = resource.data?.feeds.find((f) => `#${feedAnchor(f.value.id)}` === hash);
  const tab = chosen ?? (search.get('tab') === 'credentials' ? 'credentials' : linked?.value.family ?? (search.get('family') === 'ipv6' ? 'ipv6' : 'ipv4'));
  // The catalog is read on its own: without it, the lists and the credentials are all there.
  const catalog = useResource(useCallback(() => api.pfbCatalog(), [api]), onSessionLost);
  const status = useResource(useCallback(() => (statusRead ? api.pfbStatus() : Promise.resolve(undefined)), [api, statusRead]), onSessionLost);
  const saved = async () => { onSaved(); await resource.reload(); };
  const statusFailed = statusRead && status.error && <Alert color="orange" role="alert" title={t('pfb.feeds.statusUnavailable')} mb="sm">{status.error}</Alert>;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('pfb.feeds.title')}</Title>
          <Text c="dimmed">{t(canWrite ? 'pfb.feeds.intro' : 'pfb.feeds.introView')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading || catalog.loading || status.loading} onClick={() => { void resource.reload(); void catalog.reload(); void status.reload(); }}>{t('common.refresh')}</Button>
      </Group>
      <Tabs value={tab} onChange={(value) => setTab(tabs.includes(value as Tab) ? value as Tab : 'ipv4')} keepMounted={false}>
        <Tabs.List>
          {(['ipv4', 'ipv6'] as const).map((family) => <Tabs.Tab key={family} value={family}>{familyName[family]}</Tabs.Tab>)}
          <Tabs.Tab value="credentials">{t('pfb.feeds.tab.credentials')}</Tabs.Tab>
        </Tabs.List>
        {(['ipv4', 'ipv6'] as const).map((family) => (
          <Tabs.Panel key={family} value={family} pt="md">
            {statusFailed}
            <Loaded resource={resource} what={t('pfb.feeds.yoursWhat')}>
              {(data) => (
                <Stack gap="lg">
                  <SavedFeeds api={api} catalog={catalog.data} family={family} data={data} status={status.data} failuresKnown={!status.error && status.data?.core === true} canWrite={canWrite} onEdit={setEditing} onChanged={() => void saved()} onSessionLost={onSessionLost} />
                  <Stack component="section" aria-labelledby={`pfb-known-${family}`}>
                    <Title order={3} size="h4" id={`pfb-known-${family}`}>{t('pfb.feeds.known')}</Title>
                    <Loaded resource={catalog} what={t('pfb.feeds.what')}>
                      {(c) => (
                        <Groups catalog={c} family={family} data={data} canWrite={canWrite}
                          onEdit={setEditing} onProvide={setProviding} onCredentials={() => setTab('credentials')} />
                      )}
                    </Loaded>
                  </Stack>
                </Stack>
              )}
            </Loaded>
          </Tabs.Panel>
        ))}
        <Tabs.Panel value="credentials" pt="md">
          <Loaded resource={resource} what={t('pfb.credentials.what')}>
            {(data) => (
              <Stack gap="lg">
                {catalog.error && <Alert color="orange" role="alert" title={t('pfb.feeds.catalogMissing')}>{catalog.error}</Alert>}
                {catalog.data && <Providers catalog={catalog.data} credentials={data.credentials} canWrite={canWrite} onProvide={setProviding} />}
                <Paper withBorder p="md">
                  <CredentialsSection api={api} items={data.credentials} feeds={data.feeds} canWrite={canWrite} onChanged={() => void saved()} onSessionLost={onSessionLost} />
                </Paper>
              </Stack>
            )}
          </Loaded>
        </Tabs.Panel>
      </Tabs>
      {editing && 'list' in editing && resource.data && (
        <PfbListEditor key={editing.list.saved?.value.id ?? 'new'} api={api} saved={editing.list.saved} family={editing.list.family} initial={editing.list.initial}
          index={editing.list.saved ? resource.data.lists.items.findIndex((i) => i.value.id === editing.list.saved?.value.id) : resource.data.lists.items.length}
          snapshot={resource.data.snapshot} lists={resource.data.lists.items} feeds={resource.data.feeds} scripts={resource.data.scripts} credentials={resource.data.credentials}
          place={resource.data.snapshot.value.pfblockerng?.ipSettings?.place ?? pfbDefaultSettings.place} countryAccess={hasCountryAccess(resource.data.snapshot.value.pfblockerng?.ipSettings)} readOnly={!canWrite}
          onClose={() => setEditing(undefined)} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} onAdded={() => void saved()}
          onSaved={() => { setEditing(undefined); void saved(); }} />
      )}
      {editing && 'feed' in editing && resource.data && (
        <PfbFeedEditor api={api} feed={editing.feed} saved={editing.saved} feeds={resource.data.feeds} lists={resource.data.lists.items} catalog={catalog} scripts={resource.data.scripts} credentials={resource.data.credentials} readOnly={!canWrite}
          onClose={() => setEditing(undefined)} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} onAdded={() => void saved()}
          onSaved={() => { setEditing(undefined); void saved(); }} />
      )}
      {providing && catalog.data?.credentials[providing] && resource.data && (
        <CredentialsModal api={api} index={resource.data.credentials.length} preset={preset(providing, catalog.data.credentials[providing])}
          onClose={() => setProviding(undefined)} onConflict={() => void resource.reload()} onSessionLost={onSessionLost}
          onSaved={() => { setProviding(undefined); void saved(); }} />
      )}
    </Stack>
  );
}

// preset is a provider's credentials as the catalog has them, named as pfSense stores them, so its feeds find them.
function preset(id: string, set: PfbCatalogCredentials) {
  return { name: id, description: set.label, fields: set.fields.map((f) => ({ field: f.id, label: f.label })) };
}

function everyLabel(every: string | undefined) {
  return every && pfbEvery.includes(every as PfbEvery) ? t(`pfb.every.${every as PfbEvery}`) : '';
}

// Info is what the catalog tells of a group or a feed, a line each. A warning is marked by more than its color.
function Info({ info }: { info?: PfbCatalogInfo[] }) {
  return info?.map((i, n) => (i.warning
    ? <Text key={n} size="xs" className="warning-text"><Badge component="span" size="xs" variant="outline" color="var(--andaru-warning-text)">{t('pfb.feeds.warning')}</Badge> {i.text}</Text>
    : <Text key={n} size="xs" c="dimmed">{i.text}</Text>));
}

// inLists are the lists that have a feed.
const inLists = (lists: Array<SavedObject<PfbIPList>>, id: string) => lists.filter((l) => l.value.entries?.some((e) => e.ref === id));

// ListLinks names the lists that have a feed, each of which it opens.
function ListLinks({ id, lists, canWrite, onEdit }: { id: string; lists: Array<SavedObject<PfbIPList>>; canWrite: boolean; onEdit(e: Editing): void }) {
  return inLists(lists, id).map((l) => {
    const on = l.value.entries?.some((e) => e.ref === id && e.enabled);
    return (
      <Group key={l.value.id} gap={4} wrap="wrap">
        <Button size="compact-xs" variant="light" color={l.value.enabled && on ? 'blue' : 'gray'} ff="monospace" onClick={() => onEdit({ list: { saved: l, family: l.value.family } })}
          aria-label={t(canWrite ? 'pfb.feeds.openList' : 'pfb.feeds.viewList', { name: l.value.name })}>{l.value.name}</Button>
        {!l.value.enabled ? <Text size="xs" c="dimmed">{t('pfb.feeds.listOff')}</Text> : !on && <Text size="xs" c="dimmed">{t('pfb.feeds.feedOff')}</Text>}
      </Group>
    );
  });
}

// SavedFeeds are the feeds that are there, whatever they are made of.
function SavedFeeds({ api, catalog, family, data, status, failuresKnown, canWrite, onEdit, onChanged, onSessionLost }: {
  api: ApiClient; catalog?: PfbCatalog; family: PfbFamily; data: FeedsData; status?: PfbStatus; failuresKnown: boolean; canWrite: boolean; onEdit(e: Editing): void; onChanged(): void; onSessionLost(): void;
}) {
  const timeZone = useTimeZone();
  const [deleting, setDeleting] = useState<SavedObject<PfbFeed>>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  const [failedOnly, setFailedOnly] = useState(false);
  const navigate = useNavigate();
  const { hash } = useLocation();
  const place = hash.slice(1);
  const gone = place.startsWith(feedAnchor('')) && !data.feeds.some((f) => feedAnchor(f.value.id) === place);
  const failure = (id: string) => status?.failures.find((x) => x.kind === 'feed' && x.id === id);
  const onlyFailed = failedOnly && failuresKnown;
  const matches = matcher(filter);
  const feeds = data.feeds.filter((f) => f.value.family === family).sort((a, b) => a.value.name.localeCompare(b.value.name));
  const shown = feeds.filter(({ value: f }) => (!filter.trim() || matches(f.name, f.description ?? '', f.source ?? '', catalogVariant(catalog, family, f.id)?.source ?? '', f.text ?? '')) && (!onlyFailed || failure(f.id)));
  const found = !filter.trim() && !onlyFailed ? '' : shown.length > 0 ? t('pfb.feeds.showing', { shown: shown.length, count: feeds.length })
    : t(!filter.trim() ? 'pfb.feeds.yoursNoneFailed' : onlyFailed ? 'pfb.feeds.yoursNoFailedMatch' : 'pfb.feeds.yoursNoMatch', { family: familyName[family] });
  const kind = (f: PfbFeed) => (f.kind === 'custom' ? 'custom' : f.catalogFeed ? 'version' : !catalog ? 'unknown' : catalogVariant(catalog, family, f.id) ? 'catalog' : 'own');
  const usedIn = (id?: string) => (id ? inLists(data.lists.items, id).map((l) => l.value.name) : []);

  async function remove({ value, version }: SavedObject<PfbFeed>) {
    // Whoever deletes the linked feed knows that it is gone. The router is slow to follow, so it goes first.
    if (feedAnchor(value.id) === place) void navigate({ search: `?family=${family}` }, { replace: true });
    setBusy(true);
    setError('');
    try {
      await api.deletePfbFeed(value.id, version);
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 401) return onSessionLost();
      setError(saveFailure(requestError, new Map(), t('pfb.feed.what')));
    } finally {
      setBusy(false);
      setDeleting(undefined);
    }
    onChanged();
  }

  return (
    <Stack gap="xs" component="section" aria-labelledby={`pfb-feeds-${family}`}>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="xs">
        <Title order={3} size="h4" id={`pfb-feeds-${family}`}>{t('pfb.feeds.yours')}</Title>
        {canWrite && (
          <Group gap="xs">
            <Button size="xs" variant="default" onClick={() => onEdit({ feed: { family, kind: 'download' } })}>{t('pfb.feed.add')}</Button>
            <Button size="xs" variant="default" onClick={() => onEdit({ feed: { family, kind: 'custom' } })}>{t('pfb.feed.addCustom')}</Button>
          </Group>
        )}
      </Group>
      <Text size="sm" c="dimmed" maw={720}>{t('pfb.feeds.yoursHelp')}</Text>
      {error && <SaveAlert title={t('pfb.delete.failed')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</SaveAlert>}
      {gone && <Alert role="status" id={place} title={t('pfb.feeds.gone')} />}
      {feeds.length === 0 ? <Text size="sm" c="dimmed">{t(canWrite ? 'pfb.feeds.yoursNone' : 'pfb.feeds.yoursNoneView')}</Text> : (
        <div>
          <Group align="flex-end" gap="md" wrap="wrap">
            <TextInput label={t('pfb.feeds.yoursFilter')} placeholder={t('pfb.feeds.yoursFilterPlaceholder')} value={filter} onChange={(e) => setFilter(e.currentTarget.value)} flex="0 1 420px" />
            {failuresKnown && <Checkbox label={t('pfb.feeds.failedOnly')} checked={failedOnly} onChange={(e) => setFailedOnly(e.currentTarget.checked)} mb={8} />}
          </Group>
          <Text role="status" size="sm" c="dimmed" mt={found && 'xs'}>{found}</Text>
        </div>
      )}
      {shown.length > 0 && (
        <ScrollArea>
          <Table className="data-table compact" verticalSpacing="xs" aria-label={t('pfb.feeds.yours')}>
            <Table.Thead><Table.Tr><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.feeds.column.updates')}</Table.Th><Table.Th>{t('pfb.feeds.column.lists')}</Table.Th><Table.Th>{t('common.actions')}</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {shown.map((item) => {
                const f = item.value;
                const k = kind(f);
                const used = usedIn(f.id).length > 0;
                const failed = failure(f.id);
                const marks = weakTlsSettings.filter((s) => weakTls(f)[s]);
                const linked = feedAnchor(f.id) === place;
                const checked = feedCheck(status, f.id);
                return (
                  <Table.Tr key={f.id} id={feedAnchor(f.id)} aria-current={linked || undefined} style={linked ? { scrollMarginTop: '8rem', borderInlineStart: '4px solid var(--mantine-primary-color-filled)' } : undefined}>
                    <Table.Td data-label={t('common.name')}>
                      <Group gap="xs" wrap="wrap">
                        <Text size="sm" fw={600} ff="monospace">{f.name}</Text>
                        {failed && <Badge className="narrow-only" size="xs" variant="light" color="red">{t('pfb.lists.state.failed')}</Badge>}
                        <Badge size="xs" variant="light" color="gray">{t(`pfb.feeds.kind.${k}`)}</Badge>
                      </Group>
                      {f.description && <Text size="xs" c="dimmed">{f.description}</Text>}
                    </Table.Td>
                    <Table.Td data-label={t('pfb.feeds.column.updates')}>
                      <Text size="sm">{f.kind === 'custom' && !holdsNames(f.text ?? '') ? t('pfb.feeds.noLookups') : f.state === 'hold' ? t('pfb.feedState.hold') : everyLabel(f.update?.every) || '—'}</Text>
                      {marks.length > 0 && <Group gap={4} wrap="wrap">{marks.map((s) => <Badge key={s} size="xs" variant="light" color="orange">{t(`pfb.feed.${s}.mark`)}</Badge>)}</Group>}
                      {failed && (
                        <Stack gap={0}>
                          <Group gap={4} wrap="wrap">
                            <Badge size="xs" variant="light" color="red">{t('pfb.lists.state.failed')}</Badge>
                            {failed.since && <Text size="xs" c="dimmed" className="tabular">{t('pfb.lists.state.since', { time: formatTimestamp(failed.since, timeZone) })}</Text>}
                            <Anchor component={Link} to="/pfblockerng/update" size="xs">{t('page.pfblockerng.update')}</Anchor>
                          </Group>
                          <Text size="xs">{failed.reason ? engineText(failed.reason) : t('pfb.failures.noReason')}</Text>
                        </Stack>
                      )}
                      {checked && <Text size="xs" c="dimmed" className="tabular">{t('pfb.lists.state.checked', { time: formatTimestamp(checked, timeZone) })}</Text>}
                    </Table.Td>
                    <Table.Td className={used ? 'labelled' : failed || marks.length > 0 ? undefined : 'beside'} data-label={t('pfb.feeds.column.lists')}>{used ? <Stack gap={2}><ListLinks id={f.id} lists={data.lists.items} canWrite={canWrite} onEdit={onEdit} /></Stack> : <Text size="sm" c="dimmed">{t('pfb.feeds.unused')}</Text>}</Table.Td>
                    <Table.Td className="row-actions">
                      {canWrite ? (
                        <Group gap="xs" wrap="nowrap">
                          <Button size="compact-xs" variant="default" aria-label={t('common.editNamed', { name: f.name })} onClick={() => onEdit({ feed: f, saved: item })}>{t('common.edit')}</Button>
                          <Button size="compact-xs" variant="subtle" color="red" aria-label={t('common.deleteNamed', { name: f.name })} onClick={() => setDeleting(item)}>{t('common.delete')}</Button>
                        </Group>
                      ) : <Button size="compact-xs" variant="default" aria-label={t('pfb.scripts.view', { name: f.name })} onClick={() => onEdit({ feed: f, saved: item })}>{t('common.view')}</Button>}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      )}
      <DeleteModal name={deleting?.value.name} busy={busy} title={t('pfb.feed.delete')} kept={usedIn(deleting?.value.id).length > 0 ? t('pfb.feeds.inUse', { lists: names(usedIn(deleting?.value.id)) }) : undefined} onCancel={() => setDeleting(undefined)} onConfirm={() => void remove(deleting!)} />
    </Stack>
  );
}

// The saved feeds that are there of a known one: its variants, and versions of one's own of them.
const savedOf = (known: PfbCatalogGroup['feeds'][number], feeds: FeedsData['feeds']) => feeds.filter((x) => known.variants.some((v) => v.id === x.value.id || v.id === x.value.catalogFeed));

function Groups({ catalog, family, data, canWrite, onEdit, onProvide, onCredentials }: {
  catalog: PfbCatalog; family: PfbFamily; data: FeedsData; canWrite: boolean;
  onEdit(e: Editing): void; onProvide(id: string): void; onCredentials(): void;
}) {
  const [filter, setFilter] = useState('');
  // The variant chosen of each feed, by group and feed; one with a version of one's own is shown first, then one that is there.
  const [chosen, setChosen] = useState(new Map<string, number>());
  // The groups that the providers stopped are closed until asked for, or while the filter finds something in them.
  const [opened, setOpened] = useState<string[]>([]);
  const groups = catalog[family];
  const lists = data.lists.items.map((i) => i.value);
  const saved = data.feeds.map((f) => f.value);
  const filtered = filter.trim() !== '';
  const matches = matcher(filter);
  const ownOf = (v: PfbCatalogVariant) => saved.filter((x) => x.family === family && x.catalogFeed === v.id);
  const variantOf = (g: PfbCatalogGroup, i: number) => {
    const f = g.feeds[i];
    const at = chosen.get(`${g.name}/${i}`);
    return (at === undefined ? f.variants.find((v) => ownOf(v).length > 0) ?? f.variants.find((v) => saved.some((x) => x.id === v.id)) : f.variants[at]) ?? f.variants[0];
  };
  const shown = groups.flatMap((g) => {
    const feeds = g.feeds.map((f, i) => ({ f, i })).filter(({ f }) => matches(g.name, f.provider, ...f.variants.map((v) => v.name)));
    return feeds.length > 0 ? [{ g, feeds }] : [];
  });
  if (groups.length === 0) return <Alert role="status" title={t('pfb.feeds.none', { family: familyName[family] })}>{canWrite && t('pfb.feeds.noneText')}</Alert>;
  return (
    <Stack>
      {canWrite && <Text size="sm" c="dimmed" maw={720}>{t('pfb.feeds.help')}</Text>}
      <TextInput label={t('pfb.feeds.filter')} placeholder={t('pfb.feeds.filterPlaceholder')} value={filter} onChange={(e) => setFilter(e.currentTarget.value)} maw={420} />
      {shown.length === 0 && <Text size="sm" c="dimmed">{t('pfb.feeds.noMatch')}</Text>}
      {shown.map(({ g, feeds }) => {
        // Whoever made a version of their own means that one. It is there, so nothing holds it back.
        const picked = g.feeds.map((f, i) => {
          const v = variantOf(g, i);
          const [mine, ...others] = ownOf(v);
          return { v, mine, others, held: mine ? undefined : heldBack(f, v, data.credentials) };
        });
        const free = picked.filter((p) => !p.held).map(({ v, mine }) => (mine ? { ...v, id: mine.id } : v));
        const without = picked.filter((p) => p.held && p.held.why !== 'discontinued').map((p) => p.v.name);
        const mine = picked.flatMap((p) => (!p.mine ? [] : p.mine.name === p.v.name ? [p.v.name] : [t('pfb.list.added.instead', { own: p.mine.name, name: p.v.name })]));
        const several = picked.filter((p) => p.others.length > 0).map((p) => p.v.name);
        const add = () => onEdit({ list: { family, initial: {
          ...groupDraft(g, family, free, lists, saved, data.credentials),
          notice: [t('pfb.list.added.group', { group: g.name }), ...(without.length > 0 ? [t('pfb.list.added.noCredentials', { feeds: names(without) })] : []),
            ...(mine.length > 0 ? [t('pfb.list.added.own', { count: mine.length, feeds: names(mine) })] : []), ...(several.length > 0 ? [t('pfb.list.added.manyOwn', { feeds: names(several) })] : []), t('pfb.list.added.review')],
        } } });
        // A list of the group's name with one of its feeds is opened in its place.
        const own = data.lists.items.find((i) => i.value.family === family && i.value.name === g.name && g.feeds.some((f) => savedOf(f, data.feeds).some((x) => inLists([i], x.value.id).length > 0)));
        const notes = g.info?.filter((i) => !i.warning) ?? [];
        const open = !g.discontinued || filtered || opened.includes(g.name);
        return (
          <Paper key={g.name} withBorder p="md" component="section" aria-labelledby={`pfb-group-${family}-${g.name}`}>
            <Stack gap="xs">
              <Group justify="space-between" align="flex-start" wrap="wrap" gap="xs">
                <Stack gap={2} flex="1 1 18rem" miw={0} maw={720}>
                  <Group gap="xs" wrap="wrap">
                    <Title order={4} size="h5" ff="monospace" id={`pfb-group-${family}-${g.name}`}>{g.name}</Title>
                    {g.discontinued && <Badge variant="light" color="gray">{t('pfb.feeds.discontinued')}</Badge>}
                  </Group>
                  {g.description && <Text size="sm" c="dimmed">{g.description}</Text>}
                  <Info info={g.info?.filter((i) => i.warning)} />
                  <Group gap="xs" wrap="wrap">
                    <Text size="xs" c="dimmed">{t('pfb.feeds.suggested')}</Text>
                    <Badge size="sm" variant="light" color="gray">{t(`pfb.action.${g.action}`)}</Badge>
                    {everyLabel(g.every) && <Text size="xs" c="dimmed">{everyLabel(g.every)}</Text>}
                  </Group>
                  {feeds.length < g.feeds.length && <Text size="xs" c="dimmed">{t('pfb.feeds.showing', { shown: feeds.length, count: g.feeds.length })}</Text>}
                  {notes.length > 0 && (
                    <details className="feed-notes">
                      <summary>{t('pfb.feeds.more', { group: g.name })}</summary>
                      <Info info={notes} />
                    </details>
                  )}
                </Stack>
                {own ? (
                  <Button size="xs" variant="default" onClick={() => onEdit({ list: { saved: own, family } })}>{t(canWrite ? 'pfb.feeds.openList' : 'pfb.feeds.viewList', { name: own.value.name })}</Button>
                ) : canWrite && (free.length > 0 ? <Button size="xs" onClick={add}>{t('pfb.feeds.addGroup')}</Button>
                  : <Text size="xs" c="dimmed">{t(without.length > 0 ? 'pfb.feeds.nothing.credentials' : 'pfb.feeds.nothing.discontinued')}</Text>)}
              </Group>
              {g.discontinued && !filtered && (
                <div><Button variant="subtle" size="compact-xs" px={0} aria-expanded={open} aria-controls={`pfb-group-feeds-${family}-${g.name}`} aria-label={t('pfb.feeds.table', { group: g.name })}
                  leftSection={<AccordionChevron className="nav-chevron" data-open={open || undefined} aria-hidden />} onClick={() => setOpened((all) => (open ? all.filter((n) => n !== g.name) : [...all, g.name]))}>{t('pfb.list.feeds')}</Button></div>
              )}
              <Collapse id={`pfb-group-feeds-${family}-${g.name}`} expanded={open}>
                <ScrollArea>
                  <Table className="data-table compact" verticalSpacing="xs" aria-label={t('pfb.feeds.table', { group: g.name })}>
                    <Table.Thead><Table.Tr><Table.Th>{t('pfb.feeds.column.feed')}</Table.Th><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.feeds.column.lists')}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
                    <Table.Tbody>
                      {feeds.map(({ f, i }) => (
                        <FeedRow key={`${f.provider}/${i}`} catalog={catalog} group={g} feed={i} variant={picked[i].v} family={family} data={data} canWrite={canWrite}
                          onChoose={(n) => setChosen((m) => new Map(m).set(`${g.name}/${i}`, n))} onEdit={onEdit} onProvide={onProvide} onCredentials={onCredentials} />
                      ))}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              </Collapse>
            </Stack>
          </Paper>
        );
      })}
    </Stack>
  );
}

function FeedRow({ catalog, group, feed, variant, family, data, canWrite, onChoose, onEdit, onProvide, onCredentials }: {
  catalog: PfbCatalog; group: PfbCatalogGroup; feed: number; variant: PfbCatalogVariant; family: PfbFamily; data: FeedsData; canWrite: boolean;
  onChoose(n: number): void; onEdit(e: Editing): void; onProvide(id: string): void; onCredentials(): void;
}) {
  const f = group.feeds[feed];
  const lists = data.lists.items.map((i) => i.value);
  const feeds = data.feeds.map((f) => f.value);
  const there = savedOf(f, data.feeds);
  const saved = there.some((x) => x.value.id === variant.id);
  const set = variant.credential ? catalog.credentials[variant.credential] : undefined;
  const provider = set?.label ?? '';
  const signs = storedCredentials(variant.credential, data.credentials);
  const held = heldBack(f, variant, data.credentials);
  const toNewList = () => onEdit({ list: { family, initial: {
    ...groupDraft(group, family, [variant], lists, feeds, data.credentials), notice: [t('pfb.list.added.feedNew', { name: variant.name }), t('pfb.list.added.review')],
  } } });
  return (
    <Table.Tr>
      <Table.Td data-label={t('pfb.feeds.column.feed')}>
        <Stack gap={2} align="flex-start">
          {f.website ? <Anchor size="sm" fw={600} {...external(f.website)}>{f.provider}</Anchor> : <Text size="sm" fw={600}>{f.provider}</Text>}
          {f.discontinued && <Badge size="xs" variant="light" color="gray">{t('pfb.feeds.discontinued')}</Badge>}
          {variant.script && <Text size="xs" c="dimmed">{t('pfb.feeds.script', { script: variant.script })}</Text>}
          <Info info={variant.info} />
          {set && (
            <Stack gap={0}>
              <Text size="xs">
                {held?.why === 'fields' ? t('pfb.feeds.held.fields', { credentials: held.credentials, fields: names(held.fields) })
                  : signs ? t('pfb.feeds.signsIn', { provider, credentials: signs.value.name }) : t('pfb.feeds.needsCredentials', { provider })}
              </Text>
              <Group gap="xs">
                {set.register && <Anchor size="xs" {...external(set.register)}>{t('pfb.feeds.register', { provider })}</Anchor>}
                {signs && <Anchor size="xs" component="button" type="button" onClick={onCredentials}>{t('pfb.feeds.seeCredentials')}</Anchor>}
              </Group>
            </Stack>
          )}
        </Stack>
      </Table.Td>
      <Table.Td data-label={t('common.name')}>
        {f.variants.length > 1 ? (
          <NativeSelect size="xs" aria-label={t('pfb.feeds.variant', { provider: f.provider })} classNames={{ input: 'mono-input' }} value={String(f.variants.indexOf(variant))}
            data={f.variants.map((v, n) => ({ value: String(n), label: v.name }))} onChange={(e) => onChoose(Number(e.currentTarget.value))} />
        ) : <Text size="sm" ff="monospace">{variant.name}</Text>}
      </Table.Td>
      <Table.Td className={there.length === 0 ? 'beside labelled' : 'labelled'} data-label={t('pfb.feeds.column.lists')}>
        {there.length === 0 ? <Text size="sm" c="dimmed">{t('pfb.feeds.inNone')}</Text> : (
          <Stack gap={2}>
            {there.map((x) => {
              const named = there.length > 1 || x.value.name !== variant.name;
              return <Stack key={x.value.id} gap={2}>
                {named && <Text size="xs" c="dimmed" ff="monospace">{x.value.name}</Text>}
                {inLists(data.lists.items, x.value.id).length > 0 ? <ListLinks id={x.value.id} lists={data.lists.items} canWrite={canWrite} onEdit={onEdit} /> : <Text size="sm" c="dimmed">{t(named ? 'pfb.feeds.unused' : 'pfb.feeds.inNone')}</Text>}
              </Stack>;
            })}
          </Stack>
        )}
      </Table.Td>
      {canWrite && (
        <Table.Td className={!saved && held ? undefined : 'row-actions'}>
          <Group gap="xs" wrap="wrap">
            {there.map((x) => (
              <Button key={x.value.id} size="compact-xs" variant="default" aria-label={t('common.editNamed', { name: x.value.name })} onClick={() => onEdit({ feed: x.value, saved: x })}>
                {there.length > 1 || x.value.name !== variant.name ? t('common.editNamed', { name: x.value.name }) : t('common.edit')}
              </Button>
            ))}
            {!saved && (held ? (
              // The row says which credentials or fields are missing.
              <Text size="xs" c="dimmed">{t(held.why === 'discontinued' ? 'pfb.feeds.held.discontinued' : 'pfb.feeds.held.credentials')}</Text>
            ) : (
              <Menu position="bottom-end" withinPortal>
                <Menu.Target>
                  <Button size="compact-xs" variant="default" aria-label={t('pfb.feeds.addNamed', { name: variant.name })}>{t('pfb.feeds.add')}</Button>
                </Menu.Target>
                <Menu.Dropdown>
                  <Menu.Item onClick={toNewList}>{t('pfb.feeds.toNewList')}</Menu.Item>
                  {lists.some((l) => l.family === family) && <Menu.Item onClick={() => onEdit({ feed: feedOfCatalog(group, variant, family, feeds, data.credentials) })}>{t('pfb.feeds.toLists')}</Menu.Item>}
                </Menu.Dropdown>
              </Menu>
            ))}
            {held?.why === 'credentials' && (
              <Button size="compact-xs" variant="light" onClick={() => onProvide(variant.credential!)} aria-label={t('pfb.feeds.addCredentialsFor', { provider })}>{t('pfb.feeds.addCredentials')}</Button>
            )}
          </Group>
        </Table.Td>
      )}
    </Table.Tr>
  );
}

// Providers are the catalog's credentials: what each asks for, where one registers, and whether they are saved.
function Providers({ catalog, credentials, canWrite, onProvide }: { catalog: PfbCatalog; credentials: Array<SavedObject<PfbCredentials>>; canWrite: boolean; onProvide(id: string): void }) {
  const ids = Object.keys(catalog.credentials).sort((a, b) => catalog.credentials[a].label.localeCompare(catalog.credentials[b].label));
  if (ids.length === 0) return null;
  return (
    <Paper withBorder p="md" component="section" aria-labelledby="pfb-providers">
      <Stack gap="xs">
        <Title order={3} size="h5" id="pfb-providers">{t('pfb.feeds.providers.title')}</Title>
        <Text size="sm" c="dimmed">{t(canWrite ? 'pfb.feeds.providers.intro' : 'pfb.feeds.providers.introView')}</Text>
        <ScrollArea>
          <Table className="data-table compact" verticalSpacing="xs" aria-label={t('pfb.feeds.providers.title')}>
            <Table.Thead><Table.Tr><Table.Th>{t('pfb.feeds.providers.provider')}</Table.Th><Table.Th>{t('pfb.credentials.fields')}</Table.Th><Table.Th>{t('pfb.feeds.providers.state')}</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {ids.map((id) => {
                const set = catalog.credentials[id];
                const stored = storedCredentials(id, credentials);
                return (
                  <Table.Tr key={id}>
                    <Table.Td data-label={t('pfb.feeds.providers.provider')}>
                      <Text size="sm" fw={600}>{set.label}</Text>
                      {set.register && <Anchor size="xs" {...external(set.register)}>{t('pfb.feeds.register', { provider: set.label })}</Anchor>}
                    </Table.Td>
                    <Table.Td className="labelled" data-label={t('pfb.credentials.fields')}><Text size="sm">{names(set.fields.map((f) => f.label))}</Text></Table.Td>
                    <Table.Td className="row-actions" data-label={t('pfb.feeds.providers.state')}>
                      {stored ? <Text size="sm">{t('pfb.feeds.providers.saved', { name: stored.value.name })}</Text>
                        : canWrite ? <Button size="compact-xs" variant="default" onClick={() => onProvide(id)} aria-label={t('pfb.feeds.addCredentialsFor', { provider: set.label })}>{t('pfb.feeds.addCredentials')}</Button>
                          : <Text size="sm" c="dimmed">{t('pfb.feeds.providers.none')}</Text>}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </ScrollArea>
        {canWrite && <Text size="xs" c="dimmed">{t('pfb.feeds.providers.name')}</Text>}
      </Stack>
    </Paper>
  );
}
