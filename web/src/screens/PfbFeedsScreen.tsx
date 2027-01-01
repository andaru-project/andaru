import { Alert, Anchor, Badge, Button, Checkbox, Group, Paper, ScrollArea, Stack, Table, Tabs, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useState } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { ApiError, saveFailure, type ApiClient } from '../api';
import { engineText, t } from '../i18n';
import { addToList, catalogFeed, catalogFeeds, categoryDraft, feedOfCatalog, feedTitle, knownAs, storedCredentials, type PfbAddition, type PfbCatalog, type PfbCatalogCredentials, type PfbCatalogFeed } from '../pfbCatalog';
import { external, names } from '../pfblockerng/catalogText';
import { deleteDnsFeed, dnsFeedEntry, readDnsFeeds, readDnsLists, type PfbDNSList } from '../pfblockerng/dnsApi';
import { DnsGroupEditor } from '../pfblockerng/DnsGroupEditor';
import { FeedName } from '../pfblockerng/FeedInfo';
import { KnownFeeds, type FeedGroup, type FeedTarget } from '../pfblockerng/KnownFeeds';
import { NewerCatalog } from '../pfblockerng/NewerCatalog';
import { familyName, feedAnchor, feedCheck, holdsNames, listDraftOf, missingCountryAccess, pfbDefaultSettings, pfbEvery, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbFeed, type PfbGroup, type PfbIPList, type PfbKind, type PfbScript, type PfbStatus, weakTlsSettings } from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { OrderedList, SavedObject, Session, Snapshot } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { PfbFeedEditor } from './PfbFeedEditor';
import { PfbListEditor } from './PfbListEditor';
import { CredentialsModal, CredentialsSection, DeleteModal } from './PfbScriptsCredentials';

interface PfbFeedsScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = PfbKind | 'credentials';
const kinds: PfbKind[] = ['ipv4', 'ipv6', 'dns'];

interface FeedsData {
  lists: OrderedList<PfbIPList>;
  dnsLists: Array<SavedObject<PfbDNSList>>;
  // Those of every kind.
  feeds: Array<SavedObject<PfbFeed>>;
  credentials: Array<SavedObject<PfbCredentials>>;
  scripts: Array<SavedObject<PfbScript>>;
  snapshot: Snapshot;
}

// The editor open on a list, a saved one or a new one, which a feed of the catalog may just have been added to, unsaved; or on
// a feed, a saved one or a new one.
type Editing = { list: { saved?: SavedObject<PfbIPList>; family: PfbFamily; initial?: PfbAddition & { known: PfbCatalogFeed } } }
  | { dnsList: { saved?: SavedObject<PfbDNSList>; initial?: Parameters<typeof DnsGroupEditor>[0]['initial'] } }
  | { feed: PfbFeed | { family: PfbKind; kind: PfbFeed['kind'] }; saved?: SavedObject<PfbFeed> };

// groupsIn are the groups of a kind.
const groupsIn = (data: FeedsData, kind: PfbKind): Array<SavedObject<PfbGroup>> => (kind === 'dns' ? data.dnsLists : data.lists.items.filter((l) => l.value.family === kind));

// editingOf opens the editor of a saved group.
function editingOf(data: FeedsData, id: string): Editing | undefined {
  const saved = data.lists.items.find((l) => l.value.id === id);
  const dns = data.dnsLists.find((l) => l.value.id === id);
  return saved ? { list: { saved, family: saved.value.family } } : dns && { dnsList: { saved: dns } };
}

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
  const canApply = session.capabilities.includes('configuration.apply');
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
    const [lists, dnsLists, feeds, dnsFeeds, scripts, credentials, snapshot] = await Promise.all([api.pfbLists(), readDnsLists(api), api.pfbFeeds(), readDnsFeeds(api), api.pfbScripts(), api.pfbCredentials(), api.config()]);
    return { lists, dnsLists: dnsLists.items, feeds: [...feeds.items, ...dnsFeeds], scripts: scripts.items, credentials: credentials.items, snapshot } satisfies FeedsData;
  }, [api]), onSessionLost);
  const linked = resource.data?.feeds.find((f) => `#${feedAnchor(f.value.id)}` === hash);
  const tab = chosen ?? (search.get('tab') === 'credentials' ? 'credentials' : linked?.value.family ?? kinds.find((kind) => kind === search.get('family')) ?? 'ipv4');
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
      <Tabs value={tab} onChange={(value) => setTab((value ?? 'ipv4') as Tab)} keepMounted={false}>
        <Tabs.List>
          {kinds.map((family) => <Tabs.Tab key={family} value={family}>{familyName[family]}</Tabs.Tab>)}
          <Tabs.Tab value="credentials">{t('pfb.feeds.tab.credentials')}</Tabs.Tab>
        </Tabs.List>
        {kinds.map((family) => (
          <Tabs.Panel key={family} value={family} pt="md">
            {statusFailed}
            <Loaded resource={resource} what={t('pfb.feeds.yoursWhat')}>
              {(data) => (
                <Stack gap="lg">
                  <SavedFeeds api={api} catalog={catalog.data} family={family} data={data} status={status.data} failuresKnown={!status.error && status.data?.core === true} canWrite={canWrite} onEdit={setEditing} onChanged={() => void saved()} onSessionLost={onSessionLost} />
                  <Stack component="section" aria-labelledby={`pfb-known-${family}`}>
                    <Title order={3} size="h4" id={`pfb-known-${family}`}>{t('pfb.feeds.known')}</Title>
                    {canApply && <NewerCatalog api={api} waiting={catalog.data?.waiting} onUsed={() => void catalog.reload()} onSessionLost={onSessionLost} />}
                    <Loaded resource={catalog} what={t('pfb.feeds.what')}>
                      {(c) => (catalogFeeds(c, family).every((f) => f.discontinued) ? <Alert role="status" title={t('pfb.feeds.none', { family: familyName[family] })}>{canWrite && t('pfb.feeds.noneText')}</Alert> : (
                        <KnownFeeds feeds={catalogFeeds(c, family)} have={data.feeds.map(({ value }) => knownAs(c, value)?.id ?? value.id)} categories={family === 'dns' ? c.categories.dnsbl : c.categories.ip} providers={c.credentials} credentials={data.credentials} canWrite={canWrite}
                          groups={groupsOf(data, c, family)}
                          onAdd={(feed, target) => setEditing(family === 'dns' ? { dnsList: dnsAdditionOf(feed, target, data) } : { list: additionOf(feed, target, family, data) })}
                          onOpenGroup={(id) => setEditing(editingOf(data, id))} onProvide={setProviding} onCredentials={() => setTab('credentials')} />
                      ))}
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
                  <CredentialsSection api={api} items={data.credentials} feeds={data.feeds.map((f) => ({ ...f, value: { ...f.value, name: feedTitle(catalog.data, f.value) } }))} canWrite={canWrite} onChanged={() => void saved()} onSessionLost={onSessionLost} />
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
          place={resource.data.snapshot.value.pfblockerng?.ipSettings?.place ?? pfbDefaultSettings.place} missingAccess={missingCountryAccess(resource.data.snapshot.value.pfblockerng?.ipSettings)} readOnly={!canWrite}
          onClose={() => setEditing(undefined)} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} onAdded={() => void saved()}
          onSaved={() => { setEditing(undefined); void saved(); }} />
      )}
      {editing && 'dnsList' in editing && resource.data && (
        <DnsGroupEditor key={editing.dnsList.saved?.value.id ?? 'new'} api={api} saved={editing.dnsList.saved} initial={editing.dnsList.initial} lists={resource.data.dnsLists} feeds={resource.data.feeds.filter((f) => f.value.family === 'dns')}
          scripts={resource.data.scripts} credentials={resource.data.credentials} top1m={Boolean(resource.data.snapshot.value.pfblockerng?.dnsSettings?.top1m)} readOnly={!canWrite}
          onClose={() => setEditing(undefined)} onConflict={() => void resource.reload()} onSessionLost={onSessionLost} onAdded={() => void saved()}
          onSaved={() => { setEditing(undefined); void saved(); }} />
      )}
      {editing && 'feed' in editing && resource.data && (
        <PfbFeedEditor api={api} feed={editing.feed} saved={editing.saved} feeds={resource.data.feeds} lists={[...resource.data.lists.items, ...resource.data.dnsLists]} catalog={catalog} scripts={resource.data.scripts} credentials={resource.data.credentials} readOnly={!canWrite}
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

// groupsOf are the groups of the family as a feed of the catalog can go there. One with the same feed as a version of the user's
// own has the feed.
function groupsOf(data: FeedsData, catalog: PfbCatalog, family: PfbKind): FeedGroup[] {
  const ids = new Map(data.feeds.map(({ value }) => [value.id, knownAs(catalog, value)?.id]));
  return groupsIn(data, family).map(({ value: l }) => ({
    // Each entry of a DNS group has an action of its own.
    id: l.id, name: l.name, enabled: l.enabled, does: 'action' in l ? t(`pfb.action.${(l as PfbIPList).action}`) : '',
    feeds: (l.entries ?? []).filter((e) => e.kind === 'feed').map((e) => ({ id: ids.get(e.ref) ?? e.ref, enabled: e.enabled })),
  }));
}

// additionOf opens the editor of the list that a feed of the catalog goes to, with the feed in it.
function additionOf(known: PfbCatalogFeed, target: FeedTarget, family: PfbFamily, data: FeedsData) {
  const saved = 'group' in target ? data.lists.items.find((l) => l.value.id === target.group) : undefined;
  const draft = 'group' in target ? listDraftOf(saved?.value, family) : categoryDraft(known, target.category, target.name, family);
  return { saved, family, initial: { ...addToList(draft, known, data.feeds.map((f) => f.value), data.credentials), known } };
}

// dnsAdditionOf does the same for a DNS group, where the feed allows when the catalog has it as a list of what to allow.
function dnsAdditionOf(known: PfbCatalogFeed, target: FeedTarget, data: FeedsData) {
  const saved = 'group' in target ? data.dnsLists.find((l) => l.value.id === target.group) : undefined;
  const draft = 'group' in target ? saved?.value : { name: target.name, description: target.category.description, enabled: true, family: 'dns' as const };
  const feeds = data.feeds.map((f) => f.value);
  return {
    saved,
    initial: {
      known, added: feeds.some((f) => f.id === known.id) ? [] : [feedOfCatalog(known, 'dns', feeds, data.credentials)],
      draft: { name: '', enabled: true, family: 'dns' as const, ...draft, entries: [...(draft && 'entries' in draft && draft.entries || []), dnsFeedEntry(known.id, known.permit ? 'permit' : 'deny')] },
    },
  };
}

// preset is a provider's credentials as the catalog has them, named as pfSense stores them, so its feeds find them.
function preset(id: string, set: PfbCatalogCredentials) {
  return { name: id, description: set.label, fields: set.fields.map((f) => ({ field: f.id, label: f.label })) };
}

function everyLabel(every: string | undefined) {
  return every && pfbEvery.includes(every as PfbEvery) ? t(`pfb.every.${every as PfbEvery}`) : '';
}

// inLists are the lists that have a feed.
const inLists = (lists: Array<SavedObject<PfbGroup>>, id: string) => lists.filter((l) => l.value.entries?.some((e) => e.ref === id));

// ListLinks names the lists that have a feed, each of which it opens.
function ListLinks({ id, lists, canWrite, onOpen }: { id: string; lists: Array<SavedObject<PfbGroup>>; canWrite: boolean; onOpen(id: string): void }) {
  return inLists(lists, id).map((l) => {
    const on = l.value.entries?.some((e) => e.ref === id && e.enabled);
    return (
      <Group key={l.value.id} gap={4} wrap="wrap">
        <Button size="compact-xs" variant="light" color={l.value.enabled && on ? 'blue' : 'gray'} ff="monospace" onClick={() => onOpen(l.value.id)}
          aria-label={t(canWrite ? 'pfb.feeds.openList' : 'pfb.feeds.viewList', { name: l.value.name })}>{l.value.name}</Button>
        {!l.value.enabled ? <Text size="xs" c="dimmed">{t('pfb.feeds.listOff')}</Text> : !on && <Text size="xs" c="dimmed">{t('pfb.feeds.feedOff')}</Text>}
      </Group>
    );
  });
}

// SavedFeeds are the feeds that are there, whatever they are made of.
function SavedFeeds({ api, catalog, family, data, status, failuresKnown, canWrite, onEdit, onChanged, onSessionLost }: {
  api: ApiClient; catalog?: PfbCatalog; family: PfbKind; data: FeedsData; status?: PfbStatus; failuresKnown: boolean; canWrite: boolean; onEdit(e?: Editing): void; onChanged(): void; onSessionLost(): void;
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
  const feeds = data.feeds.filter((f) => f.value.family === family).sort((a, b) => feedTitle(catalog, a.value).localeCompare(feedTitle(catalog, b.value)));
  const shown = feeds.filter(({ value: f }) => (!filter.trim() || matches(f.name, feedTitle(catalog, f), f.description ?? '', f.source ?? '', catalogFeed(catalog, family, f.id)?.source ?? '', f.text ?? '')) && (!onlyFailed || failure(f.id)));
  const found = !filter.trim() && !onlyFailed ? '' : shown.length > 0 ? t('pfb.feeds.showing', { shown: shown.length, count: feeds.length })
    : t(!filter.trim() ? 'pfb.feeds.yoursNoneFailed' : onlyFailed ? 'pfb.feeds.yoursNoFailedMatch' : 'pfb.feeds.yoursNoMatch', { family: familyName[family] });
  const kind = (f: PfbFeed) => (f.kind === 'custom' ? 'custom' : f.catalogFeed ? 'version' : !catalog ? 'unknown' : catalogFeed(catalog, family, f.id) ? 'catalog' : 'own');
  const usedIn = (id?: string) => (id ? inLists(groupsIn(data, family), id).map((l) => l.value.name) : []);

  async function remove({ value, version }: SavedObject<PfbFeed>) {
    // Whoever deletes the linked feed knows that it is gone. The router is slow to follow, so it goes first.
    if (feedAnchor(value.id) === place) void navigate({ search: `?family=${family}` }, { replace: true });
    setBusy(true);
    setError('');
    try {
      await (value.family === 'dns' ? deleteDnsFeed(api, value.id, version) : api.deletePfbFeed(value.id, version));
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
      <Text size="sm" c="dimmed" maw={720}>{t(family === 'dns' ? 'pfb.feeds.yoursHelpDns' : 'pfb.feeds.yoursHelp')}</Text>
      {error && <Alert color="red" role="alert" title={t('pfb.delete.failed')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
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
                const title = feedTitle(catalog, f);
                const known = knownAs(catalog, f);
                const used = usedIn(f.id).length > 0;
                const failed = failure(f.id);
                const marks = weakTlsSettings.filter((s) => f[s]);
                const linked = feedAnchor(f.id) === place;
                const checked = feedCheck(status, f.id);
                return (
                  <Table.Tr key={f.id} id={feedAnchor(f.id)} aria-current={linked || undefined} style={linked ? { scrollMarginTop: '8rem', borderInlineStart: '4px solid var(--mantine-primary-color-filled)' } : undefined}>
                    <Table.Td data-label={t('common.name')}>
                      <Group gap="xs" wrap="wrap">
                        {known ? <FeedName feed={known} title={title} shortName={f.name} feeds={catalogFeeds(catalog, family)}>{title}</FeedName> : <Text size="sm" fw={600} ff="monospace">{title}</Text>}
                        {known?.discontinued && <Badge size="xs" variant="light" color="orange">{t('pfb.feeds.discontinued')}</Badge>}
                        <Badge size="xs" variant="light" color="gray">{t(`pfb.feeds.kind.${k}`)}</Badge>
                      </Group>
                      {f.description && <Text size="xs" c="dimmed">{f.description}</Text>}
                    </Table.Td>
                    <Table.Td data-label={t('pfb.feeds.column.updates')}>
                      <Text size="sm">{f.kind === 'custom' && (f.family === 'dns' || !holdsNames(f.text ?? '')) ? t('pfb.feeds.noLookups') : f.state === 'hold' ? t('pfb.feedState.hold') : everyLabel(f.update?.every) || '—'}</Text>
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
                    <Table.Td className={used ? 'labelled' : failed || marks.length > 0 ? undefined : 'beside'} data-label={t('pfb.feeds.column.lists')}>{used ? <Stack gap={2}><ListLinks id={f.id} lists={groupsIn(data, family)} canWrite={canWrite} onOpen={(id) => onEdit(editingOf(data, id))} /></Stack> : <Text size="sm" c="dimmed">{t('pfb.feeds.unused')}</Text>}</Table.Td>
                    <Table.Td className="row-actions">
                      {canWrite ? (
                        <Group gap="xs" wrap="nowrap">
                          <Button size="compact-xs" variant="default" aria-label={t('common.editNamed', { name: title })} onClick={() => onEdit({ feed: f, saved: item })}>{t('common.edit')}</Button>
                          <Button size="compact-xs" variant="subtle" color="red" aria-label={t('common.deleteNamed', { name: title })} onClick={() => setDeleting(item)}>{t('common.delete')}</Button>
                        </Group>
                      ) : <Button size="compact-xs" variant="default" aria-label={t('pfb.scripts.view', { name: title })} onClick={() => onEdit({ feed: f, saved: item })}>{t('common.view')}</Button>}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      )}
      <DeleteModal name={deleting && feedTitle(catalog, deleting.value)} busy={busy} title={t('pfb.feed.delete')} kept={usedIn(deleting?.value.id).length > 0 ? t('pfb.feeds.inUse', { lists: names(usedIn(deleting?.value.id)) }) : undefined} onCancel={() => setDeleting(undefined)} onConfirm={() => void remove(deleting!)} />
    </Stack>
  );
}

// Providers are the catalog's credentials: what each asks for, where one registers, and whether they are saved.
function Providers({ catalog, credentials, canWrite, onProvide }: { catalog: PfbCatalog; credentials: Array<SavedObject<PfbCredentials>>; canWrite: boolean; onProvide(id: string): void }) {
  // Only those that a feed signs in with.
  const named = new Set(kinds.flatMap((kind) => catalogFeeds(catalog, kind)).map((f) => f.credential));
  const ids = Object.keys(catalog.credentials).filter((id) => named.has(id)).sort((a, b) => catalog.credentials[a].label.localeCompare(catalog.credentials[b].label));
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
