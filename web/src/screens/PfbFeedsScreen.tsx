import { Alert, Anchor, Badge, Button, Checkbox, Group, Paper, ScrollArea, Stack, Table, Tabs, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useState } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { ApiError, saveFailure, type ApiClient } from '../api';
import { engineText, t } from '../i18n';
import { addToList, catalogFeed, categoryDraft, feedTitle, storedCredentials, type PfbAddition, type PfbCatalog, type PfbCatalogCredentials, type PfbCatalogFeed } from '../pfbCatalog';
import { external, names, namesOf } from '../pfblockerng/catalogText';
import { FeedName } from '../pfblockerng/FeedInfo';
import { KnownFeeds, type FeedGroup, type FeedTarget } from '../pfblockerng/KnownFeeds';
import { familyName, feedAnchor, feedCheck, hasCountryAccess, holdsNames, listDraftOf, pfbDefaultSettings, pfbEvery, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbFeed, type PfbIPList, type PfbScript, type PfbStatus, weakTlsSettings } from '../pfblockerng';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { OrderedList, SavedObject, Session, Snapshot } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { PfbFeedEditor } from './PfbFeedEditor';
import { PfbListEditor } from './PfbListEditor';
import { CredentialsModal, CredentialsSection, DeleteModal } from './PfbScriptsCredentials';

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

// The editor open on a list, a saved one or a new one, which a feed of the catalog may just have been added to, unsaved, with
// what the person is told of it; or on a feed, a saved one or a new one.
type Editing = { list: { saved?: SavedObject<PfbIPList>; family: PfbFamily; initial?: PfbAddition & { notice: string[] } } }
  | { feed: PfbFeed | { family: PfbFamily; kind: PfbFeed['kind'] }; saved?: SavedObject<PfbFeed> };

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
                      {(c) => (c[family].every((f) => f.discontinued) ? <Alert role="status" title={t('pfb.feeds.none', { family: familyName[family] })}>{canWrite && t('pfb.feeds.noneText')}</Alert> : (
                        <KnownFeeds feeds={c[family]} have={data.feeds.map((f) => f.value.id)} categories={c.categories.ip} providers={c.credentials} credentials={data.credentials} canWrite={canWrite}
                          groups={groupsOf(data, family)}
                          onAdd={(feed, target) => setEditing({ list: additionOf(c, feed, target, family, data) })}
                          onOpenGroup={(id) => setEditing({ list: { saved: data.lists.items.find((l) => l.value.id === id), family } })} onProvide={setProviding} onCredentials={() => setTab('credentials')} />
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

// groupsOf are the lists of the family as a feed of the catalog can go there. One with a version of the user's own has the feed.
function groupsOf(data: FeedsData, family: PfbFamily): FeedGroup[] {
  const original = new Map(data.feeds.map((f) => [f.value.id, f.value.catalogFeed]));
  return data.lists.items.filter((l) => l.value.family === family)
    .map(({ value: l }) => ({ id: l.id, name: l.name, does: t(`pfb.action.${l.action}`), feeds: l.entries?.flatMap((e) => [e.ref, original.get(e.ref) ?? []].flat()) ?? [] }));
}

// additionOf opens the editor of the list that a feed of the catalog goes to, with the feed in it, and says what there is to
// know before the save.
function additionOf(catalog: PfbCatalog, feed: PfbCatalogFeed, target: FeedTarget, family: PfbFamily, data: FeedsData) {
  const saved = 'group' in target ? data.lists.items.find((l) => l.value.id === target.group) : undefined;
  const draft = 'group' in target ? listDraftOf(saved?.value, family) : categoryDraft(feed, target.category, target.name, family);
  const includedIn = namesOf(feed.includedIn?.filter((id) => draft.entries.some((e) => e.enabled && e.ref === id)), catalog[family]);
  const notice = [
    t(saved ? 'pfb.list.added.feed' : 'pfb.list.added.feedNew', { name: feed.name }), ...(feed.info ?? []).filter((i) => i.warning).map((i) => i.text),
    ...(includedIn.length > 0 ? [t('pfb.list.added.included', { feeds: names(includedIn) })] : []), ...(!draft.enabled && !saved ? [t('pfb.list.added.permit')] : []),
    ...(feed.permit && draft.action === 'deny' ? [t('pfb.list.added.blocksGood')] : []), ...(!feed.permit && (draft.action === 'permit' || draft.action === 'exempt') ? [t('pfb.list.added.permitsBad')] : []), t('pfb.list.added.review'),
  ];
  return { saved, family, initial: { ...addToList(draft, feed, data.feeds.map((f) => f.value), data.credentials), notice } };
}

// preset is a provider's credentials as the catalog has them, named as pfSense stores them, so its feeds find them.
function preset(id: string, set: PfbCatalogCredentials) {
  return { name: id, description: set.label, fields: set.fields.map((f) => ({ field: f.id, label: f.label })) };
}

function everyLabel(every: string | undefined) {
  return every && pfbEvery.includes(every as PfbEvery) ? t(`pfb.every.${every as PfbEvery}`) : '';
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
  const feeds = data.feeds.filter((f) => f.value.family === family).sort((a, b) => feedTitle(catalog, a.value).localeCompare(feedTitle(catalog, b.value)));
  const shown = feeds.filter(({ value: f }) => (!filter.trim() || matches(f.name, feedTitle(catalog, f), f.description ?? '', f.source ?? '', catalogFeed(catalog, family, f.id)?.source ?? '', f.text ?? '')) && (!onlyFailed || failure(f.id)));
  const found = !filter.trim() && !onlyFailed ? '' : shown.length > 0 ? t('pfb.feeds.showing', { shown: shown.length, count: feeds.length })
    : t(!filter.trim() ? 'pfb.feeds.yoursNoneFailed' : onlyFailed ? 'pfb.feeds.yoursNoFailedMatch' : 'pfb.feeds.yoursNoMatch', { family: familyName[family] });
  const kind = (f: PfbFeed) => (f.kind === 'custom' ? 'custom' : f.catalogFeed ? 'version' : !catalog ? 'unknown' : catalogFeed(catalog, family, f.id) ? 'catalog' : 'own');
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
                // A version at another address is another list, of which the catalog says nothing.
                const known = catalogFeed(catalog, family, f.id) ?? [catalogFeed(catalog, family, f.catalogFeed)].find((x) => x?.source === f.source);
                const used = usedIn(f.id).length > 0;
                const failed = failure(f.id);
                const marks = weakTlsSettings.filter((s) => f[s]);
                const linked = feedAnchor(f.id) === place;
                const checked = feedCheck(status, f.id);
                return (
                  <Table.Tr key={f.id} id={feedAnchor(f.id)} aria-current={linked || undefined} style={linked ? { scrollMarginTop: '8rem', borderInlineStart: '4px solid var(--mantine-primary-color-filled)' } : undefined}>
                    <Table.Td data-label={t('common.name')}>
                      <Group gap="xs" wrap="wrap">
                        {known ? <FeedName feed={known} title={title} shortName={f.name} feeds={catalog?.[family] ?? []}>{title}</FeedName> : <Text size="sm" fw={600} ff="monospace">{title}</Text>}
                        {known?.discontinued && <Badge size="xs" variant="light" color="orange">{t('pfb.feeds.discontinued')}</Badge>}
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
  // Only those that a feed of this page signs in with: others are of DNSBL feeds.
  const named = new Set([...catalog.ipv4, ...catalog.ipv6].map((f) => f.credential));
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
