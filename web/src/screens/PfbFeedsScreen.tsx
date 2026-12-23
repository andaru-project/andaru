import { Alert, Anchor, Badge, Button, Group, Menu, NativeSelect, Paper, ScrollArea, Stack, Table, Tabs, Text, TextInput, Title } from '@mantine/core';
import { useCallback, useState } from 'react';
import { useSearchParams } from 'react-router';
import type { ApiClient } from '../api';
import { locale, t } from '../i18n';
import {
  feedDraft, fits, foundIn, groupDraft, heldBack, storedCredentials, type PfbCatalog, type PfbCatalogCredentials, type PfbCatalogGroup, type PfbCatalogVariant,
} from '../pfbCatalog';
import { familyName, hasCountryAccess, pfbDefaultSettings, pfbEvery, type PfbCredentials, type PfbEvery, type PfbFamily, type PfbIPList, type PfbListDraft, type PfbScript } from '../pfblockerng';
import type { CatalogArgs } from '../catalogArgs';
import type { OrderedList, SavedObject, Session, Snapshot } from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { PfbListEditor } from './PfbListEditor';
import { CredentialsModal, CredentialsSection } from './PfbScriptsCredentials';

interface PfbFeedsScreenProps { api: ApiClient; session: Session; onSaved(): void; onSessionLost(): void }

type Tab = PfbFamily | 'credentials';
const tabs: Tab[] = ['ipv4', 'ipv6', 'credentials'];

// What a group holds, in Andaru's words, by the catalog's name of it. A group a newer catalog adds has none until it is
// written here: its name and its feeds say what it is.
const groupTexts: Record<string, Extract<keyof CatalogArgs, `pfb.feeds.about.${string}`>> = {
  PRI1: 'pfb.feeds.about.tier1', PRI2: 'pfb.feeds.about.tier2', PRI3: 'pfb.feeds.about.tier3', PRI4: 'pfb.feeds.about.tier4', PRI5: 'pfb.feeds.about.tier5',
  PRI1_6: 'pfb.feeds.about.tier1v6', DoH_IP: 'pfb.feeds.about.doh', DoH_6: 'pfb.feeds.about.doh', SCANNERS: 'pfb.feeds.about.scanners',
  SFS: 'pfb.feeds.about.sfs', SFS_6: 'pfb.feeds.about.sfs', TOR: 'pfb.feeds.about.tor', MAIL: 'pfb.feeds.about.mail', DNS_4: 'pfb.feeds.about.dns',
  DNS_6: 'pfb.feeds.about.dns', Internic_4: 'pfb.feeds.about.root', Internic_6: 'pfb.feeds.about.root', Proxy_IP: 'pfb.feeds.about.proxy',
  Torrent_IP: 'pfb.feeds.about.torrent', VPN_4: 'pfb.feeds.about.vpn', VPN_6: 'pfb.feeds.about.vpn', BlockListDE: 'pfb.feeds.about.blocklistde',
  BlockListDE_6: 'pfb.feeds.about.blocklistde', HoneyPot: 'pfb.feeds.about.honeypot', AWS_4: 'pfb.feeds.about.aws', AWS_6: 'pfb.feeds.about.aws',
  CC_6: 'pfb.feeds.about.cautiousConnect',
};

// Notes of a feed's own, where pfBlockerNG's catalog warns of it, by the variant's name.
const feedNotes: Array<[RegExp, Extract<keyof CatalogArgs, `pfb.feeds.note.${string}`>]> = [
  [/^LB_BL$/, 'pfb.feeds.note.large'], [/^Abuse_Feodo_C2_Agr$/, 'pfb.feeds.note.mistakes'], [/^QFeeds_/, 'pfb.feeds.note.qfeeds'],
];

interface FeedsData {
  lists: OrderedList<PfbIPList>;
  credentials: Array<SavedObject<PfbCredentials>>;
  scripts: Array<SavedObject<PfbScript>>;
  snapshot: Snapshot;
}

// The editor open on a list made of the catalog's feeds, a new one or a saved one with a feed added, unsaved, and what
// the person is told of it.
interface Editing { saved?: SavedObject<PfbIPList>; family: PfbFamily; draft?: PfbListDraft; notice?: string[] }

// external are the attributes of a link out of the page; a mail address opens the mail program, not a tab.
const external = (href: string) => (href.startsWith('mailto:') ? { href } : { href, target: '_blank', rel: 'noopener noreferrer' });
const names = (all: string[]) => new Intl.ListFormat(locale).format(all);

export function PfbFeedsScreen({ api, session, onSaved, onSessionLost }: PfbFeedsScreenProps) {
  const canWrite = session.capabilities.includes('configuration.write');
  // pfBlockerNG › IP links to the credentials as ?tab=credentials.
  const [search] = useSearchParams();
  const [tab, setTab] = useState<Tab>(() => (search.get('tab') === 'credentials' ? 'credentials' : 'ipv4'));
  const [editing, setEditing] = useState<Editing>();
  const [providing, setProviding] = useState<string>();
  const resource = useResource(useCallback(async () => {
    const [lists, scripts, credentials, snapshot] = await Promise.all([api.pfbLists(), api.pfbScripts(), api.pfbCredentials(), api.config()]);
    return { lists, scripts: scripts.items, credentials: credentials.items, snapshot } satisfies FeedsData;
  }, [api]), onSessionLost);
  // The catalog is read on its own: without it, the lists and the credentials are all there.
  const catalog = useResource(useCallback(() => api.pfbCatalog(), [api]), onSessionLost);
  const saved = async () => { onSaved(); await resource.reload(); };

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2}>{t('pfb.feeds.title')}</Title>
          <Text c="dimmed">{t(canWrite ? 'pfb.feeds.intro' : 'pfb.feeds.introView')}</Text>
        </div>
        <Button size="xs" variant="default" loading={resource.loading || catalog.loading} onClick={() => { void resource.reload(); void catalog.reload(); }}>{t('common.refresh')}</Button>
      </Group>
      <Tabs value={tab} onChange={(value) => setTab(tabs.includes(value as Tab) ? value as Tab : 'ipv4')} keepMounted={false}>
        <Tabs.List>
          {(['ipv4', 'ipv6'] as const).map((family) => <Tabs.Tab key={family} value={family}>{familyName[family]}</Tabs.Tab>)}
          <Tabs.Tab value="credentials">{t('pfb.feeds.tab.credentials')}</Tabs.Tab>
        </Tabs.List>
        {(['ipv4', 'ipv6'] as const).map((family) => (
          <Tabs.Panel key={family} value={family} pt="md">
            <Loaded resource={resource} what={t('pfb.ip.what')}>
              {(data) => (
                <Loaded resource={catalog} what={t('pfb.feeds.what')}>
                  {(c) => (
                    <Groups catalog={c} family={family} data={data} canWrite={canWrite}
                      onEdit={setEditing} onProvide={setProviding} onCredentials={() => setTab('credentials')} />
                  )}
                </Loaded>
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
                  <CredentialsSection api={api} items={data.credentials} lists={data.lists.items.map((i) => i.value)} canWrite={canWrite} onChanged={() => void saved()} onSessionLost={onSessionLost} />
                </Paper>
              </Stack>
            )}
          </Loaded>
        </Tabs.Panel>
      </Tabs>
      {editing && resource.data && (
        <PfbListEditor key={editing.saved?.value.id ?? 'new'} api={api} saved={editing.saved} family={editing.family} initial={editing.draft && { draft: editing.draft, notice: editing.notice ?? [] }}
          index={editing.saved ? resource.data.lists.items.findIndex((i) => i.value.id === editing.saved?.value.id) : resource.data.lists.items.length}
          snapshot={resource.data.snapshot} scripts={resource.data.scripts} credentials={resource.data.credentials}
          place={resource.data.snapshot.value.pfblockerng?.ipSettings?.place ?? pfbDefaultSettings.place} countryAccess={hasCountryAccess(resource.data.snapshot.value.pfblockerng?.ipSettings)} readOnly={!canWrite}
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

function Groups({ catalog, family, data, canWrite, onEdit, onProvide, onCredentials }: {
  catalog: PfbCatalog; family: PfbFamily; data: FeedsData; canWrite: boolean;
  onEdit(e: Editing): void; onProvide(id: string): void; onCredentials(): void;
}) {
  const [filter, setFilter] = useState('');
  // The variant chosen of each feed, by group and feed; one a list has is shown first.
  const [chosen, setChosen] = useState(new Map<string, number>());
  const groups = catalog[family];
  const lists = data.lists.items.map((i) => i.value);
  const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (...texts: string[]) => words.every((w) => texts.join(' ').toLowerCase().includes(w));
  const variantOf = (g: PfbCatalogGroup, i: number) => {
    const f = g.feeds[i];
    const at = chosen.get(`${g.name}/${i}`) ?? Math.max(0, f.variants.findIndex((v) => foundIn(v, lists, family).length > 0));
    return f.variants[at] ?? f.variants[0];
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
        const about = groupTexts[g.name];
        const made = canWrite ? groupDraft(g, family, (i) => variantOf(g, i), lists, data.credentials) : undefined;
        // A list of the group's name is opened in its place, unless it has none of the group's feeds and some can be added.
        const named = data.lists.items.find((i) => i.value.family === family && i.value.name === g.name);
        const own = named && (!made?.draft.feeds.length || g.feeds.some((f) => f.variants.some((v) => foundIn(v, [named.value], family).length > 0))) ? named : undefined;
        const notice = made && [
          t('pfb.list.added.group', { group: g.name }),
          ...(made.left.credentials.length > 0 ? [t('pfb.list.added.noCredentials', { feeds: names(made.left.credentials) })] : []),
          ...(made.left.taken.length > 0 ? [t('pfb.list.added.taken', { feeds: names(made.left.taken) })] : []),
          t('pfb.list.added.review'),
        ];
        return (
          <Paper key={g.name} withBorder p="md" component="section" aria-labelledby={`pfb-group-${family}-${g.name}`}>
            <Stack gap="xs">
              <Group justify="space-between" align="flex-start" wrap="wrap" gap="xs">
                <Stack gap={2}>
                  <Group gap="xs" wrap="wrap">
                    <Title order={3} size="h5" ff="monospace" id={`pfb-group-${family}-${g.name}`}>{g.name}</Title>
                    {g.discontinued && <Badge variant="light" color="gray">{t('pfb.feeds.discontinued')}</Badge>}
                  </Group>
                  {about && <Text size="sm" c="dimmed">{t(about)}</Text>}
                  <Group gap="xs" wrap="wrap">
                    <Text size="xs" c="dimmed">{t('pfb.feeds.suggested')}</Text>
                    <Badge size="sm" variant="light" color={g.action === 'permit' ? 'green' : 'red'}>{t(`pfb.action.${g.action}`)}</Badge>
                    {everyLabel(g.every) && <Text size="xs" c="dimmed">{everyLabel(g.every)}</Text>}
                  </Group>
                  {feeds.length < g.feeds.length && <Text size="xs" c="dimmed">{t('pfb.feeds.showing', { shown: feeds.length, count: g.feeds.length })}</Text>}
                </Stack>
                {own ? (
                  <Button size="xs" variant="default" onClick={() => onEdit({ saved: own, family })}>{t(canWrite ? 'pfb.feeds.openList' : 'pfb.feeds.viewList', { name: own.value.name })}</Button>
                ) : made && (
                  <Stack gap={2} align="flex-end">
                    <Button size="xs" disabled={made.draft.feeds.length === 0} onClick={() => onEdit({ family, draft: made.draft, notice })}>{t('pfb.feeds.addGroup')}</Button>
                    {made.draft.feeds.length === 0 && <Text size="xs" c="dimmed">{t(made.left.credentials.length > 0 ? 'pfb.feeds.nothing.credentials' : made.left.taken.length > 0 ? 'pfb.feeds.nothing.taken' : 'pfb.feeds.nothing.discontinued')}</Text>}
                  </Stack>
                )}
              </Group>
              <ScrollArea>
                <Table className="data-table" verticalSpacing="xs" aria-label={t('pfb.feeds.table', { group: g.name })}>
                  <Table.Thead><Table.Tr><Table.Th>{t('pfb.feeds.column.feed')}</Table.Th><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.feeds.column.lists')}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {feeds.map(({ f, i }) => (
                      <FeedRow key={`${f.provider}/${i}`} catalog={catalog} group={g} feed={i} variant={variantOf(g, i)} family={family} data={data} canWrite={canWrite}
                        onChoose={(n) => setChosen((m) => new Map(m).set(`${g.name}/${i}`, n))} onEdit={onEdit} onProvide={onProvide} onCredentials={onCredentials} />
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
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
  const found = f.variants.flatMap((v) => foundIn(v, lists, family).map((x) => ({ ...x, variant: v.name })));
  const set = variant.credential ? catalog.credentials[variant.credential] : undefined;
  const provider = set?.label ?? '';
  // What a list's feed signs in with is its own; a feed not in a list will sign in with the provider's saved credentials.
  const first = found.find((x) => x.variant === variant.name);
  const signs = first ? data.credentials.find((c) => c.value.id === first.list.feeds?.[first.feed]?.credential) : storedCredentials(variant.credential, data.credentials);
  const held = heldBack(f, variant, family, lists, data.credentials);
  const note = feedNotes.find(([name]) => name.test(variant.name))?.[1];
  const familyLists = data.lists.items.filter((i) => i.value.family === family);
  const scriptName = (id: string) => data.scripts.find((s) => s.value.id === id)?.value.name ?? id;
  const add = (saved?: SavedObject<PfbIPList>) => onEdit({
    saved, family, draft: feedDraft(group, family, variant, saved?.value, lists, data.credentials),
    notice: [t(saved ? 'pfb.list.added.feed' : 'pfb.list.added.feedNew', { name: variant.name }), t('pfb.list.added.review')],
  });
  return (
    <Table.Tr>
      <Table.Td data-label={t('pfb.feeds.column.feed')}>
        <Text size="sm" fw={600}>{f.website ? <Anchor {...external(f.website)} inherit>{f.provider}</Anchor> : f.provider}</Text>
        {f.discontinued && <Badge size="xs" variant="light" color="gray">{t('pfb.feeds.discontinued')}</Badge>}
        {variant.script && <Text size="xs" c="dimmed">{t('pfb.feeds.script', { script: variant.script })}</Text>}
        {note && <Text size="xs" className="warning-text">{t(note)}</Text>}
        {set && (
          <Stack gap={0}>
            <Text size="xs">
              {held?.why === 'fields' ? t('pfb.feeds.held.fields', { credentials: held.credentials, fields: names(held.fields) })
                : signs ? t('pfb.feeds.signsIn', { provider, credentials: signs.value.name }) : first ? t('pfb.feeds.foundWithout', { list: first.list.name, provider }) : t('pfb.feeds.needsCredentials', { provider })}
            </Text>
            <Group gap="xs">
              {set.register && <Anchor size="xs" {...external(set.register)}>{t('pfb.feeds.register', { provider })}</Anchor>}
              {signs && <Anchor size="xs" component="button" type="button" onClick={onCredentials}>{t('pfb.feeds.seeCredentials')}</Anchor>}
            </Group>
          </Stack>
        )}
      </Table.Td>
      <Table.Td data-label={t('common.name')}>
        {f.variants.length > 1 ? (
          <NativeSelect size="xs" aria-label={t('pfb.feeds.variant', { provider: f.provider })} classNames={{ input: 'mono-input' }} value={String(f.variants.indexOf(variant))}
            data={f.variants.map((v, n) => ({ value: String(n), label: v.name }))} onChange={(e) => onChoose(Number(e.currentTarget.value))} />
        ) : <Text size="sm" ff="monospace">{variant.name}</Text>}
      </Table.Td>
      <Table.Td data-label={t('pfb.feeds.column.lists')}>
        {found.length === 0 ? <Text size="sm" c="dimmed">{t('pfb.feeds.inNone')}</Text> : (
          <Stack gap={2}>
            {found.map((x) => {
              const item = data.lists.items.find((i) => i.value.id === x.list.id);
              const off = !x.list.enabled || x.list.feeds?.[x.feed]?.state === 'disabled';
              return (
                <Group key={`${x.list.id}/${x.feed}`} gap={4} wrap="wrap">
                  <Button size="compact-xs" variant="light" color={off ? 'gray' : 'blue'} ff="monospace" onClick={() => onEdit({ saved: item, family })}
                    aria-label={t('pfb.feeds.openFound', { list: x.list.name })}>{x.list.name}</Button>
                  {f.variants.length > 1 && <Text size="xs" c="dimmed" ff="monospace">{x.variant}</Text>}
                  {!x.list.enabled ? <Text size="xs" c="dimmed">{t('pfb.feeds.listOff')}</Text> : off && <Text size="xs" c="dimmed">{t('pfb.feeds.feedOff')}</Text>}
                  {x.scheme && <Text size="xs" className="warning-text">{t('pfb.feeds.scheme')}</Text>}
                </Group>
              );
            })}
          </Stack>
        )}
      </Table.Td>
      {canWrite && (
        <Table.Td>
          <Group gap="xs" wrap="wrap">
            <Menu position="bottom-end" withinPortal>
              <Menu.Target>
                <Button size="compact-xs" variant="default" disabled={Boolean(held)} aria-label={t('pfb.feeds.addNamed', { name: variant.name })}>{t('pfb.feeds.add')}</Button>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Item onClick={() => add()}>{t('pfb.feeds.toNewList')}</Menu.Item>
                {familyLists.length > 0 && <Menu.Label>{t('pfb.feeds.toList')}</Menu.Label>}
                {familyLists.map((i) => {
                  const fit = fits(i.value, variant);
                  const why = i.value.script ? t('pfb.feeds.listScript', { script: scriptName(i.value.script) }) : t('pfb.feeds.listNoScript');
                  return (
                    <Menu.Item key={i.value.id} disabled={!fit} onClick={() => add(i)}>
                      <Text size="sm" ff="monospace">{i.value.name}</Text>
                      {!fit && <Text size="xs" c="dimmed">{why}</Text>}
                    </Menu.Item>
                  );
                })}
              </Menu.Dropdown>
            </Menu>
            {held?.why === 'credentials' && (
              <Button size="compact-xs" variant="light" onClick={() => onProvide(variant.credential!)} aria-label={t('pfb.feeds.addCredentialsFor', { provider })}>{t('pfb.feeds.addCredentials')}</Button>
            )}
          </Group>
          {(held?.why === 'found' || held?.why === 'taken') && <Text size="xs" c="dimmed">{t(`pfb.feeds.held.${held.why}`, { list: held.list, name: variant.name })}</Text>}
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
          <Table className="data-table" verticalSpacing="xs" aria-label={t('pfb.feeds.providers.title')}>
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
                    <Table.Td data-label={t('pfb.credentials.fields')}><Text size="sm">{names(set.fields.map((f) => f.label))}</Text></Table.Td>
                    <Table.Td data-label={t('pfb.feeds.providers.state')}>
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
