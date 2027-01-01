import { Accordion, Anchor, Badge, Button, Group, Menu, NativeSelect, Paper, ScrollArea, SimpleGrid, Stack, Table, Text, TextInput } from '@mantine/core';
import { useState } from 'react';
import { languageName, locale, t } from '../i18n';
import { categoryGroupName, heldBack, storedCredentials, type PfbCatalog, type PfbCatalogCategory, type PfbCatalogFeed } from '../pfbCatalog';
import type { PfbCredentials } from '../pfblockerng';
import type { SavedObject } from '../types';
import { external, names, namesOf } from './catalogText';
import { FeedName } from './FeedInfo';
import { factValues, feedFacts, plain, searchFeeds, sortFeeds, unknownFact, type FeedFact, type FeedOrder } from './feedSearch';

// A group that a feed can be added to: does is what it does, in a word, and feeds are those it has, by the catalog's ID.
export interface FeedGroup { id: string; name: string; enabled: boolean; does?: string; feeds: Array<{ id: string; enabled: boolean }> }

// Where a feed goes: to a group that is there, or to a new one of a name that is free, for the category it was found in.
export type FeedTarget = { group: string } | { name: string; category: PfbCatalogCategory };

interface KnownFeedsProps {
  // The feeds of one kind, those of every kind that the user has by their ID, and the kind's categories and groups.
  feeds: PfbCatalogFeed[];
  have: string[];
  categories: PfbCatalogCategory[];
  groups: FeedGroup[];
  providers: PfbCatalog['credentials'];
  credentials: Array<SavedObject<PfbCredentials>>;
  canWrite: boolean;
  onAdd(feed: PfbCatalogFeed, target: FeedTarget): void;
  onOpenGroup(id: string): void;
  // A provider's credentials are to be entered, or those that are there shown.
  onProvide(id: string): void;
  onCredentials(): void;
}

// KnownFeeds are the feeds of pfBlockerNG's catalog by what they block, each in every one of its categories, with a search.
export function KnownFeeds(props: KnownFeedsProps) {
  const { categories } = props;
  const [query, setQuery] = useState('');
  const [wanted, setWanted] = useState<Partial<Record<FeedFact, string>>>({});
  const [order, setOrder] = useState<FeedOrder>('name');
  const [opened, setOpened] = useState<string[]>([]);
  // What a search or a filter finds is open until it is closed by hand, or something else is looked for.
  const [closed, setClosed] = useState<string[]>([]);

  // A feed that its provider stopped is offered to nobody.
  const offered = props.feeds.filter((f) => !f.discontinued);
  const narrow = plain(query) !== '' || Object.values(wanted).some(Boolean);
  const { found, similar } = searchFeeds(offered, query);
  const shown = sortFeeds(found.filter((f) => feedFacts.every((fact) => !wanted[fact] || factValues(f, fact).includes(wanted[fact]))), order);
  const sections = categories.map((category) => ({ category, feeds: shown.filter((f) => f.categories.includes(category.id)) })).filter((s) => s.feeds.length > 0);
  const open = narrow ? sections.map((s) => s.category.id).filter((id) => !closed.includes(id)) : opened;
  const look = (change: () => void) => { change(); setClosed([]); };

  return (
    <Stack>
      <Text size="sm" c="dimmed" maw={720}>{t('pfb.feeds.help')}</Text>
      <Paper withBorder p="sm">
        <Stack gap="xs">
          <TextInput type="search" label={t('common.search')} placeholder={t('pfb.feeds.searchPlaceholder')} value={query} onChange={(e) => { const { value } = e.currentTarget; look(() => setQuery(value)); }} maw={420} />
          <SimpleGrid cols={{ base: 2, sm: 3, lg: 5 }} spacing="xs" verticalSpacing="xs">
            {feedFacts.map((fact) => {
              const options = factOptions(offered, fact);
              // Not one that every feed answers in the same way.
              return options.length > 1 && (
                <NativeSelect key={fact} size="xs" label={t(`pfb.feeds.fact.${fact}`)} value={wanted[fact] ?? ''} data={[{ value: '', label: t('pfb.feeds.filter.any') }, ...options]}
                  onChange={(e) => { const { value } = e.currentTarget; look(() => setWanted((w) => ({ ...w, [fact]: value }))); }} />
              );
            })}
            <NativeSelect size="xs" label={t('pfb.feeds.sort')} value={order} onChange={(e) => setOrder(e.currentTarget.value as FeedOrder)}
              data={[{ value: 'name', label: t('common.name') }, { value: 'first', label: t('pfb.feeds.sort.first') }]} />
          </SimpleGrid>
          <Text role="status" size="sm" c="dimmed">
            {!narrow ? t('pfb.feeds.count', { count: offered.length }) : shown.length === 0 ? t('pfb.feeds.noMatch')
              : `${similar ? `${t('pfb.feeds.similar')} ` : ''}${t('pfb.feeds.showing', { shown: shown.length, count: offered.length })}`}
          </Text>
        </Stack>
      </Paper>
      <Accordion multiple variant="separated" order={4} styles={{ item: { background: 'var(--mantine-color-body)' } }} value={open} onChange={(now) => (narrow ? setClosed(sections.map((s) => s.category.id).filter((id) => !now.includes(id))) : setOpened(now))}>
        {sections.map(({ category, feeds }) => (
          <Accordion.Item key={category.id} value={category.id}>
            <Accordion.Control>
              <Group gap="xs" wrap="nowrap"><Text fw={600}>{category.label}</Text><Badge miw="fit-content" variant="light" color="gray" aria-label={t('pfb.feeds.count', { count: feeds.length })}>{feeds.length}</Badge></Group>
              <Text size="sm" c="dimmed">{category.description}</Text>
            </Accordion.Control>
            <Accordion.Panel>{open.includes(category.id) && <CategoryTable {...props} category={category} shown={feeds} />}</Accordion.Panel>
          </Accordion.Item>
        ))}
      </Accordion>
    </Stack>
  );
}

// factOptions are what the feeds can be filtered by for a fact, what is not a name of its own last.
function factOptions(feeds: PfbCatalogFeed[], fact: FeedFact) {
  const values = [...new Set(feeds.flatMap((f) => factValues(f, fact)))];
  const last = ['custom', unknownFact];
  return values.map((value) => ({ value, label: factLabel(fact, value) })).sort((a, b) => last.indexOf(a.value) - last.indexOf(b.value) || a.label.localeCompare(b.label));
}

function factLabel(fact: FeedFact, value: string): string {
  if (value === unknownFact) return t('pfb.feeds.unknown');
  if (fact === 'languages') return languageName(value, locale);
  if (fact === 'license') return value === 'custom' ? t('pfb.feeds.license.custom') : value;
  if (fact === 'account') return t(value === 'yes' ? 'pfb.feeds.account.yes' : 'pfb.feeds.account.no');
  return value === 'yes' ? t('pfb.feeds.commercialUse.yes') : value === 'no' ? t('pfb.feeds.commercialUse.no') : value;
}

function CategoryTable({ category, shown, ...rest }: KnownFeedsProps & { category: PfbCatalogCategory; shown: PfbCatalogFeed[] }) {
  return (
    <ScrollArea>
      <Table className="data-table compact" verticalSpacing="xs" aria-label={t('pfb.feeds.table', { category: category.label })}>
        <Table.Thead>
          <Table.Tr>
            <Table.Th miw={260}>{t('pfb.feeds.column.feed')}</Table.Th><Table.Th>{t('pfb.feeds.fact.method')}</Table.Th><Table.Th>{t('pfb.feeds.fact.updated')}</Table.Th><Table.Th>{t('pfb.feeds.fact.first')}</Table.Th>
            <Table.Th>{t('pfb.feeds.fact.license')}</Table.Th><Table.Th>{t('pfb.feeds.fact.commercialUse')}</Table.Th><Table.Th>{t('pfb.feeds.column.lists')}</Table.Th>{rest.canWrite && <Table.Th>{t('common.actions')}</Table.Th>}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>{shown.map((feed) => <FeedRow key={feed.id} {...rest} category={category} feed={feed} />)}</Table.Tbody>
      </Table>
    </ScrollArea>
  );
}

function FeedRow({ feed, feeds, have, category, groups, providers, credentials, canWrite, onAdd, onOpenGroup, onProvide, onCredentials }: KnownFeedsProps & { category: PfbCatalogCategory; feed: PfbCatalogFeed }) {
  const provider = feed.credential ? providers[feed.credential] : undefined;
  const signs = storedCredentials(feed.credential, credentials);
  const held = heldBack(feed, credentials);
  const using = groups.filter((g) => g.feeds.some((f) => f.id === feed.id));
  const others = groups.filter((g) => !using.includes(g));
  const inHad = namesOf(feed.includedIn?.filter((id) => have.includes(id)), feeds);
  const name = categoryGroupName(category.id, groups.map((g) => g.name));
  return (
    <Table.Tr>
      <Table.Td data-label={t('pfb.feeds.column.feed')}>
        <Stack gap={2} align="flex-start">
          <Group gap={4} wrap="wrap">
            <FeedName feed={feed} title={feed.name} shortName={feed.shortName} feeds={feeds}>{feed.website ? <Anchor inherit {...external(feed.website)}>{feed.name}</Anchor> : feed.name}</FeedName>
            {feed.alternativeOf && <Badge size="xs" variant="light" color="gray">{t('pfb.feeds.alternative')}</Badge>}
            {feed.experimental && <Badge size="xs" variant="light" color="orange">{t('pfb.feeds.experimental')}</Badge>}
            {feed.languages?.map((tag) => <Badge key={tag} size="xs" variant="light" color="gray">{languageName(tag, locale)}</Badge>)}
          </Group>
          {inHad.length > 0 && <Text size="xs" c="dimmed">{t('pfb.feeds.have', { feeds: names(inHad) })}</Text>}
          {provider && (
            <>
              <Text size="xs">
                {held?.why === 'fields' ? t('pfb.feeds.held.fields', { credentials: held.credentials, fields: names(held.fields) })
                  : signs ? t('pfb.feeds.signsIn', { provider: provider.label, credentials: signs.value.name }) : t('pfb.feeds.needsCredentials', { provider: provider.label })}
              </Text>
              <Group gap="xs">
                {!signs && provider.register && <Anchor size="xs" {...external(provider.register)}>{t('pfb.feeds.register', { provider: provider.label })}</Anchor>}
                {signs && <Anchor size="xs" component="button" type="button" onClick={onCredentials}>{t('pfb.feeds.seeCredentials')}</Anchor>}
              </Group>
            </>
          )}
        </Stack>
      </Table.Td>
      <Fact label={t('pfb.feeds.fact.method')}>{methodLabel(feed.method)}</Fact>
      <Fact label={t('pfb.feeds.fact.updated')}>{updatedLabel(feed.updateFrequency)}</Fact>
      <Fact oneLine label={t('pfb.feeds.fact.first')} href={feed.firstPublishedUrl}>{feed.firstPublished?.startsWith('<') ? t('pfb.feeds.before', { date: feed.firstPublished.slice(1).trim() }) : feed.firstPublished}</Fact>
      <Fact label={t('pfb.feeds.fact.license')} href={feed.licenseUrl}>{feed.license && factLabel('license', feed.license)}</Fact>
      <Fact label={t('pfb.feeds.fact.commercialUse')}>{feed.commercialUse && factLabel('commercialUse', feed.commercialUse)}</Fact>
      <Table.Td className={using.length > 0 ? 'labelled' : 'no-value'} data-label={t('pfb.feeds.column.lists')}>
        {using.length === 0 ? <Text size="sm" c="dimmed">{t('pfb.feeds.inNone')}</Text> : (
          <Group gap={4}>
            {using.map((g) => {
              const off = !g.enabled ? t('pfb.feeds.listOff') : !g.feeds.some((f) => f.id === feed.id && f.enabled) && t('pfb.feeds.feedOff');
              return (
                <Group key={g.id} gap={4} wrap="wrap">
                  <Button size="compact-xs" variant="light" color={off ? 'gray' : 'blue'} ff="monospace" onClick={() => onOpenGroup(g.id)} aria-label={t(canWrite ? 'pfb.feeds.openList' : 'pfb.feeds.viewList', { name: g.name })}>{g.name}</Button>
                  {off && <Text size="xs" c="dimmed">{off}</Text>}
                </Group>
              );
            })}
          </Group>
        )}
      </Table.Td>
      {canWrite && (
        <Table.Td className="row-actions">
          {!held ? (
            <Menu position="bottom-end" withinPortal>
              <Menu.Target>
                <Button size="compact-xs" variant="default" aria-label={t('pfb.feeds.addNamed', { name: feed.name })}>{t('pfb.feeds.add')}</Button>
              </Menu.Target>
              <Menu.Dropdown mah={320} style={{ overflowY: 'auto' }}>
                <Menu.Item onClick={() => onAdd(feed, { name, category })}>{t('pfb.feeds.toNewList', { name })}</Menu.Item>
                {others.length > 0 && <Menu.Label>{t('pfb.feeds.toLists')}</Menu.Label>}
                {others.map((g) => <Menu.Item key={g.id} onClick={() => onAdd(feed, { group: g.id })} rightSection={<Text size="xs" c="dimmed">{g.does}{!g.enabled && <Text span inherit ms={6}>{t('pfb.feeds.listOff')}</Text>}</Text>}>{g.name}</Menu.Item>)}
              </Menu.Dropdown>
            </Menu>
          ) : held.why === 'credentials' && (
            <Button size="compact-xs" variant="light" onClick={() => onProvide(feed.credential!)} aria-label={t('pfb.feeds.addCredentialsFor', { provider: provider?.label ?? feed.credential! })}>{t('pfb.feeds.addCredentials')}</Button>
          )}
        </Table.Td>
      )}
    </Table.Tr>
  );
}

// Fact is a cell with something known of a feed, a link where the catalog has a page that says so. What is not known says so
// in the table, and takes no line on a phone.
function Fact({ label, href, oneLine, children }: { label: string; href?: string; oneLine?: boolean; children?: string }) {
  if (!children) return <Table.Td className="no-value" data-label={label}><Text size="sm" c="dimmed">{t('pfb.feeds.unknown')}</Text></Table.Td>;
  return <Table.Td className="labelled" data-label={label} style={oneLine ? { whiteSpace: 'nowrap' } : undefined}>{href ? <Anchor size="sm" {...external(href)}>{children}</Anchor> : <Text size="sm">{children}</Text>}</Table.Td>;
}

// methodLabel is how the feed is made. A word that is new in the catalog is shown as it is there.
function methodLabel(method?: string) {
  switch (method) {
    case 'honeypot': return t('pfb.feeds.method.honeypot');
    case 'curated': return t('pfb.feeds.method.curated');
    case 'automatic': return t('pfb.feeds.method.automatic');
    case 'compiled': return t('pfb.feeds.method.compiled');
    default: return method;
  }
}

// updatedLabel is how often its provider updates a feed: irregular, or a duration with one number and one unit.
function updatedLabel(frequency = '') {
  if (frequency === 'irregular') return t('pfb.feeds.updated.irregular');
  const [, time, number, unit] = /^P(T?)(\d+)([MHDW])$/.exec(frequency) ?? [];
  const count = Number(number);
  switch (`${time}${unit}`) {
    case 'TM': return t('pfb.feeds.updated.minutes', { count });
    case 'TH': return t('pfb.feeds.updated.hours', { count });
    case 'D': return t('pfb.feeds.updated.days', { count });
    case 'W': return t('pfb.feeds.updated.weeks', { count });
    case 'M': return t('pfb.feeds.updated.months', { count });
    default: return undefined;
  }
}
