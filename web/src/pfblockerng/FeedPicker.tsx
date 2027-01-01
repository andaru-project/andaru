import { Group, Select, Text } from '@mantine/core';
import { useState } from 'react';
import { t } from '../i18n';
import { catalogFeed, catalogFeeds, heldBack, type PfbCatalog, type PfbCatalogFeed } from '../pfbCatalog';
import type { PfbCredentials, PfbFeed, PfbKind } from '../pfblockerng';
import { ReloadButton } from '../screens/ReloadButton';
import type { SavedObject } from '../types';
import type { Resource } from '../useResource';

// FeedPicker offers what can still be put in a group: the feeds that are there, and those of the catalog that are not yet. One
// that cannot download without credentials is shown, and says so. known is the feed of the catalog, when it is one to add.
export function FeedPicker({ family, feeds, held, catalog, credentials, onPick }: {
  family: PfbKind; feeds: PfbFeed[]; held(id: string): boolean; catalog: Resource<PfbCatalog>; credentials: Array<SavedObject<PfbCredentials>>; onPick(id: string, known?: PfbCatalogFeed): void;
}) {
  const [search, setSearch] = useState('');
  // Either name finds a feed: the long one, and the short one, which the logs have.
  const named = (feed: string, name: string) => (feed === name ? name : t('pfb.list.pick.named', { feed, name }));
  const nameOf = (known: PfbCatalogFeed) => named(known.name, known.shortName);
  const offered = catalogFeeds(catalog.data, family).flatMap((known) => {
    const back = heldBack(known, credentials);
    if (held(known.id) || back?.why === 'discontinued' || feeds.some((f) => f.id === known.id)) return [];
    const label = back?.why === 'fields' ? t('pfb.list.pick.needsField', { feed: nameOf(known), credentials: back.credentials, fields: back.fields.join(', '), place: t('pfb.page.feedsCredentials') })
      : back ? t('pfb.list.pick.needsCredentials', { feed: nameOf(known), place: t('pfb.page.feedsCredentials') }) : nameOf(known);
    return [{ value: known.id, label, disabled: Boolean(back), known }];
  });
  return (
    <>
      <Select label={t('pfb.list.pick')} description={t('pfb.list.pickHelp')} placeholder={t('common.search')} searchable value={null} nothingFoundMessage={t('pfb.list.pick.none')} maxDropdownHeight={320}
        // While no feed is highlighted, Enter would save the form around it.
        onKeyDown={(e) => { if (e.key === 'Enter') e.preventDefault(); }}
        searchValue={search} onSearchChange={setSearch}
        onChange={(id) => { setSearch(''); if (id) onPick(id, offered.find((o) => o.value === id)?.known); }}
        data={[
          { group: t('pfb.feeds.yours'), items: feeds.filter((f) => !held(f.id)).map((f) => ({ value: f.id, label: named(catalogFeed(catalog.data, family, f.id)?.name ?? f.name, f.name) })) },
          { group: t('pfb.feeds.known'), items: offered.map(({ value, label, disabled }) => ({ value, label, disabled })) },
        ].filter((g) => g.items.length > 0)} />
      {catalog.error && (
        <Group gap="xs">
          <Text size="xs" className="error-text" role="alert">{t('pfb.feeds.catalogMissing')}</Text>
          <ReloadButton size="compact-xs" resource={catalog}>{t('pfb.countries.retry')}</ReloadButton>
        </Group>
      )}
    </>
  );
}
