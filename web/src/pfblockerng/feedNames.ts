import { useCallback, useMemo } from 'react';
import type { ApiClient } from '../api';
import { withoutFamily } from '../firewallLog';
import { t } from '../i18n';
import { feedTitle } from '../pfbCatalog';
import { countryName } from '../pfbCountries';
import type { PfbFeed } from '../pfblockerng';
import { useResource } from '../useResource';

// What the user calls each feed, by Core's name of it, such as ET_Block_v4, or of a DNS feed Easy. The catalog is read on its own, as a Core that
// hangs holds it up for 10 s; until then a feed has its own name.
export function useFeedNames(api: ApiClient, feeds: PfbFeed[] | undefined, onSessionLost: () => void): Map<string, string> {
  const catalog = useResource(useCallback(async () => (feeds?.length ? api.pfbCatalog() : undefined), [api, feeds]), onSessionLost).data;
  return useMemo(() => new Map(feeds?.map((feed) => [feed.family === 'dns' ? feed.name : `${feed.name}_${feed.family.replace('ip', '')}`, feedTitle(catalog, feed)])), [catalog, feeds]);
}

// What of a group holds an address: a feed, or a country or an AS number, which the engine names country_NL and asn_AS64496
// for Core, with _ after it where a feed has that name.
function holder(name: string, feeds: Map<string, string>) {
  const own = withoutFamily(name);
  const [, kind, ref] = (!feeds.has(name) && /^(country|asn)_([A-Z0-9]+)_*$/.exec(own)) || [];
  if (kind) return kind === 'asn' ? ref : t('logs.packet.country', { country: countryName(ref) });
  return t('logs.packet.feed', { feed: feeds.get(name) ?? own });
}

// The same with the entry of it that holds the address, if that is known.
export function holderText(name: string, entry: string | undefined, feeds: Map<string, string>) {
  const held = holder(name, feeds);
  return entry ? t('logs.packet.entry', { held, entry }) : held;
}
