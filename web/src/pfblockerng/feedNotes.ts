import { t } from '../i18n';
import { feedTitle, knownAs, type PfbCatalog, type PfbCatalogFeed } from '../pfbCatalog';
import type { PfbFeed } from '../pfblockerng';
import { names } from './catalogText';

// feedNotes is what there is to know of a feed of the catalog that is in a group, as its entry ref: the catalog's warnings,
// and which feeds of the group have its entries too.
export function feedNotes(catalog: PfbCatalog | undefined, known: PfbCatalogFeed, ref: string, entries: Array<{ ref: string; enabled: boolean }>, feedOf: (id: string) => PfbFeed | undefined): string[] {
  const warnings = (known.info ?? []).filter((i) => i.warning).map((i) => i.text);
  if (!entries.some((e) => e.ref === ref && e.enabled)) return warnings;
  // Another entry with the same list has its entries too.
  const includedIn = entries.filter((e) => e.enabled && e.ref !== ref).flatMap((e) => {
    const feed = feedOf(e.ref);
    const other = feed && knownAs(catalog, feed);
    return other && !other.discontinued && (other.id === known.id || known.includedIn?.includes(other.id)) ? [feedTitle(catalog, feed)] : [];
  });
  return [...warnings, ...(includedIn.length > 0 ? [t('pfb.list.added.included', { feeds: names(includedIn) })] : [])];
}
