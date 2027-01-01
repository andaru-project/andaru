import { locale } from '../i18n';
import type { PfbCatalogFeed } from '../pfbCatalog';

// external are the attributes of a link out of the page; a mail address opens the mail program, not a tab.
export const external = (href: string) => (href.startsWith('mailto:') ? { href } : { href, target: '_blank', rel: 'noopener noreferrer' });

// names are names as a list in a sentence.
export const names = (all: string[]) => new Intl.ListFormat(locale).format(all);

// namesOf are the names of the feeds with the IDs, of those that the catalog still offers.
export const namesOf = (ids: string[] | undefined, feeds: PfbCatalogFeed[]) => feeds.filter((f) => !f.discontinued && ids?.includes(f.id)).map((f) => f.name);
