import { locale, t } from '../i18n';
import type { SavedList } from '../types';

export const byName = <T extends { name: string }>({ items }: SavedList<T>) => items.toSorted((a, b) => a.value.name.localeCompare(b.value.name, locale));
export const listed = (items: string[]) => new Intl.ListFormat(locale).format(items);

// listErrors is what the engine said about the entries of the list at path, each after the entry it is about.
export function listErrors(errors: Map<string, string>, path: string, entries: string[]) {
  return [...errors].flatMap(([at, message]) => {
    if (at === path) return [message];
    const [list, index] = at.split('/');
    return list === path ? [t('pfb.entryError', { entry: entries[Number(index)] ?? '', message })] : [];
  }).join(' ');
}

// without leaves the errors of these lists out, which change.
export const without = (errors: Map<string, string>, ...lists: string[]) => new Map([...errors].filter(([path]) => !lists.includes(path.split('/')[0])));
