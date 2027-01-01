import { t } from '../i18n';

// The categories of the blacklists of Université Toulouse Capitole, as Core has them (ut1_global_usage), by name.
const names = [
  'adult', 'agressif', 'arjel', 'associations_religieuses', 'astrology', 'audio_video', 'bank', 'bitcoin', 'blog', 'celebrity', 'chat', 'child', 'cleaning', 'cooking', 'dangerous_material', 'dating', 'ddos', 'dialer',
  'download', 'drogue', 'educational_games', 'filehosting', 'financial', 'forums', 'gambling', 'games', 'hacking', 'jobsearch', 'lingerie', 'liste_bu', 'malware', 'manga', 'marketingware', 'mixed_adult', 'mobile_phone',
  'phishing', 'press', 'publicite', 'radio', 'reaffected', 'redirector', 'remote_control', 'sect', 'sexual_education', 'shopping', 'shortener', 'social_networks', 'sports', 'strict_redirector', 'strong_redirector',
  'translation', 'tricheur', 'update', 'warez', 'webmail',
] as const;
const provider = 'ut1/';

// categoryName is what the user calls a category, or its ID for one that is not known here.
export function categoryName(ref: string): string {
  const name = names.find((n) => provider + n === ref);
  return name ? t(`pfb.dns.category.${name}`) : ref;
}

// categories are the known ones, by what the user calls them.
export const categories = () => names.map((n) => ({ value: provider + n, label: categoryName(provider + n) })).sort((a, b) => a.label.localeCompare(b.label));
