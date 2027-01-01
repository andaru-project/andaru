import { t } from './i18n';

export const packetActions: Record<string, { label(): string; color: string }> = {
  drop: { label: () => t('logs.packet.blocked'), color: 'gray' },
  reject: { label: () => t('logs.packet.rejected'), color: 'gray' },
  accept: { label: () => t('logs.packet.allowed'), color: 'green' },
  translate: { label: () => t('logs.packet.redirected'), color: 'blue' },
  match: { label: () => t('logs.packet.matched'), color: 'gray' },
};

// The name of a feed or a group without the family that Core's name of it ends with.
export const withoutFamily = (name: string) => name.replace(/_v[46]$/, '');
// The name of a group that is known by its set, such as pfB_Abuse_v4.
export const groupOfSet = (set: string) => withoutFamily(set).replace(/^pfB_/, '');

export const logFilterNames = ['action', 'address', 'port', 'rule'] as const;
// The filters that are on, as the engine takes them.
export type LogFilters = Partial<Record<(typeof logFilterNames)[number], string>>;
