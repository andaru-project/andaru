import { useCallback, useState } from 'react';
import { t } from './i18n';
import { pfbClasses } from './pfblockerng';
import { isDynamicAddressAlias, type AliasSearchItem, type PfbBlocks, type Snapshot } from './types';

export const minAliasRefreshSeconds = 60;
export const maxAliasRefreshSeconds = 86400;
export const defaultUrlRefreshSeconds = 3600;
export const defaultHostnamesRefreshSeconds = 300;
export const maxAliasHostnames = 20;

const controlOrFormatChars = /[\p{Cc}\p{Cf}]/u;
const urlCharLimit = 2048;
const hostnameCharLimit = 253;
const dnsHostnamePattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

export function isInsecureHttpUrl(raw: string): boolean {
  return /^http:\/\//i.test(raw.trim());
}

// Matches internal/config.aliasURL: https or http, non-empty host, optional port 1..65535, no userinfo/whitespace/control/format chars.
export function validateAliasUrl(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return t('aliases.url.required');
  if (trimmed.length > urlCharLimit) return t('aliases.url.tooLong', { limit: urlCharLimit });
  if (controlOrFormatChars.test(trimmed) || /\s/.test(trimmed)) return t('aliases.url.invalid');
  const match = /^https?:\/\/([^/?#\\@]+)(?:[/?#].*)?$/i.exec(trimmed);
  if (!match || match[1].endsWith(':') || /%(?![0-9a-fA-F]{2})/.test(trimmed)) {
    return t('aliases.url.invalid');
  }
  const authority = match[1];
  const portMatch = authority.startsWith('[')
    ? /^\[[^\]]+\](?::(\d+))?$/.exec(authority)
    : /^[^:]+(?::(\d+))?$/.exec(authority);
  if (!portMatch) return t('aliases.url.invalid');
  if (portMatch[1] !== undefined) {
    const port = Number(portMatch[1]);
    if (port < 1 || port > 65535) return t('aliases.url.invalid');
  }
  try {
    const parsed = new URL(trimmed);
    if (!parsed.hostname || /^\.+$/.test(parsed.hostname) || parsed.hostname.includes('..')) {
      return t('aliases.url.invalid');
    }
  } catch {
    return t('aliases.url.invalid');
  }
  return undefined;
}

function isNumericResolverLabel(label: string): boolean {
  if (/^\d+$/.test(label)) return true;
  if (/^0x[0-9a-f]+$/.test(label)) return BigInt(label) <= 0xffffffffffffffffn;
  return false;
}

// Matches internal/config validatePolicy hostnames rules: valid DNS name (no trailing dot), not an IP,
// and last label is not a decimal or 0x-prefixed hex integer (such as 127.1 or 0x7f.1).
export function validateAliasHostname(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return t('aliases.hostname.invalid');
  if (trimmed.length > hostnameCharLimit) return t('aliases.hostname.tooLong', { limit: hostnameCharLimit });
  const lower = trimmed.toLowerCase();
  if (!dnsHostnamePattern.test(lower)) {
    return t('aliases.hostname.invalid');
  }
  const labels = lower.split('.');
  if (isNumericResolverLabel(labels[labels.length - 1])) {
    return t('aliases.hostname.invalid');
  }
  return undefined;
}

export function normalizeAliasHostnames(raw: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const clean = item.trim().toLowerCase();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

export function validateAliasHostnames(raw: string[]): string | undefined {
  const trimmed = raw.map((item) => item.trim()).filter(Boolean);
  if (trimmed.length === 0) return t('aliases.hostnames.required');
  if (trimmed.length > maxAliasHostnames) return t('aliases.hostnames.tooMany', { limit: maxAliasHostnames });
  const seen = new Set<string>();
  for (const name of trimmed) {
    const err = validateAliasHostname(name);
    if (err) return err;
    const key = name.toLowerCase();
    if (seen.has(key)) return t('aliases.hostnames.duplicate');
    seen.add(key);
  }
  return undefined;
}

export function validateAliasRefreshSeconds(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) {
    return t('aliases.refresh.invalid', { min: minAliasRefreshSeconds, max: maxAliasRefreshSeconds });
  }
  const value = Number(trimmed);
  if (value < minAliasRefreshSeconds || value > maxAliasRefreshSeconds) {
    return t('aliases.refresh.invalid', { min: minAliasRefreshSeconds, max: maxAliasRefreshSeconds });
  }
  return undefined;
}

// Formats a refresh interval (60..86400 seconds) accurately using the largest non-zero units.
export function formatRefreshInterval(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  const parts: string[] = [];
  if (days > 0) parts.push(t('aliases.refresh.days', { count: days }));
  if (hours > 0) parts.push(t('aliases.refresh.hours', { count: hours }));
  if (minutes > 0) parts.push(t('aliases.refresh.minutes', { count: minutes }));
  if (secs > 0 || parts.length === 0) parts.push(t('aliases.refresh.seconds', { count: secs }));
  return parts.join(' ');
}

// listLabel is a pfBlockerNG list's name with what it is: it looks like an alias otherwise, and an IPv4 and an IPv6 list may
// share a name.
export const listLabel = (name: string, family: 'ipv4' | 'ipv6' | undefined) => (family ? t('aliases.list.named', { name, list: t(`aliases.list.${family}`) }) : name);

// ruleLists are pfBlockerNG's lists by what a rule names them by, and its combined lists. A rule may take those that are
// offered; the others are there for their names.
export const ruleLists = (snapshot: Pick<Snapshot, 'value'>) => {
  const pfb = snapshot.value.pfblockerng;
  // A combined list is made while it is chosen and pfBlockerNG runs, which it does with a list on, or a DNS
  // setting or policy that blocks by itself.
  const blocks = (x?: PfbBlocks) => Boolean(x && (x.tldAllow || (x.idn ?? 'off') !== 'off' || x.safeSearch || (x.youtube ?? 'off') !== 'off' || x.blockDoh));
  const runs = [...(pfb?.ipLists ?? []), ...(pfb?.dnsLists ?? [])].some((l) => l.enabled)
    || blocks(pfb?.dnsSettings) || Boolean(pfb?.policies?.some((p) => p.enabled && blocks(p)));
  return [
    ...(pfb?.ipLists ?? []).map(({ id, name, family, enabled, action }) => ({ id, name: listLabel(name, family), kind: 'list' as const, offered: enabled && action === 'alias' })),
    ...pfbClasses.map((list) => ({ id: `combined:${list}`, name: t(`aliases.list.combined.${list}`), kind: 'list' as const, offered: runs && Boolean(pfb?.ipSettings?.combined?.includes(list)) })),
  ];
};

// aliasListLabel is what a found address alias or list is called: a combined list by its ID, as the engine gives it no name to show.
export const aliasListLabel = ({ id, name, family }: { id: string; name: string; family?: 'ipv4' | 'ipv6' | '' }) => {
  const combined = pfbClasses.find((c) => id === `combined:${c}`);
  return combined ? t(`aliases.list.combined.${combined}`) : listLabel(name, family || undefined);
};

export function useDynamicAliasTracker(addressById: Map<string, { kind?: string }>) {
  const [resolvedDynamic, setResolvedDynamic] = useState<Map<string, boolean>>(() => new Map());
  const onItemsResolved = useCallback((items: AliasSearchItem[]) => {
    if (items.length === 0) return;
    setResolvedDynamic((prev) => {
      let changed = false;
      for (const item of items) {
        if (prev.get(item.id) !== isDynamicAddressAlias(item)) {
          changed = true;
          break;
        }
      }
      if (!changed) return prev;
      const next = new Map(prev);
      for (const item of items) next.set(item.id, isDynamicAddressAlias(item));
      return next;
    });
  }, []);
  const isDynamicId = (id: string) => resolvedDynamic.get(id) ?? isDynamicAddressAlias(addressById.get(id));
  return { onItemsResolved, isDynamicId };
}
