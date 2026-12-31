import { useCallback } from 'react';
import type { ApiClient } from './api';
import { t } from './i18n';
import type { PfbFailure, PfbStatus, PfbUnlock } from './pfblockerng';
import { useResource, useVisiblePoll } from './useResource';

// What pfBlockerNG's own pages and the dashboard say alike.

// result is how the last Update ended: one that succeeded while lists or feeds are still failing did not wholly. Core keeps
// a failure's first time, so one older than the Update is still open after it.
export function result(s: PfbStatus): { key: 'success' | 'failed' | 'skipped' | 'partly' | 'unknown'; color: string } {
  const r = s.update?.result;
  if (r === 'success') return (s.failures ?? []).some(Boolean) ? { key: 'partly', color: 'orange' } : { key: 'success', color: 'green' };
  if (r === 'failed') return { key: 'failed', color: 'red' };
  if (r === 'skipped') return { key: 'skipped', color: 'gray' };
  return { key: 'unknown', color: 'gray' };
}

// state is the sentence that the page and the dashboard open with while both parts of pfBlockerNG run: what goes on, else how the last Update ended.
export function state(s: PfbStatus): string {
  if (s.updating) return t('pfb.update.state.updating');
  if (s.waiting) return t('pfb.update.state.waiting');
  return s.update ? t(`pfb.update.state.${result(s).key}`) : t('pfb.update.last.none');
}

export const partsDown = (s: PfbStatus) => (['core', 'outpost'] as const).filter((part) => !s[part]);

// failed says how much fails now: how many feeds, each of which can fail in two ways at once, when nothing else does.
export function failed(failures: PfbFailure[]): string {
  return failures.every((f) => f.kind === 'feed') ? t('pfb.update.failedFeeds', { count: new Set(failures.map((f) => f.id)).size }) : t('pfb.update.failures', { count: failures.length });
}

// useUnlocks reads the unlocks, and when that was asked: what is left of each is counted from there, so that a slow answer shows
// too little time, never too much. It polls while they are shown.
export function useUnlocks(api: ApiClient, onSessionLost: () => void, shown = true) {
  const resource = useResource(useCallback(async () => {
    const sent = performance.now();
    return { ...await api.pfbUnlocks(), sent };
  }, [api]), onSessionLost);
  useVisiblePoll(resource.refresh, 10_000, shown);
  return resource;
}
export const endOf = (u: PfbUnlock, sent: number) => sent + (Number(u.remainingSeconds) || 0) * 1000;
