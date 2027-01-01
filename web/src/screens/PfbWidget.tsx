import { Anchor, Group, Stack, Text } from '@mantine/core';
import { useCallback } from 'react';
import { Link } from 'react-router';
import type { ApiClient } from '../api';
import { useSecondsLeft } from '../changes';
import { locale, t } from '../i18n';
import { endOf, failed, partsDown, state, useUnlocks } from '../pfbState';
import { formatTimestamp, useTimeZone } from '../timezone';
import type { Session } from '../types';
import { usePolledResource } from '../useResource';
import { Address } from './Address';
import { Loaded } from './Loaded';
import { CrowdSecOn } from './PfbSettingsForm';
import { LastUpdate } from './PfbUpdateScreen';

interface WidgetProps { api: ApiClient; onSessionLost(): void }

// The dashboard's view of pfBlockerNG: what the Update page opens with, and the addresses that are unlocked now, which are easily
// forgotten. An account may be allowed to read only one of the two.
export function PfbWidget({ api, session, onSessionLost }: WidgetProps & { session: Session }) {
  const [canReadStatus, canReadConfig] = ['status.read', 'configuration.read'].map((c) => session.capabilities.includes(c));
  return (
    <Stack gap="sm">
      {canReadStatus && <LastState api={api} onSessionLost={onSessionLost} links={canReadConfig} />}
      {canReadConfig && <OpenUnlocks api={api} alone={!canReadStatus} onSessionLost={onSessionLost} />}
    </Stack>
  );
}

function LastState({ api, onSessionLost, links }: WidgetProps & { links: boolean }) {
  const timeZone = useTimeZone();
  const status = usePolledResource(useCallback(() => api.pfbStatus(), [api]), onSessionLost, 10_000);
  return (
    <Loaded resource={status} what={t('pfb.update.what')}>
      {(s) => {
        if (!s.enabled) return <Stack gap={4}><Text size="sm">{t('pfb.update.off.title')}</Text>{s.crowdsec && <Text size="sm"><CrowdSecOn link={links} /></Text>}</Stack>;
        const down = partsDown(s);
        const failures = s.failures ?? [];
        return (
          <Stack gap={4} align="flex-start">
            {down.length === 0 ? <Text size="sm" fw={600}>{state(s)}</Text> : down.map((part) => <Text size="sm" fw={600} className="error-text" key={part}>{t(`pfb.update.state.${part}Off`)}</Text>)}
            {/* The sentence above is about the last Update, unless a change waits or a part is down. */}
            {down.length > 0 || (s.waiting && !s.updating) ? <LastUpdate status={s} /> : s.update && <Text size="sm" c="dimmed">{t('dashboard.pfb.started', { time: formatTimestamp(s.update.startedAt, timeZone) })}</Text>}
            {failures.length > 0 && <Anchor component={Link} to="/pfblockerng/update#pfb-failures" size="sm">{failed(failures)}</Anchor>}
          </Stack>
        );
      }}
    </Loaded>
  );
}

function OpenUnlocks({ api, alone, onSessionLost }: WidgetProps & { alone: boolean }) {
  const resource = useUnlocks(api, onSessionLost);
  return (
    <Loaded resource={resource} what={t('pfb.unlocks.what')}>
      {({ enabled, unlocks: all, queued, sent }) => {
        const unlocks = (all ?? []).filter((u) => u?.address);
        if (unlocks.length === 0 && !queued) return alone && !resource.error ? <Text size="sm">{t(enabled ? 'pfb.unlocks.none' : 'pfb.unlocks.off')}</Text> : null;
        return (
          <Stack gap={4}>
            {/* While the last change is not finished, an address in the list may still be blocked. */}
            <Anchor component={Link} to="/pfblockerng/ip?tab=general#pfb-unlocks" size="sm" style={{ alignSelf: 'flex-start' }}>{!queued ? t('dashboard.pfb.unlocked', { count: unlocks.length }) : t('pfb.unlocks.title')}</Anchor>
            {queued && <Text size="sm">{t('pfb.unlocks.queued.title')}</Text>}
            {unlocks.length > 0 && <ul className="plain-list">{unlocks.map((u) => <UnlockLine key={u.address} address={u.address} end={endOf(u, sent)} />)}</ul>}
          </Stack>
        );
      }}
    </Loaded>
  );
}

function UnlockLine({ address, end }: { address: string; end: number }) {
  const seconds = useSecondsLeft(end) ?? 0;
  // One unit, rounded down, so that it never shows time that is not left.
  const [value, unit] = seconds < 60 ? [seconds, 'second'] : seconds < 3600 ? [seconds / 60, 'minute'] : [seconds / 3600, 'hour'];
  const time = new Intl.NumberFormat(locale, { style: 'unit', unit, unitDisplay: 'long' }).format(Math.floor(value));
  return <li><Group gap="xs" justify="space-between"><Address value={address} /><Text span size="sm" c="dimmed" className="tabular">{t('dashboard.pfb.left', { time })}</Text></Group></li>;
}
