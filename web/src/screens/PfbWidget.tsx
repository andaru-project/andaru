import { Anchor, Group, Stack, Text } from '@mantine/core';
import { useCallback } from 'react';
import { Link } from 'react-router';
import type { ApiClient } from '../api';
import { useCountdown } from '../changes';
import { t } from '../i18n';
import { endOf, failed, partsDown, state, useUnlocks } from '../pfbState';
import type { Session } from '../types';
import { usePolledResource } from '../useResource';
import { Loaded } from './Loaded';
import { LastUpdate } from './PfbUpdateScreen';

const rows = 5;

interface WidgetProps { api: ApiClient; onSessionLost(): void }

// The dashboard's view of pfBlockerNG: what the Update page opens with, and the addresses that are unlocked now, which are easily forgotten.
export function PfbWidget({ api, session, onSessionLost }: WidgetProps & { session: Session }) {
  const status = usePolledResource(useCallback(() => api.pfbStatus(), [api]), onSessionLost, 10_000);
  return (
    <Stack gap="sm">
      <Loaded resource={status} what={t('pfb.update.what')}>
        {(s) => {
          if (!s.enabled) return <Text size="sm">{t('pfb.update.off.title')}</Text>;
          const down = partsDown(s);
          const failures = s.failures ?? [];
          return (
            <Stack gap={4} align="flex-start">
              {down.length === 0 ? <Text size="sm" fw={600}>{state(s)}</Text> : down.map((part) => <Text size="sm" fw={600} className="error-text" key={part}>{t(`pfb.update.state.${part}Off`)}</Text>)}
              <LastUpdate status={s} />
              {failures.length > 0 && <Anchor component={Link} to="/pfblockerng/update#pfb-failures" size="sm">{failed(failures)}</Anchor>}
            </Stack>
          );
        }}
      </Loaded>
      {session.capabilities.includes('configuration.read') && <OpenUnlocks api={api} onSessionLost={onSessionLost} />}
    </Stack>
  );
}

function OpenUnlocks({ api, onSessionLost }: WidgetProps) {
  const resource = useUnlocks(api, onSessionLost);
  return (
    <Loaded resource={resource} what={t('pfb.unlocks.what')}>
      {({ unlocks: all, queued, sent }) => {
        const unlocks = (all ?? []).filter((u) => u?.address);
        if (unlocks.length === 0 && !queued) return null;
        return (
          <Stack gap={4} align="flex-start">
            <Anchor component={Link} to="/pfblockerng/ip?tab=general#pfb-unlocks" size="sm">{unlocks.length > 0 ? t('dashboard.pfb.unlocked', { count: unlocks.length }) : t('pfb.unlocks.title')}</Anchor>
            {queued && <Text size="sm">{t('pfb.unlocks.queued.title')}</Text>}
            {unlocks.length > 0 && <ul className="plain-list">{unlocks.slice(0, rows).map((u) => <UnlockLine key={u.address} address={u.address} end={endOf(u, sent)} />)}</ul>}
          </Stack>
        );
      }}
    </Loaded>
  );
}

function UnlockLine({ address, end }: { address: string; end: number }) {
  const time = useCountdown(end);
  return <li><Group gap="xs"><Text span size="sm" ff="monospace">{address}</Text><Text span size="sm" c="dimmed" className="tabular">{t('dashboard.pfb.left', { time })}</Text></Group></li>;
}
