// SPDX-License-Identifier: AGPL-3.0-or-later
import { Stack } from '@mantine/core';
import { useState } from 'react';
import { AppFrame, type NavGroup } from '../AppFrame';
import { t } from '../i18n';
import { FleetWorkspace } from './FleetWorkspace';

interface ShellProps {
  /** Without it, the account menu has no sign out: the server needs no token. */
  onSignOut?: () => void;
  onSessionLost(): void;
}

const pageTitles: Record<string, string> = {
  '/': t('netplane.shell.overview'),
  '/network/topology': t('page.network.topology'),
  '/network/vlans': t('page.network.vlans'),
  '/network/vlans/flow': t('page.network.vlans.flow'),
  '/network/devices': t('page.network.devices'),
  '/network/clients': t('page.network.clients'),
  '/network/diagnostics': t('page.network.diagnostics'),
};

// Andaru's network and diagnostics branches, without the pages of the box Andaru runs on.
const groups: NavGroup[] = [
  {
    label: t('nav.group.network'),
    items: [
      { to: '/network/topology', label: t('nav.network.topology') },
      { to: '/network/vlans', label: t('nav.network.vlans') },
      { to: '/network/vlans/flow', label: t('nav.network.vlans.flow') },
      { to: '/network/devices', label: t('nav.network.devices') },
      { to: '/network/clients', label: t('nav.network.clients') },
    ],
  },
  { label: t('nav.group.diagnostics'), items: [{ to: '/network/diagnostics', label: t('nav.network.diagnostics') }] },
];

export function Shell({ onSignOut, onSessionLost }: ShellProps) {
  const [connected, setConnected] = useState(true);
  return (
    <AppFrame
      product="Netplane"
      pageTitles={pageTitles}
      connected={connected}
      accountLabel={t('netplane.shell.account')}
      timeZoneNote={t('netplane.shell.timeZoneNote')}
      onSignOut={onSignOut}
      homeLabel={t('netplane.shell.overview')}
      groups={groups}
    >
      <Stack>
        <FleetWorkspace apiPrefix="api/v1" overview csrfToken="" canReadTargets canWrite onSessionLost={onSessionLost} onConnection={setConnected} />
      </Stack>
    </AppFrame>
  );
}
