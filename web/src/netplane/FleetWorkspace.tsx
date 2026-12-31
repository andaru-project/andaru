// SPDX-License-Identifier: AGPL-3.0-or-later
import './styles.css';
import { Alert, Badge, Button, Card, Group, List, Loader, Stack, Text, Title } from '@mantine/core';
import { type ReactElement, useMemo } from 'react';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router';
import { consumeUserActivity } from '../api';
import { engineText, t } from '../i18n';
import { configureNetplaneApi } from './api';
import { AllFailedNotice, PartNotice, UnreadNotice } from './components/Reading';
import { FailedReadsContext, flowAsRead, UnreadContext } from './reading';
import { setRoutePrefix, vlanFlowPath } from './routing';
import { ClientsScreen } from './screens/ClientsScreen';
import { DeviceDetailScreen } from './screens/DeviceDetailScreen';
import { DevicesScreen } from './screens/DevicesScreen';
import { DiagnosticsScreen } from './screens/DiagnosticsScreen';
import { OverviewScreen } from './screens/OverviewScreen';
import { TargetsPanel } from './screens/TargetsPanel';
import { TopologyScreen } from './screens/TopologyScreen';
import { VlanFlowScreen } from './screens/VlanFlowScreen';
import { VlansScreen } from './screens/VlansScreen';
import { localTarget } from './targets';
import { useFleetData, useFleetLookups } from './useFleetData';

export interface FleetWorkspaceProps {
  csrfToken: string;
  canReadTargets: boolean;
  canWrite: boolean;
  onSessionLost: () => void;
  /** API prefix relative to the app root: Andaru serves the fleet at `api/v1/fleet`, standalone Netplane at `api/v1`. */
  apiPrefix?: string;
  /**
   * Mounts the workspace at the app's root rather than under `/network`: the Overview at `/`, the fleet screens
   * under `network/`, and the old root paths sent there, as standalone Netplane does.
   */
  overview?: boolean;
  onConnection?: (connected: boolean) => void;
}

// Standalone Netplane's paths from before its routes followed Andaru's.
const oldPaths = ['topology', 'vlans', 'vlans/flow', 'devices', 'devices/:id', 'clients', 'diagnostics'];

function ToNetwork() {
  const { pathname, search, hash } = useLocation();
  return <Navigate to={`/network${pathname}${search}${hash}`} replace />;
}

export function FleetWorkspace({
  csrfToken,
  canReadTargets,
  canWrite,
  onSessionLost,
  apiPrefix = 'api/v1/fleet',
  overview = false,
  onConnection,
}: FleetWorkspaceProps) {
  // Configure synchronously so child routes render `/network/...` links and hit the API prefix
  // from the very first render and across StrictMode remounts.
  setRoutePrefix('/network');
  configureNetplaneApi({
    apiPrefix,
    csrfToken,
    onUnauthorized: onSessionLost,
    onConnection,
    consumeActivity: consumeUserActivity,
  });
  const base = overview ? 'network/' : '';

  const fleet = useFleetData({ canReadTargets, canPoll: canWrite });
  const { failed } = fleet;
  const {
    devices,
    clients,
    findings,
    devicesById,
    vlansById,
    vlanColors,
    hasCrit,
    enabledTargets,
    unread,
  } = useFleetLookups(fleet.state, fleet.flow, fleet.targets, failed);

  // Whoever may not list the targets knows one by its device, or by its ID when it has none or several.
  const targetName = (id: string) => {
    const own = devices.filter((device) => device.target_id === id);
    return fleet.targets.find((target) => target.id === id)?.name || (own.length === 1 && own[0].name) || id;
  };

  // The list of the devices says why one fails. It lacks this firewall itself, and does not exist where the devices come
  // from a configuration file.
  const failures = unread.filter((u) => u.failed && u.error && !Array.isArray(u.lacks) && (overview || u.id === localTarget));

  const canPollTargets = canWrite && enabledTargets.length > 0;

  const flow = useMemo(() => flowAsRead(fleet.flow, unread), [fleet.flow, unread]);
  const { state, topology } = fleet;
  const read = { state, topology, flow };
  const reads = useMemo(() => ({ failed, all: fleet.allFailed, retry: fleet.refresh }), [failed, fleet.allFailed, fleet.refresh]);
  // Before the first read has ended, or after it failed, nothing is known: a page would call the fleet empty and clean.
  // needs is the part without which a page has nothing to show. The others say for themselves where they are missing.
  const page = (title: string, needs: keyof typeof read | null, show: () => ReactElement) => {
    if (!fleet.refreshed) return <Loader aria-label={t('netplane.fleet.loading')} />;
    if (needs ? read[needs] : state || topology || flow) return show();
    return (
      <Stack gap="md">
        <Title order={2} size="h3">{title}</Title>
        {needs && !fleet.allFailed && <Card withBorder radius="md" p={0}><PartNotice parts={[needs]} /></Card>}
        <PartNotice parts={['state', 'flow']} only="before" />
      </Stack>
    );
  };

  return (
    <FailedReadsContext value={reads}><UnreadContext value={unread}>
      <Stack gap="md">
        <Group justify="flex-end" gap="xs" wrap="wrap">
          {findings.length > 0 && (
            <Button
              component={Link}
              to={vlanFlowPath()}
              size="compact-xs"
              color={hasCrit ? 'red' : 'yellow'}
              variant="filled"
            >
              <span aria-hidden="true">⚠</span> {t('netplane.fleet.vlanIssues', { count: findings.length })}
            </Button>
          )}
          <Badge
            color={fleet.sseConnected ? 'green' : 'gray'}
            variant="dot"
            role="status"
          >
            {t(fleet.sseConnected ? 'netplane.fleet.live' : 'netplane.fleet.connecting')}
          </Badge>
          <Button
            size="xs"
            variant="default"
            loading={fleet.pollBusy}
            onClick={() => void fleet.handlePollAll()}
            title={t(canPollTargets ? 'netplane.fleet.pollAllTitle' : 'netplane.fleet.refreshTitle')}
          >
            {t(canPollTargets ? 'netplane.fleet.pollAll' : 'netplane.fleet.refresh')}
          </Button>
        </Group>

        <AllFailedNotice />
        {fleet.pollErr && (
          <Alert color="yellow" role="alert" title={t('netplane.fleet.pollFailed')}>
            {fleet.pollErr}
          </Alert>
        )}

        <UnreadNotice canTurnOff={canWrite} />

        {Boolean(state?.missing_parts?.length) && (
          <Alert color="yellow" role="status" title={t('netplane.fleet.missingParts')}>
            <Text size="sm">{t('netplane.fleet.missingPartsEffect')}</Text>
            <List size="sm" style={{ overflowWrap: 'anywhere' }}>
              {state?.missing_parts?.map((target) => (
                <List.Item key={target.target_id}>{t('netplane.fleet.missingPartsOf', { name: targetName(target.target_id), parts: target.parts.map((part) => t(`netplane.fleet.part.${part}`)).join(', ') })}</List.Item>
              ))}
            </List>
          </Alert>
        )}

        <Routes>
          {overview && oldPaths.map((path) => <Route key={path} path={path} element={<ToNetwork />} />)}
          {overview && (
            <Route
              index
              element={page(t('netplane.overview.title'), null, () => (
                <OverviewScreen
                  state={state}
                  topology={topology}
                  flow={flow}
                  events={fleet.events}
                  sseConnected={fleet.sseConnected}
                  devicesById={devicesById}
                />
              ))}
            />
          )}
          <Route
            path={`${base}topology`}
            element={page(t('netplane.topology.title'), 'topology', () => (
              <TopologyScreen
                graph={topology}
                state={state}
                flow={flow}
                devicesById={devicesById}
                vlansById={vlansById}
                vlanColors={vlanColors}
              />
            ))}
          />
          <Route
            path={`${base}vlans/flow`}
            element={page(t('nav.network.vlans.flow'), 'flow', () => flow ? (
              <VlanFlowScreen
                flow={flow}
                state={state}
                topology={topology}
                devicesById={devicesById}
                vlansById={vlansById}
                vlanColors={vlanColors}
              />
            ) : <></>)}
          />
          <Route
            path={`${base}vlans`}
            element={page(t('nav.network.vlans'), 'flow', () => (
              <VlansScreen
                flow={flow}
                state={state}
                devicesById={devicesById}
                vlanColors={vlanColors}
              />
            ))}
          />
          <Route path={`${base}devices`} element={(
            <Stack gap="md">
              {page(t('page.network.devices'), null, () => <DevicesScreen state={state} flow={flow} />)}
              {failures.length > 0 && (
                <Alert color="red" title={t('netplane.targets.state.failed')}>
                  {failures.map(({ id, name, error }) => (
                    <Text key={id} size="sm" style={{ overflowWrap: 'anywhere' }}>{name || id}: {error && engineText(error)}</Text>
                  ))}
                </Alert>
              )}
              {overview && canReadTargets && !fleet.allFailed && <PartNotice parts={['targets']} />}
              {!overview && canReadTargets && (fleet.targetsRead || !fleet.allFailed) && <TargetsPanel targets={fleet.targetsRead ? fleet.targets : null} canWrite={canWrite} onChanged={() => void fleet.refresh()} />}
            </Stack>
          )} />
          <Route
            path={`${base}devices/:id`}
            element={
              <DeviceDetailScreen
                devices={devices}
                state={state}
                topology={topology}
                flow={flow}
                devicesById={devicesById}
                vlansById={vlansById}
                vlanColors={vlanColors}
                refreshNonce={fleet.refreshNonce}
              />
            }
          />
          <Route
            path={`${base}clients`}
            element={page(t('page.network.clients'), 'state', () => (
              <ClientsScreen
                clients={clients}
                flow={flow}
                devicesById={devicesById}
                vlansById={vlansById}
                vlanColors={vlanColors}
              />
            ))}
          />
          <Route
            path={`${base}diagnostics`}
            element={
              <DiagnosticsScreen
                devices={devices}
                devicesRead={state !== null}
                events={fleet.events}
                sseConnected={fleet.sseConnected}
                canRunDiagnostics={canWrite}
              />
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Stack>
    </UnreadContext></FailedReadsContext>
  );
}
