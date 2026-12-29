// SPDX-License-Identifier: AGPL-3.0-or-later
import './styles.css';
import { Alert, Badge, Button, Group, Stack } from '@mantine/core';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router';
import { consumeUserActivity } from '../api';
import { t } from '../i18n';
import { configureNetplaneApi } from './api';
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
  const {
    devices,
    clients,
    findings,
    devicesById,
    vlansById,
    vlanColors,
    hasCrit,
    enabledTargets,
  } = useFleetLookups(fleet.state, fleet.flow, fleet.targets);

  const canPollTargets = canWrite && enabledTargets.length > 0;

  return (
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

      {fleet.errMsg && (
        <Alert color="red" role="alert" title={t('netplane.fleet.apiError')}>
          {fleet.errMsg}
        </Alert>
      )}
      {fleet.pollErr && (
        <Alert color="yellow" role="alert" title={t('netplane.fleet.pollFailed')}>
          {fleet.pollErr}
        </Alert>
      )}

      <Routes>
        {overview && oldPaths.map((path) => <Route key={path} path={path} element={<ToNetwork />} />)}
        {overview && (
          <Route
            index
            element={
              <OverviewScreen
                state={fleet.state}
                topology={fleet.topology}
                flow={fleet.flow}
                events={fleet.events}
                sseConnected={fleet.sseConnected}
                devicesById={devicesById}
              />
            }
          />
        )}
        <Route
          path={`${base}topology`}
          element={
            <TopologyScreen
              graph={fleet.topology}
              state={fleet.state}
              flow={fleet.flow}
              devicesById={devicesById}
              vlansById={vlansById}
              vlanColors={vlanColors}
            />
          }
        />
        <Route
          path={`${base}vlans/flow`}
          element={
            <VlanFlowScreen
              flow={fleet.flow}
              state={fleet.state}
              topology={fleet.topology}
              devicesById={devicesById}
              vlansById={vlansById}
              vlanColors={vlanColors}
            />
          }
        />
        <Route
          path={`${base}vlans`}
          element={
            <VlansScreen
              flow={fleet.flow}
              state={fleet.state}
              devicesById={devicesById}
              vlanColors={vlanColors}
            />
          }
        />
        <Route path={`${base}devices`} element={(
          <Stack gap="md">
            <DevicesScreen state={fleet.state} flow={fleet.flow} />
            {/* Standalone Netplane's targets come from its configuration file. */}
            {!overview && canReadTargets && fleet.state && <TargetsPanel targets={fleet.targets} canWrite={canWrite} onChanged={fleet.refresh} />}
          </Stack>
        )} />
        <Route
          path={`${base}devices/:id`}
          element={
            <DeviceDetailScreen
              devices={devices}
              state={fleet.state}
              topology={fleet.topology}
              flow={fleet.flow}
              devicesById={devicesById}
              vlansById={vlansById}
              vlanColors={vlanColors}
              refreshNonce={fleet.refreshNonce}
            />
          }
        />
        <Route
          path={`${base}clients`}
          element={
            <ClientsScreen
              clients={clients}
              flow={fleet.flow}
              devicesById={devicesById}
              vlansById={vlansById}
              vlanColors={vlanColors}
            />
          }
        />
        <Route
          path={`${base}diagnostics`}
          element={
            <DiagnosticsScreen
              devices={devices}
              diagRuns={fleet.diagRuns}
              events={fleet.events}
              sseConnected={fleet.sseConnected}
              canRunDiagnostics={canWrite}
              onDiagnosticCompleted={fleet.handleDiagnosticCompleted}
            />
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Stack>
  );
}
