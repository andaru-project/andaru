// SPDX-License-Identifier: AGPL-3.0-or-later
import './styles.css';
import { Alert, Badge, Button, Group, List, Stack, Text } from '@mantine/core';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router';
import { consumeUserActivity } from '../api';
import { engineText, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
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

// The parts of a reading, by the engine's name for them.
const partNames: Record<string, string> = {
  clients: t('netplane.fleet.part.clients'),
  dhcp: t('netplane.fleet.part.dhcp'),
  fdb: t('netplane.fleet.part.fdb'),
  firewalls: t('netplane.fleet.part.firewalls'),
  gateways: t('netplane.fleet.part.gateways'),
  lldp: t('netplane.fleet.part.lldp'),
  neighbors: t('netplane.fleet.part.neighbors'),
  radios: t('netplane.fleet.part.radios'),
  segments: t('netplane.fleet.part.segments'),
  vpns: t('netplane.fleet.part.vpns'),
  zones: t('netplane.fleet.part.zones'),
};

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
  const timeZone = useTimeZone();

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
    unreadTargets,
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

      {fleet.state?.awaiting_first_read && (
        <Alert color="gray" role="status">{t('netplane.fleet.awaitingFirstRead')}</Alert>
      )}

      {fleet.state?.old_readings?.map((device) => {
        const error = fleet.targets.find((target) => target.id === device.target_id)?.status?.last_error;
        return (
          <Alert key={device.id} color="yellow" role="status" title={t(device.partial ? 'netplane.fleet.oldReadingConfiguration' : 'netplane.fleet.oldReading', { name: device.name })}>
            <Text size="sm">
              {device.partial
                ? t('netplane.fleet.oldReadingConfigurationEffect')
                : t('netplane.fleet.oldReadingFrom', { time: formatTimestamp(device.last_seen, timeZone) })}
            </Text>
            {error && <Text size="sm" style={{ overflowWrap: 'anywhere' }}>{engineText(error)}</Text>}
          </Alert>
        );
      })}

      {Boolean(fleet.state?.missing_parts?.length) && (
        <Alert color="yellow" role="status" title={t('netplane.fleet.missingParts')}>
          <Text size="sm">{t('netplane.fleet.missingPartsEffect')}</Text>
          <List size="sm">
            {fleet.state?.missing_parts?.map((target) => (
              <List.Item key={target.target_id}>{t('netplane.fleet.missingPartsOf', { name: target.name, parts: target.parts.map((part) => partNames[part] ?? part).join(', ') })}</List.Item>
            ))}
          </List>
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
                unreadTargets={unreadTargets}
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
            {overview && unreadTargets.length > 0 && (
              <Alert color="red" title={t('netplane.targets.state.failed')}>
                {unreadTargets.map(({ id, name, error }) => (
                  <Text key={id} size="sm" style={{ overflowWrap: 'anywhere' }}>{name}: {engineText(error)}</Text>
                ))}
              </Alert>
            )}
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
              events={fleet.events}
              sseConnected={fleet.sseConnected}
              canRunDiagnostics={canWrite}
            />
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Stack>
  );
}
