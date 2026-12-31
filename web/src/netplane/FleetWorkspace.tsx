// SPDX-License-Identifier: AGPL-3.0-or-later
import './styles.css';
import { Alert, Badge, Button, Group, List, Loader, Stack, Text, Title } from '@mantine/core';
import type { ReactElement } from 'react';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router';
import { consumeUserActivity } from '../api';
import { engineText, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import { configureNetplaneApi, type NetworkState, type TopologyGraph, type VLANFlow } from './api';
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

  // Whoever may not list the targets knows one by its device, or by its ID when it has none or several.
  const targetName = (id: string) => {
    const own = devices.filter((device) => device.target_id === id);
    return fleet.targets.find((target) => target.id === id)?.name || (own.length === 1 && own[0].name) || id;
  };

  const canPollTargets = canWrite && enabledTargets.length > 0;

  // Before the first read has ended, or after it failed, nothing is known: a page would call the fleet empty and clean.
  // So it is while the engine still reads the first device; early is for a page that says so itself: which devices failed, and where
  // they are added and repaired.
  const page = (title: string, show: (read: { state: NetworkState; topology: TopologyGraph; flow: VLANFlow }) => ReactElement, early = false) => {
    const { state, topology, flow } = fleet;
    const known = early || !state?.awaiting_first_read || state.devices.length > 0;
    if (state && topology && flow && known) return show({ state, topology, flow });
    // The alert above says what failed.
    return fleet.errMsg ? <Title order={2} size="h3">{title}</Title> : <Loader aria-label={t('netplane.fleet.loading')} />;
  };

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
          <List size="sm" style={{ overflowWrap: 'anywhere' }}>
            {fleet.state?.missing_parts?.map((target) => (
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
            element={page(t('netplane.overview.title'), (read) => (
              <OverviewScreen
                state={read.state}
                topology={read.topology}
                flow={read.flow}
                events={fleet.events}
                sseConnected={fleet.sseConnected}
                devicesById={devicesById}
                unreadTargets={unreadTargets}
              />
            ), unreadTargets.length > 0)}
          />
        )}
        <Route
          path={`${base}topology`}
          element={page(t('netplane.topology.title'), (read) => (
            <TopologyScreen
              graph={read.topology}
              state={read.state}
              flow={read.flow}
              devicesById={devicesById}
              vlansById={vlansById}
              vlanColors={vlanColors}
            />
          ))}
        />
        <Route
          path={`${base}vlans/flow`}
          element={page(t('nav.network.vlans.flow'), (read) => (
            <VlanFlowScreen
              flow={read.flow}
              state={read.state}
              topology={read.topology}
              devicesById={devicesById}
              vlansById={vlansById}
              vlanColors={vlanColors}
            />
          ))}
        />
        <Route
          path={`${base}vlans`}
          element={page(t('nav.network.vlans'), (read) => (
            <VlansScreen
              flow={read.flow}
              state={read.state}
              devicesById={devicesById}
              vlanColors={vlanColors}
            />
          ))}
        />
        <Route path={`${base}devices`} element={page(t('page.network.devices'), (read) => (
          <Stack gap="md">
            <DevicesScreen state={read.state} flow={read.flow} />
            {/* Standalone Netplane's targets come from its configuration file. */}
            {overview && unreadTargets.length > 0 && (
              <Alert color="red" title={t('netplane.targets.state.failed')}>
                {unreadTargets.map(({ id, name, error }) => (
                  <Text key={id} size="sm" style={{ overflowWrap: 'anywhere' }}>{name}: {engineText(error)}</Text>
                ))}
              </Alert>
            )}
            {!overview && canReadTargets && <TargetsPanel targets={fleet.targets} canWrite={canWrite} onChanged={fleet.refresh} />}
          </Stack>
        ), true)} />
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
          element={page(t('page.network.clients'), (read) => (
            <ClientsScreen
              clients={clients}
              flow={read.flow}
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
