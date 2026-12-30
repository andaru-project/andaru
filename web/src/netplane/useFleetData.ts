// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { type EngineMessage, t } from '../i18n';
import { useVisiblePoll } from '../useResource';
import {
  api,
  apiUrl,
  type Device,
  type NetplaneEvent,
  type NetworkState,
  type TargetConfig,
  type TopologyGraph,
  type VLANFlow,
  type VLANFlowVLAN,
} from './api';
import { pollSecondsRange } from './targets';
import { buildVlanColorMap } from './vlanUtils';

const SSE_EVENT_TYPES = [
  'device.online',
  'device.offline',
  'link.up',
  'link.down',
  'link.stp_changed',
  'sfp.alert',
  'vpn.up',
  'vpn.down',
  'gateway.up',
  'gateway.down',
  'topology.updated',
  'client.joined',
  'client.left',
];

export interface FleetDataOptions {
  /** Whether the caller is allowed to list targets (requires configuration.read in Andaru). */
  canReadTargets?: boolean;
  /** Whether the caller is allowed to trigger target polls (requires configuration.write in Andaru). */
  canPoll?: boolean;
}

export interface UnreadTarget {
  id: string;
  name: string;
  driver: string;
  error: EngineMessage;
}

/** After as many failed polls in a row the engine marks a polled device offline: one alone is often a short timeout. */
const offlineAfterFailures = 2;

/** A device that stays online although reading it keeps failing, as the firewall that serves the page does. */
export interface OldReading {
  device: Device;
  error: EngineMessage;
}

export function useFleetLookups(
  state: NetworkState | null,
  flow: VLANFlow | null,
  targets: TargetConfig[],
) {
  const devices = useMemo(() => state?.devices ?? [], [state?.devices]);
  const clients = state?.clients ?? [];
  const findings = flow?.findings ?? [];
  const vlans = useMemo(() => flow?.vlans ?? [], [flow?.vlans]);

  const devicesById = useMemo(
    () => new Map<string, Device>(devices.map((d) => [d.id, d])),
    [devices],
  );
  const vlansById = useMemo(
    () => new Map<number, VLANFlowVLAN>(vlans.map((v) => [v.id, v])),
    [vlans],
  );
  const vlanColors = useMemo(() => buildVlanColorMap(vlans), [vlans]);
  const hasCrit = findings.some((f) => f.severity === 'crit');
  const enabledTargets = useMemo(() => targets.filter((target) => target.enabled), [targets]);
  // Nothing was read of these since the start, so the state has no device of theirs to show as offline.
  const unreadTargets = useMemo(
    () => enabledTargets.flatMap(({ id, name, driver, status }): UnreadTarget[] => {
      const error = status?.last_error;
      return error && !devices.some((d) => d.target_id === id) ? [{ id, name: name || id, driver, error }] : [];
    }),
    [enabledTargets, devices],
  );
  const oldReadings = useMemo(
    () => enabledTargets.flatMap(({ id, status }): OldReading[] => {
      const device = devices.find((d) => d.target_id === id && d.online);
      const error = status?.last_error;
      return device && error && (status.consecutive_failures ?? 0) >= offlineAfterFailures ? [{ device, error }] : [];
    }),
    [enabledTargets, devices],
  );

  return {
    devices,
    clients,
    findings,
    vlans,
    devicesById,
    vlansById,
    vlanColors,
    hasCrit,
    enabledTargets,
    unreadTargets,
    oldReadings,
  };
}

// A request that never reached the server fails with the browser's own text (a TypeError), which is not translated.
function pollFailure(reason: unknown): string {
  if (reason instanceof TypeError) return t('netplane.api.unreachable');
  return reason instanceof Error ? reason.message : String(reason);
}

export function useFleetData({
  canReadTargets = true,
  canPoll = true,
}: FleetDataOptions = {}) {
  const [sseEpoch, setSseEpoch] = useState(0);
  const sseFailures = useRef(0);

  const [state, setState] = useState<NetworkState | null>(null);
  const [topology, setTopology] = useState<TopologyGraph | null>(null);
  const [flow, setFlow] = useState<VLANFlow | null>(null);
  const [targets, setTargets] = useState<TargetConfig[]>([]);
  const [events, setEvents] = useState<NetplaneEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [pollErr, setPollErr] = useState<string | null>(null);
  const [pollBusy, setPollBusy] = useState(false);
  const [refreshNonce, setRefreshNonce] = useState(0);

  const refreshGen = useRef(0);
  const inFlight = useRef(0);
  const pendingBackground = useRef(false);

  const runRefresh = useCallback(async (initialBackground: boolean) => {
    let background = initialBackground;
    while (true) {
      const gen = ++refreshGen.current;
      const opts = background ? { background: true } : undefined;
      inFlight.current++;
      try {
        const [st, topo, fl, tgts] = await Promise.all([
          api.getState(opts),
          api.getTopology(opts),
          api.getVLANFlow(opts),
          canReadTargets ? api.listTargets(opts) : Promise.resolve<TargetConfig[]>([]),
        ]);
        if (gen === refreshGen.current) {
          setState(st);
          setTopology(topo);
          setFlow(fl);
          setTargets(tgts);
          setRefreshNonce((n) => n + 1);
          setErrMsg(null);
        }
      } catch (e) {
        if (gen === refreshGen.current) {
          setErrMsg(e instanceof Error ? e.message : String(e));
        }
      } finally {
        inFlight.current--;
      }
      if (inFlight.current === 0 && pendingBackground.current) {
        pendingBackground.current = false;
        background = true;
        continue;
      }
      return;
    }
  }, [canReadTargets]);

  // Automatic refreshes (15s poll and SSE topology.updated) coalesce while a batch is already in
  // flight so slow responses are published instead of being superseded by every timer tick.
  const refreshBackground = useCallback(() => {
    if (inFlight.current > 0) {
      pendingBackground.current = true;
      return;
    }
    void runRefresh(true);
  }, [runRefresh]);

  const backgroundRef = useRef(refreshBackground);
  useEffect(() => {
    backgroundRef.current = refreshBackground;
  }, [refreshBackground]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- initial fetch on mount
    void runRefresh(false);
  }, [runRefresh]);

  // Reading is what makes the engine poll, so a device with a shorter interval needs reads as often.
  const intervals = targets.filter((target) => target.enabled).map((target) => target.poll_interval / 1e6);
  useVisiblePoll(refreshBackground, Math.max(pollSecondsRange.minimum * 1000, Math.min(15_000, ...intervals)));

  useEffect(() => {
    if (typeof EventSource === 'undefined') return;
    const es = new EventSource(apiUrl('/events/stream'));
    es.onopen = () => {
      sseFailures.current = 0;
      setSseConnected(true);
      // The poll that an earlier read started may have ended before the stream could tell.
      if (document.visibilityState === 'visible') backgroundRef.current();
    };
    let retry: number | undefined;
    es.onerror = () => {
      setSseConnected(false);
      if (es.readyState === EventSource.CLOSED) {
        const delay = Math.min(60_000, 5_000 * 2 ** sseFailures.current++);
        retry = window.setTimeout(() => setSseEpoch((n) => n + 1), delay);
      }
    };
    const onEvent = (e: MessageEvent<string>) => {
      try {
        const parsed = JSON.parse(e.data) as NetplaneEvent;
        setEvents((prev) => [parsed, ...prev].slice(0, 50));
        // Reading makes the engine poll the devices, so a hidden page does not: it reads when it is shown again.
        if (parsed.type === 'topology.updated' && document.visibilityState === 'visible') {
          backgroundRef.current();
        }
      } catch {
        // Ignore non-JSON SSE keepalive/frames.
      }
    };
    for (const type of SSE_EVENT_TYPES) {
      es.addEventListener(type, onEvent as EventListener);
    }
    return () => {
      window.clearTimeout(retry);
      es.close();
    };
  }, [sseEpoch]);

  const handlePollAll = useCallback(async () => {
    setPollBusy(true);
    try {
      const enabled = canPoll ? targets.filter((target) => target.enabled) : [];
      const results = await Promise.allSettled(enabled.map((target) => api.pollTarget(target.id)));
      const failed = results.flatMap((result, i) =>
        result.status === 'rejected' ? [`${enabled[i].name || enabled[i].id} (${pollFailure(result.reason)})`] : [],
      );
      // Refresh anyway so targets that did poll show their new state.
      await runRefresh(false);
      setPollErr(failed.length > 0 ? t('netplane.fleet.pollFailedFor', { targets: failed.join(', ') }) : null);
    } finally {
      setPollBusy(false);
    }
  }, [canPoll, targets, runRefresh]);

  const refresh = useCallback(() => void runRefresh(false), [runRefresh]);

  return {
    state,
    topology,
    flow,
    targets,
    events,
    sseConnected,
    errMsg,
    pollErr,
    pollBusy,
    refreshNonce,
    refresh,
    handlePollAll,
  };
}
