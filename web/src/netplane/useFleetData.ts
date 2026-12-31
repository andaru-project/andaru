// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError } from '../api';
import { t } from '../i18n';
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
import { type FailedReads, type Part, unreadDevices, unreadParts } from './reading';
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

export function useFleetLookups(
  state: NetworkState | null,
  flow: VLANFlow | null,
  targets: TargetConfig[],
  failed: FailedReads,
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
  const unread = useMemo(() => [...unreadParts(failed), ...unreadDevices(state, flow, targets)], [state, flow, targets, failed]);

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
    unread,
  };
}

const noTargets: TargetConfig[] = [];

// A request that never reached the server fails with the browser's own text (a TypeError), which is not translated.
export function failureText(reason: unknown): string {
  if (reason instanceof TypeError) return t('netplane.api.unreachable');
  return reason instanceof Error ? reason.message : String(reason);
}

export function useFleetData({
  canReadTargets = true,
  canPoll = true,
}: FleetDataOptions = {}) {
  const [sseEpoch, setSseEpoch] = useState(0);
  const sseFailures = useRef(0);
  const sseOpened = useRef(false);

  const [state, setState] = useState<NetworkState | null>(null);
  const [topology, setTopology] = useState<TopologyGraph | null>(null);
  const [flow, setFlow] = useState<VLANFlow | null>(null);
  const [targetList, setTargetList] = useState<TargetConfig[] | null>(null);
  const targets = targetList ?? noTargets;
  const [events, setEvents] = useState<NetplaneEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  // What the last refresh could not read; null before the first one ended. The list of the targets tells it on its own.
  const [failedRest, setFailedRest] = useState<FailedReads | null>(null);
  const [failedTargets, setFailedTargets] = useState<FailedReads['targets']>();
  const failed = useMemo<FailedReads>(() => ({ ...failedRest, ...(failedTargets && { targets: failedTargets }) }), [failedRest, failedTargets]);
  const readAt = useRef<Partial<Record<Part, string>>>({});
  const [pollErr, setPollErr] = useState<string | null>(null);
  const [pollBusy, setPollBusy] = useState(false);
  const [refreshNonce, setRefreshNonce] = useState(0);

  const refreshGen = useRef(0);
  const inFlight = useRef(0);
  const pendingBackground = useRef(false);

  const runRefresh = useCallback(async function run(background: boolean) {
    const gen = ++refreshGen.current;
    const opts = background ? { background: true } : undefined;
    inFlight.current++;
    try {
      const missing: FailedReads = {};
      let signedOut = false;
      // Reads one part, and answers with what shows it. What is there already stays when it fails.
      const read = async <T,>(part: Part, request: Promise<T>, show: (value: T) => void) => {
        try {
          const value = await request;
          const at = new Date().toISOString();
          return () => {
            readAt.current[part] = at;
            show(value);
          };
        } catch (e) {
          signedOut ||= e instanceof ApiError && e.status === 401;
          missing[part] = { error: failureText(e), from: readAt.current[part] };
          return () => {};
        }
      };
      // The list of the devices to connect to waits for nothing else.
      const list = canReadTargets && read('targets', api.listTargets(opts), setTargetList).then((show) => {
        if (signedOut || gen !== refreshGen.current) return;
        show();
        setFailedTargets(missing.targets);
      });
      // First: what it calls read is then in what is solved from the devices after it.
      const showState = await read('state', api.getState(opts), setState);
      // The page goes away, or another tab signed in and the next poll reads: what else it asks now would be refused too.
      if (signedOut) return;
      const [showTopology, showFlow] = await Promise.all([
        read('topology', api.getTopology(opts), setTopology),
        read('flow', api.getVLANFlow(opts), setFlow),
      ]);
      if (!signedOut && gen === refreshGen.current) {
        showState();
        showTopology();
        showFlow();
        setFailedRest({ state: missing.state, topology: missing.topology, flow: missing.flow });
        setRefreshNonce((n) => n + 1);
      }
      await list;
    } finally {
      inFlight.current--;
    }
    // Whoever asked for this refresh does not wait for the next one: with slow answers, another is always due.
    if (inFlight.current === 0 && pendingBackground.current) {
      pendingBackground.current = false;
      void run(true);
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
    void runRefresh(false);
  }, [runRefresh]);

  // Reading is what makes the engine poll, so a device with a shorter interval needs reads as often.
  const intervals = targets.filter((target) => target.enabled).map((target) => target.poll_interval / 1e6);
  useVisiblePoll(refreshBackground, Math.max(pollSecondsRange.minimum * 1000, Math.min(15_000, ...intervals)));

  useEffect(() => {
    if (typeof EventSource === 'undefined') return;
    const es = new EventSource(apiUrl('/events/stream'));
    let trusted = true;
    es.onopen = () => {
      sseFailures.current = 0;
      setSseConnected(true);
      const accept = () => {
        trusted = true;
        // The poll that an earlier read started may have ended before the stream could tell.
        if (es.readyState !== EventSource.CLOSED && document.visibilityState === 'visible') backgroundRef.current();
      };
      // In Andaru, a stream that opens again may be of another sign-in, whose events are not for this page. Only a read
      // can tell, on a hidden page too: if it is refused, this page goes away. One that fails otherwise tells nothing, and
      // the events go on: standalone, they are always for this page.
      if (sseOpened.current) {
        trusted = false;
        void api.getState({ background: true }).then(accept, accept);
      } else accept();
      sseOpened.current = true;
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
      if (!trusted) return;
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
        result.status === 'rejected' ? [`${enabled[i].name || enabled[i].id} (${failureText(result.reason)})`] : [],
      );
      // Refresh anyway so targets that did poll show their new state.
      await runRefresh(false);
      setPollErr(failed.length > 0 ? t('netplane.fleet.pollFailedFor', { targets: failed.join(', ') }) : null);
    } finally {
      setPollBusy(false);
    }
  }, [canPoll, targets, runRefresh]);

  const refresh = useCallback(() => runRefresh(false), [runRefresh]);

  return {
    state,
    topology,
    flow,
    targets,
    targetsRead: targetList !== null,
    events,
    sseConnected,
    refreshed: failedRest !== null,
    failed,
    // The list of the targets shows other things, and counts only for itself.
    allFailed: Boolean(failed.state && failed.topology && failed.flow),
    pollErr,
    pollBusy,
    refreshNonce,
    refresh,
    handlePollAll,
  };
}
