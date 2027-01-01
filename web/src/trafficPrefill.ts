import { createContext } from 'react';
import type { TrafficProtocol } from './types';

export interface TrafficPrefill {
  source: string;
  sourcePort?: number;
  destination: string;
  protocol: TrafficProtocol;
  port?: number;
  ingressInterface?: string;
  resolveUpstream?: boolean;
}

export const trafficSimulatorPath = '/diagnostics/traffic-flow';
export const OpenTrafficSimulation = createContext<((prefill: TrafficPrefill) => void) | null>(null);
