import { Button } from '@mantine/core';
import { useContext } from 'react';
import { endpoint, protocolLabel } from '../endpoint';
import { t } from '../i18n';
import { isTrafficProtocol } from '../trafficDisplay';
import { OpenTrafficSimulation } from '../trafficPrefill';

interface SimulateLinkProps {
  source?: string;
  sourcePort?: number;
  destination?: string;
  protocol?: string;
  port?: number;
  ingressInterface?: string;
  requireSourcePort?: boolean;
  resolveUpstream?: boolean;
}

const validPort = (port: number | undefined) => port !== undefined && Number.isInteger(port) && port > 0 && port <= 65535;

// Opens the traffic simulator with this packet filled in. Nothing for what the simulator does not take, such as what the
// firewall says to itself.
export function SimulateLink({ source, sourcePort, destination, protocol, port, ingressInterface, requireSourcePort, resolveUpstream }: SimulateLinkProps) {
  const open = useContext(OpenTrafficSimulation);
  const known = protocol?.toLowerCase();
  if (!open || !source || !destination || !isTrafficProtocol(known) || source === '::1' || source.startsWith('127.')) return null;
  if (known === 'tcp' || known === 'udp') {
    if (!validPort(port) || ((requireSourcePort || sourcePort !== undefined) && !validPort(sourcePort))) return null;
  }
  return (
    <Button type="button" size="compact-xs" variant="default" onClick={() => open({ source, sourcePort, destination, protocol: known, port, ingressInterface, resolveUpstream })} aria-label={t('traffic.link.of', { protocol: protocolLabel(protocol), source: endpoint(source, sourcePort), destination: endpoint(destination, port) })}>
      {t('traffic.link')}
    </Button>
  );
}
