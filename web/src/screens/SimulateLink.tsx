import { Button } from '@mantine/core';
import { Link } from 'react-router';
import { endpoint, protocolLabel } from '../endpoint';
import { t } from '../i18n';
import { isTrafficProtocol } from '../trafficDisplay';

interface SimulateLinkProps {
  source?: string;
  sourcePort?: number;
  destination?: string;
  protocol?: string;
  port?: number;
  // The name of the interface where the packet came in, if it is known.
  enters?: string;
}

// Opens the traffic simulator with this packet filled in. Nothing for what the simulator does not take, such as what the
// firewall says to itself.
export function SimulateLink({ source, sourcePort, destination, protocol, port, enters }: SimulateLinkProps) {
  const known = protocol?.toLowerCase();
  if (!source || !destination || !isTrafficProtocol(known) || source === '::1' || source.startsWith('127.')) return null;
  const query = new URLSearchParams({ source, destination, protocol: known });
  if (sourcePort !== undefined) query.set('sourcePort', String(sourcePort));
  if (port !== undefined) query.set('port', String(port));
  if (enters) query.set('interface', enters);
  return (
    <Button size="compact-xs" variant="default" component={Link} to={`/diagnostics/traffic-flow?${query}`} aria-label={t('traffic.link.of', { protocol: protocolLabel(protocol), source, destination: endpoint(destination, port) })}>
      {t('traffic.link')}
    </Button>
  );
}
