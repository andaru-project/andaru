import { describe, expect, it } from 'vitest';
import { refDisplay, statusColor, statusLabel, stepDetail, stepTitle, trafficCodeText, verdictColor, verdictLabel } from './trafficDisplay';
import type { TrafficStepStatus, TrafficVerdict } from './types';

describe('trafficDisplay', () => {
  it('maps known codes, normalizes verdict.unknown.* prefixes, and falls back safely on unknown codes and enums', () => {
    expect(trafficCodeText('verdict.dnsNoAddress', { qtype: 'AAAA', target: 'example.com' }))
      .toBe('pfB-DNS returned no AAAA records for example.com.');
    expect(trafficCodeText('verdict.unknown.coreUnavailable'))
      .toBe(trafficCodeText('unknown.coreUnavailable'));
    expect(trafficCodeText('unknown.futureCode'))
      .toBe(trafficCodeText('unknown.generic'));
    expect(verdictLabel('label.unrecognized')).toBe('Unknown');
    expect(statusColor('future' as TrafficStepStatus)).toBe('yellow');
    expect(statusLabel('future' as TrafficStepStatus)).toBe('Unknown');
    expect(verdictColor('future' as TrafficVerdict)).toBe('yellow');
  });

  it('routes object references to their settings screens and returns undefined for unrecognized collections', () => {
    expect(refDisplay({ collection: 'pfblockerng.ipLists', id: 'ipl_1', name: 'Blocklist', kind: 'ipv6' }, 'forward'))
      .toEqual({ label: 'pfBlockerNG IP list (Blocklist)', to: '/pfblockerng/ip?family=ipv6&list=ipl_1' });
    expect(refDisplay({ collection: 'pfblockerng.ipLists', id: 'combined:deny', name: 'Deny', kind: 'ipv6' }, 'forward'))
      .toEqual({ label: 'pfBlockerNG IP list (Deny)', to: '/pfblockerng/ip?family=ipv6' });
    expect(refDisplay({ collection: 'pfblockerng.ipLists', id: 'ipl_1', name: 'Blocklist' }, 'forward'))
      .toEqual({ label: 'pfBlockerNG IP list (Blocklist)', to: '/pfblockerng/ip' });
    expect(refDisplay({ collection: 'pfblockerng.crowdsec', id: 'crowdsec', name: 'CrowdSec' }, 'forward'))
      .toEqual({ label: 'CrowdSec', to: '/pfblockerng/ip?tab=crowdsec' });
    expect(trafficCodeText('filter.crowdsecOutboundRst'))
      .toBe('Rejected (TCP RST) by CrowdSec outbound ban.');
    expect(trafficCodeText('warning.scheduleOver', { number: 1, name: 'Bedtime', schedule: 'Night' }))
      .toBe('Rule #1 "Bedtime" would match, but its schedule Night is not active now.');
    expect(refDisplay({ collection: 'dns' }, 'none'))
      .toEqual({ label: 'DNS (pfB-DNS)', to: '/network/dns' });
    expect(refDisplay({ collection: 'segments', id: 'seg_lan', name: 'LAN' }, 'input', true))
      .toEqual({ label: 'This firewall (LAN)', to: '/network/interfaces' });
    expect(refDisplay({ collection: 'future.collection', id: 'x' }, 'forward')).toBeUndefined();
  });

  it('formats step titles, colors, and details for DNS and pfBlockerNG steps without duplicating proxy ARP entry', () => {
    expect(statusColor('unknown')).toBe('yellow');
    expect(statusColor('blocked')).toBe('red');
    expect(stepTitle({ id: 'dns_answer', stage: 'dns', status: 'pass', code: 'dns.answer.answered' }, 'none'))
      .toBe('DNS answer (pfB-DNS)');
    expect(stepDetail({
      id: 'filter',
      stage: 'filter',
      status: 'reject',
      code: 'filter.pfbDenyOutbound',
      params: { name: 'BadList', entry: '198.51.100.0/24', feeds: 'Spamhaus' },
    })).toBe('198.51.100.0/24 · Spamhaus');
    expect(stepDetail({
      id: 'dns_cname',
      stage: 'dns',
      status: 'blocked',
      code: 'dns.cname.block',
      params: { chain: 'a.example -> b.example', feed: 'ads' },
    })).toBe('a.example -> b.example · ads');
    expect(stepDetail({
      id: 'routing',
      stage: 'routing',
      status: 'pass',
      code: 'routing.proxyArp',
      params: { address: '203.0.113.5', name: 'VIP', entry: '203.0.113.5/32' },
    })).toBeUndefined();
  });
});
