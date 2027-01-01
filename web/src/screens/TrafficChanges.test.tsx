import { fireEvent, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import { render } from '../test/render';
import type { TrafficChange, TrafficSimulateResponse } from '../types';
import { TrafficChanges } from './TrafficChanges';

const feed = { collection: 'pfb_feeds', id: 'pff_own', name: 'My names', kind: 'dns' };
const group = { collection: 'pfb_dns_groups', id: 'pfd_ads', name: 'Ads', kind: 'dns' };
const permit: TrafficChange = { layer: 'dns', code: 'add_entry', action: 'permit', entry: 'ads.example', group };
const accept: TrafficChange = { layer: 'rules', code: 'add_rule', action: 'accept', entry: '192.168.1.20', destination: '198.51.100.7' };

function show(verdict: string, changes?: TrafficChange[]) {
  render(<MemoryRouter><TrafficChanges result={{ target: 'ads.example', verdict, changes } as TrafficSimulateResponse} /></MemoryRouter>);
}
const open = () => fireEvent.click(screen.getByRole('button', { name: 'Not what you expected? Click here.' }));
const items = () => screen.getAllByRole('listitem').map((li) => li.textContent);

describe('the changes that turn a result around', () => {
  it('says how to allow what is blocked, with a link to each place', () => {
    show('drop', [permit, { layer: 'dns', code: 'remove_entry', entry: 'ads.example', feed }]);
    expect(screen.queryByText('Allow ads.example')).not.toBeInTheDocument();
    open();
    expect(screen.getByText('Allow ads.example')).toBeInTheDocument();
    expect(items()).toEqual([
      'For every client, add ads.example to a Custom List with the action Permit in the group Ads.',
      'For every client, take ads.example out of the Custom List My names.',
    ]);
    expect(screen.getByRole('link', { name: 'Ads' })).toHaveAttribute('href', '/pfblockerng/dns?list=pfd_ads');
    expect(screen.getByText('A change waits until you apply it. Changes to lists also wait for the next Update.')).toBeInTheDocument();
  });

  it('says how to block what is allowed, above the rule that accepts it', () => {
    show('accept', [{ ...accept, action: 'drop', above: { collection: 'filter_rules', id: 'flr_web', name: 'Web', number: 3 } }]);
    open();
    expect(screen.getByText('Block ads.example')).toBeInTheDocument();
    expect(items()).toEqual(['Block traffic from 192.168.1.20 to 198.51.100.7 with a rule above Rule #3 (Web).']);
    expect(screen.getByRole('link')).toHaveAttribute('href', '/firewall/rules#flr_web');
    expect(screen.getByText('A change waits until you apply it.')).toBeInTheDocument();
  });

  it('asks for a change of each when the name and its address are blocked', () => {
    show('drop', [permit, accept]);
    open();
    expect(screen.getByText('The name and its address are both blocked. Each needs a change.')).toBeInTheDocument();
    expect(screen.getAllByRole('list')).toHaveLength(2);
  });

  it.each<[string, TrafficChange, string, string]>([
    ['a policy', { layer: 'dns', code: 'turn_off', feature: 'safeSearch', policy: { collection: 'pfb_policies', id: 'pfp_kids', name: 'Kids rules' }, policies: [{ collection: 'pfb_policies', name: 'Kids rules' }] },
      'For clients of the policy Kids rules, turn off SafeSearch in the policy Kids rules.', '/pfblockerng/policies#pfp_kids'],
    ['the settings', { layer: 'dns', code: 'turn_off', feature: 'safeSearchDoh' }, 'For every client, turn off Block DNS over HTTPS Servers in pfBlockerNG › DNS.', '/pfblockerng/dns?tab=settings'],
    ['an IP group', { layer: 'ip', code: 'add_entry', action: 'deny', entry: '203.0.113.9', group: { collection: 'pfb_ip_groups', id: 'pfi_bad', name: 'Bad', kind: 'ipv4' } },
      'For every client, add 203.0.113.9 to a Custom List in the group Bad.', '/pfblockerng/ip?family=ipv4&list=pfi_bad'],
    ['a new Exempt group', { layer: 'ip', code: 'add_entry', action: 'exempt', entry: '2001:db8::9' }, 'For every client, add a group with the action Exempt in pfBlockerNG › IP that has 2001:db8::9.', '/pfblockerng/ip?family=ipv6'],
  ])('names %s', (_, change, text, to) => {
    show('drop', [change]);
    open();
    expect(items()).toEqual([text]);
    expect(screen.getByRole('link')).toHaveAttribute('href', to);
  });

  it.each<[string, TrafficChange[] | undefined]>([
    ['there is no change', undefined],
    ['it does not know the setting', [{ layer: 'dns', code: 'turn_off', feature: 'somethingNew' }]],
    ['one of two layers has only a change it does not know', [{ layer: 'dns', code: 'turn_off', feature: 'somethingNew' }, accept]],
  ])('has no link when %s', (_, changes) => {
    show('drop', changes);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });
});
