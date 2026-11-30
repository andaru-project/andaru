import { expect, it } from 'vitest';
import { buildPortsPayload, initialPortDrafts, listenChoices, portErrorPointer, withoutRow } from './addonPorts';

it('drops a removed row\'s refusals and moves those of the rows after it', () => {
  const errors = new Map([['ports', 'Choose where port dns listens.'], ['ports/0/port', 'a'], ['ports/1/name', 'b'], ['ports/2/listen/0', 'c'], ['/uiHost', 'd']]);
  expect([...withoutRow(errors, 1)]).toEqual([['ports', 'Choose where port dns listens.'], ['ports/0/port', 'a'], ['ports/1/listen/0', 'c'], ['/uiHost', 'd']]);
});

it('leaves out an unplaced fixed port and keys the engine errors by the row they belong to', () => {
  const drafts = initialPortDrafts(
    { fixed: [{ name: 'dns', protocol: 'udp', port: 53 }], userDefined: true },
    [{ name: 'web', protocol: 'tcp', port: 443, listen: ['203.0.113.5', 'vip-1'] }, { name: 'rtp', protocol: 'udp', port: 10000, lastPort: 10255, listen: ['seg-lan'] }],
  );
  const { ports, rows, errors } = buildPortsPayload(drafts);
  expect(errors.size).toBe(0);
  expect(ports).toEqual([
    { name: 'web', protocol: 'tcp', port: 443, listen: ['203.0.113.5', 'vip-1'] },
    { name: 'rtp', protocol: 'udp', port: 10000, lastPort: 10255, listen: ['seg-lan'] },
  ]);
  expect(rows).toEqual([1, 2]);
  expect(portErrorPointer('/ports/0/port', rows)).toBe('ports/1/port');
  expect(portErrorPointer('/ports/1/listen/0', rows)).toBe('ports/2/listen/0');
  expect(portErrorPointer('/ports', rows)).toBe('ports');
  // Another add-on's port, or a setting, is not one of these rows.
  expect(portErrorPointer('/addons/3/ports/0/port', rows)).toBe('');
  expect(portErrorPointer('/settings/x', rows)).toBe('');
});

it('offers interfaces, virtual addresses by name and the firewall\'s own addresses', () => {
  const groups = listenChoices(
    [{ id: 'seg-lan', name: 'LAN', link: 'l', zone: 'z', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } }],
    [],
    [
      { id: 'vip-1', name: 'Web VIP', kind: 'address', address: '203.0.113.9/32' },
      { id: 'vip-2', name: 'Block', kind: 'address', address: '203.0.113.16/28' },
      { id: 'vip-3', name: 'Proxied', kind: 'proxyArp', address: '203.0.113.10' },
      { id: 'vip-4', name: 'V6 block', kind: 'address', address: '2001:db8::/32' },
      { id: 'vip-5', name: 'V6 VIP', kind: 'address', address: '2001:db8::9/128' },
    ],
  );
  expect(groups).toEqual([
    { group: 'Interfaces', items: [{ value: 'seg-lan', label: 'LAN' }] },
    { group: 'Virtual addresses', items: [{ value: 'vip-1', label: 'Web VIP (203.0.113.9)' }, { value: 'vip-5', label: 'V6 VIP (2001:db8::9)' }] },
    { group: 'Addresses', items: [{ value: '192.168.1.1', label: '192.168.1.1 (LAN)' }] },
  ]);
});
