import { expect, it } from 'vitest';
import { buildPortsPayload, initialPortDrafts, portErrorPointer } from './addonPorts';

it('leaves out an unplaced fixed port and keys the engine errors by the row they belong to', () => {
  const drafts = initialPortDrafts(
    { fixed: [{ name: 'dns', protocol: 'udp', port: 53 }], userDefined: true },
    [{ name: 'web', protocol: 'tcp', port: 443, addresses: ['203.0.113.5'] }, { name: 'rtp', protocol: 'udp', port: 10000, lastPort: 10255, interfaces: ['seg-lan'] }],
  );
  const { ports, rows, errors } = buildPortsPayload(drafts, [{ value: '203.0.113.5', label: '203.0.113.5 (WAN)' }]);
  expect(errors.size).toBe(0);
  expect(ports).toEqual([
    { name: 'web', protocol: 'tcp', port: 443, addresses: ['203.0.113.5'] },
    { name: 'rtp', protocol: 'udp', port: 10000, lastPort: 10255, interfaces: ['seg-lan'] },
  ]);
  expect(rows).toEqual([1, 2]);
  expect(portErrorPointer('/ports/0/port', rows)).toBe('ports/1/port');
  expect(portErrorPointer('/ports/1/interfaces/0', rows)).toBe('ports/2/interfaces/0');
  expect(portErrorPointer('/ports', rows)).toBe('ports');
  // Another add-on's port, or a setting, is not one of these rows.
  expect(portErrorPointer('/addons/3/ports/0/port', rows)).toBe('');
  expect(portErrorPointer('/settings/x', rows)).toBe('');
});
