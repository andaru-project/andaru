import { expect, it } from 'vitest';
import { buildPortsPayload, initialPortDrafts, portErrorPointer, withoutRow } from './addonPorts';

it('drops a removed row\'s refusals and moves those of the rows after it', () => {
  const errors = new Map([['ports', 'Choose where port dns listens.'], ['ports/0/port', 'a'], ['ports/1/name', 'b'], ['ports/2/addresses/0', 'c'], ['/uiHost', 'd']]);
  expect([...withoutRow(errors, 1)]).toEqual([['ports', 'Choose where port dns listens.'], ['ports/0/port', 'a'], ['ports/1/addresses/0', 'c'], ['/uiHost', 'd']]);
});

it('leaves out an unplaced fixed port and keys the engine errors by the row they belong to', () => {
  const drafts = initialPortDrafts(
    { fixed: [{ name: 'dns', protocol: 'udp', port: 53 }], userDefined: true },
    [{ name: 'web', protocol: 'tcp', port: 443, addresses: ['203.0.113.5'] }, { name: 'rtp', protocol: 'udp', port: 10000, lastPort: 10255, interfaces: ['seg-lan'] }],
  );
  const { ports, rows, errors } = buildPortsPayload(drafts);
  expect(errors.size).toBe(0);
  expect(ports).toEqual([
    { name: 'web', protocol: 'tcp', port: 443, addresses: ['203.0.113.5'] },
    { name: 'rtp', protocol: 'udp', port: 10000, lastPort: 10255, interfaces: ['seg-lan'] },
  ]);
  expect(rows).toEqual([1, 2]);
  // A place no longer offered keeps its kind, for the engine to refuse it as what it is.
  const gone = buildPortsPayload([{ ...drafts[1], places: ['seg-old', '192.0.2.10'] }]).ports[0];
  expect(gone).toMatchObject({ interfaces: ['seg-old'], addresses: ['192.0.2.10'] });
  expect(portErrorPointer('/ports/0/port', rows)).toBe('ports/1/port');
  expect(portErrorPointer('/ports/1/interfaces/0', rows)).toBe('ports/2/interfaces/0');
  expect(portErrorPointer('/ports', rows)).toBe('ports');
  // Another add-on's port, or a setting, is not one of these rows.
  expect(portErrorPointer('/addons/3/ports/0/port', rows)).toBe('');
  expect(portErrorPointer('/settings/x', rows)).toBe('');
});
