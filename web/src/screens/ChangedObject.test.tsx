import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { differences, referenceNames } from '../changes';
import { render, screen, within } from '../test/render';
import { ChangedObject } from './ChangedObject';

type Declaration = Record<string, unknown>;
function show(live: Declaration, head: Declaration, ...changes: Array<[string, string]>) {
  const names = referenceNames(live, head);
  render(<>{differences(live, head, changes.map(([collection, id]) => ({ collection, id }))).map((item) => <ChangedObject key={item.id} item={item} names={names} />)}</>);
}
const cells = (row: HTMLElement) => within(row).getAllByRole('cell').map((cell) => cell.textContent);
const rows = (object: string) => within(screen.getByRole('group', { name: object })).getAllByRole('row').slice(1).map(cells);

it('shows a new and a deleted object as one line, with its JSON behind Details', async () => {
  show({ rules: [{ id: 'rul_1', name: 'Old', to: { zones: ['zon_a'] } }], zones: [{ id: 'zon_a', name: 'Guest' }] }, { rules: [{ id: 'rul_2', name: 'Web' }], zones: [] }, ['rules', 'rul_1'], ['rules', 'rul_2']);
  const added = screen.getByRole('group', { name: 'Rule Web, new' });
  expect(added).toHaveTextContent(/^NewWebRuleDetails$/);
  const deleted = screen.getByRole('group', { name: 'Rule Old, deleted' });
  expect(deleted).toHaveTextContent(/^DeletedOldRuleDetails$/);
  const details = within(deleted).getByRole('button', { name: 'Details of Rule Old' });
  expect(details).toHaveAttribute('aria-expanded', 'false');
  await userEvent.click(details);
  expect(details).toHaveAttribute('aria-expanded', 'true');
  // The zone is deleted too, and keeps its name here.
  expect(deleted).toHaveTextContent('"zones": [ "Guest" ]');
  expect(added).not.toHaveTextContent('"name"');
});

it('shows each value that changed, now and after', async () => {
  const live = { zones: [{ id: 'zon_a', name: 'LAN' }, { id: 'zon_b', name: 'Guest' }], rules: [{ id: 'rul_1', name: 'Web', enabled: true, log: false, ports: ['443'], comment: '', to: { zones: ['zon_b'], addresses: ['any'] } }] };
  const head = { zones: [{ id: 'zon_a', name: 'LAN' }], rules: [{ id: 'rul_1', name: 'Web', enabled: false, log: 0, ports: ['80', '443'], to: { zones: ['zon_a'], addresses: ['any'] }, limits: [{ rate: 5 }] }] };
  show(live, head, ['rules', 'rul_1']);
  expect(rows('Rule Web, changed')).toEqual([
    ['enabled', 'on', 'off'],
    ['log', 'off', '0'],
    ['ports', '443', '80, 443'],
    ['comment', 'Empty', 'Not set'],
    // Only the part of "to" that changed. The zone that is gone keeps its name.
    ['to › zones', 'Guest', 'LAN'],
    ['limits', 'Not set', '[{"rate":5}]'],
  ]);
  await userEvent.click(screen.getByRole('button', { name: 'Details of Rule Web' }));
  expect(screen.getByRole('group', { name: 'Rule Web, changed' })).toHaveTextContent(/Now\{ "id": "rul_1".*After\{ "id": "rul_1"/);
});

it('shows two values as JSON that would read the same', () => {
  show({ dns: { port: '53', names: ['a, b'] } }, { dns: { port: 53, names: ['a', 'b'] } }, ['dns', 'dns']);
  expect(rows('DNS, changed')).toEqual([['port', '"53"', '53'], ['names', '["a, b"]', '["a","b"]']]);
});

it('shows a new order as numbered names', () => {
  const [a, b] = [{ id: 'rul_a', name: 'First' }, { id: 'rul_b', name: 'Second' }];
  show({ rules: [a, b] }, { rules: [b, a] }, ['rules', 'rules']);
  const order = within(screen.getByRole('group', { name: 'Order of the rules, changed' }));
  expect(order.getAllByRole('list').map((list) => within(list).getAllByRole('listitem').map((item) => item.textContent))).toEqual([['First', 'Second'], ['Second', 'First']]);
});

it('says of a secret only that it changed', () => {
  const secret = (version: string, isSet = true) => ({ secret: 'sec_1', isSet, version, updatedAt: `2026-12-0${version}T00:00:00Z` });
  show(
    { notifications: { channels: [{ id: 'chn_1', name: 'Mail', email: { password: secret('1'), host: 'a' }, ntfy: {}, telegram: { token: secret('1') } }] } },
    { notifications: { channels: [{ id: 'chn_1', name: 'Mail', email: { password: secret('2'), host: 'b' }, ntfy: { token: secret('1') }, telegram: {} }] } },
    ['notifications.channels', 'chn_1'],
  );
  expect(rows('Notification channel Mail, changed')).toEqual([['email › password', 'Changed'], ['email › host', 'a', 'b'], ['ntfy › token', 'Set'], ['telegram › token', 'Removed']]);
});

it('names a collection it does not know by its path', () => {
  show({ later: { things: [] } }, { later: { things: [{ id: 'x', name: 'X' }] } }, ['later.things', 'x']);
  expect(screen.getByRole('group', { name: 'later.things X, new' })).toBeInTheDocument();
});
