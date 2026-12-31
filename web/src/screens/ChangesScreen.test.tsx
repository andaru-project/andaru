import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { ApiClient } from '../api';
import { clock, type ChangeState } from '../changes';
import { badgeColor } from '../test/badge';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { apply, pointers, session } from '../test/fixtures';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '../test/render';
import type { Session } from '../types';
import { ChangesScreen } from './ChangesScreen';

const admin = session(['configuration.read', 'configuration.apply', 'configuration.confirm']);
const live = { pointers: { ...pointers, confirmed: '1', live: '1' }, unapplied: true, items: [apply({})] };
const unapplied: ChangeState = { applies: live, head: '5' };

const info = (id: string) => ({ id, createdAt: '2026-11-21T11:00:00Z', actor: 'admin', changedObjectCount: 1 });
const declaration = (zones: Array<{ id: string; name: string; description?: string }>) => ({ schemaVersion: 3, links: [], segments: [], zones, roles: [] });
const preview = (findings: Array<Record<string, string>> = []) => ({ state: 'preview', savedVersion: '5', realizable: !findings.some((finding) => finding.severity === 'error'), resolved: [], files: [], findings });
const history = (...ids: string[]) => ({ state: 'saved', items: ids.map(info) });
const failure = (status: number, code: string, message: string, extra = {}) => () => jsonResponse(status, { error: { code, message, details: [], ...extra } });

function routes(extra: Record<string, unknown> = {}) {
  return fetchRoutes({
    '/api/v1/applies': live,
    '/api/v1/versions?': history('5', '4', '3', '2'),
    '/api/v1/versions/3': { ...info('3'), state: 'saved', value: declaration([{ id: 'zon_a', name: 'LAN' }, { id: 'zon_b', name: 'Guest' }]), changes: [] },
    '/api/v1/versions/4': { ...info('4'), state: 'saved', value: declaration([{ id: 'zon_a', name: 'LAN' }, { id: 'zon_c', name: 'DMZ' }]), changes: [{ collection: 'zones', id: 'zon_b', deleted: true }, { collection: 'zones', id: 'zon_c', created: true }] },
    '/api/v1/versions/5': { ...info('5'), state: 'saved', value: declaration([{ id: 'zon_a', name: 'Inside', description: 'Home' }, { id: 'zon_c', name: 'DMZ' }]), changes: [{ collection: 'zones', id: 'zon_a' }] },
    '/api/v1/versions/6': { ...info('6'), state: 'saved', value: declaration([{ id: 'zon_a', name: 'Inside' }, { id: 'zon_c', name: 'Servers' }]), changes: [{ collection: 'zones', id: 'zon_c' }] },
    '/api/v1/preview/network': preview(),
    ...extra,
  });
}

// The shell passes the same client and callbacks on every render; so does show's rerender.
function show(state: ChangeState, options: { connected?: boolean; who?: Session } = {}) {
  const api = new ApiClient('csrf');
  const onChanged = vi.fn();
  const onSessionLost = vi.fn();
  const screenFor = (next: ChangeState, connected: boolean) => <MemoryRouter><main><ChangesScreen api={api} session={options.who ?? admin} state={next} stateError="" connected={connected} onChanged={onChanged} onSessionLost={onSessionLost} /></main></MemoryRouter>;
  const result = render(screenFor(state, options.connected ?? true));
  return { onChanged, rerender: (next: ChangeState, connected = true) => result.rerender(screenFor(next, connected)) };
}

const versionLists = (fetchMock: ReturnType<typeof fetchRoutes>) => fetchMock.mock.calls.filter(([url]) => String(url).startsWith('/api/v1/versions?'));

it('shows each changed object with its values now and after', async () => {
  routes();
  show(unapplied);
  // Before the review loads, too: the shell already knows a newer version is saved.
  expect(screen.queryByRole('status', { name: 'Confirmed' })).not.toBeInTheDocument();

  const created = await screen.findByLabelText('Zone DMZ, new');
  expect(created).toHaveTextContent(/^NewDMZZoneDetails$/);
  // A changed object lists only the fields that differ, old beside new.
  const changed = screen.getByLabelText('Zone Inside, changed');
  expect(within(changed).getByRole('row', { name: 'name LAN Inside' })).toBeInTheDocument();
  expect(changed).not.toHaveTextContent('"id"');
  expect(within(changed).getByRole('row', { name: 'description Not set Home' })).toBeInTheDocument();
  const deleted = screen.getByLabelText('Zone Guest, deleted');
  expect(deleted).toHaveTextContent(/^DeletedGuestZoneDetails$/);
  expect(screen.getByText('Saved version 5 by admin', { exact: false })).toBeInTheDocument();
  expect(screen.queryByText('Saved version 3 by admin', { exact: false })).not.toBeInTheDocument();
  expect(screen.getByText('Apply 1, saved version 3: Confirmed.')).toBeInTheDocument();
  // Version 4 changed two objects and version 5 one; the summary counts them and names no raw ID.
  expect(screen.getByText('2 changed objects')).toBeInTheDocument();
  expect(screen.getByText('1 changed object')).toBeInTheDocument();
  // The confirmed banner would contradict the pending changes below it.
  expect(screen.queryByRole('status', { name: 'Confirmed' })).not.toBeInTheDocument();
});

it('gives no kind of change the color of a state', async () => {
  routes();
  show(unapplied);
  await screen.findByLabelText('Zone DMZ, new');
  expect(['New', 'Changed', 'Deleted'].map((kind) => badgeColor(screen.getByText(kind)))).toEqual(['gray', 'gray', 'gray']);
});

it('applies the reviewed version with the chosen confirmation window', async () => {
  const fetchMock = routes({ 'POST /api/v1/applies': apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation', deadline: '2026-11-21T12:05:00Z' }) });
  const { onChanged } = show(unapplied);

  await userEvent.click(await screen.findByLabelText('300 seconds'));
  await userEvent.click(screen.getByRole('button', { name: 'Apply saved version 5' }));
  const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
  expect(JSON.parse(String(post?.[1]?.body))).toEqual({ savedVersion: '5', confirmTimeoutSeconds: 300 });
  // Where the button was, before the shell has read of the apply, and with the focus: a second Enter confirms nothing.
  expect(await screen.findByRole('heading', { name: 'Awaiting confirmation' })).toHaveFocus();
  expect(screen.queryByRole('button', { name: /^Apply saved version/ })).not.toBeInTheDocument();
  await userEvent.tab();
  expect(screen.getByRole('button', { name: 'Confirm' })).toHaveFocus();
  expect(onChanged).toHaveBeenCalled();
});

it('applies the version it reviewed when that differs from the head the shell last saw', async () => {
  const fetchMock = routes({ '/api/v1/versions?': history('6', '5', '4', '3'), 'POST /api/v1/applies': apply({ id: '2', savedVersion: '6', state: 'awaiting_confirmation' }) });
  show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 6' }));
  const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
  expect(JSON.parse(String(post?.[1]?.body))).toMatchObject({ savedVersion: '6' });
});

it('keeps the review on the version it loaded until reloaded', async () => {
  let head = '5';
  const fetchMock = routes({ '/api/v1/versions?': () => jsonResponse(200, head === '5' ? history('5', '4', '3') : history('6', '5', '4', '3')) });
  const { rerender } = show(unapplied);
  expect(await screen.findByRole('button', { name: 'Apply saved version 5' })).toBeEnabled();

  head = '6';
  rerender({ ...unapplied, head: '6' });
  expect(screen.getByRole('button', { name: 'Apply saved version 5' })).toBeDisabled();
  expect(screen.getByRole('status', { name: 'Saved version 6 arrived since this review.' })).toBeInTheDocument();
  expect(versionLists(fetchMock)).toHaveLength(1);

  await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
  expect(await screen.findByRole('button', { name: 'Apply saved version 6' })).toBeEnabled();
  expect(screen.queryByText('Saved version 6 arrived since this review.')).not.toBeInTheDocument();
  // The button is gone with its notice.
  await waitFor(() => expect(screen.getByRole('heading', { level: 2 })).toHaveFocus());
});

it('keeps the focus on Reload when an outdated review cannot be read, and when what it reads is outdated too', async () => {
  let answer = () => jsonResponse(200, history('5', '4', '3'));
  const fetchMock = routes({ '/api/v1/versions?': () => answer() });
  const { rerender } = show(unapplied);
  await screen.findByRole('button', { name: 'Apply saved version 5' });
  rerender({ ...unapplied, head: '6' });
  // A browser takes the focus from a button that is disabled; jsdom does not.
  const press = async () => { const reload = screen.getByRole('button', { name: 'Reload' }); const reads = versionLists(fetchMock).length; act(() => reload.focus()); fireEvent.click(reload); act(() => reload.blur()); await waitFor(() => expect(versionLists(fetchMock)).toHaveLength(reads + 1)); };

  answer = failure(503, 'UNAVAILABLE', 'The store is busy.');
  await press();
  await waitFor(() => expect(within(screen.getByRole('alert', { name: 'Review request failed' })).getByRole('button', { name: 'Reload' })).toHaveFocus());

  answer = () => jsonResponse(200, history('5', '4', '3'));
  await press();
  await waitFor(() => expect(within(screen.getByRole('status', { name: 'Saved version 6 arrived since this review.' })).getByRole('button', { name: 'Reload' })).toHaveFocus());
});

it('reloads the review when the server says the saved head moved', async () => {
  const fetchMock = routes({ 'POST /api/v1/applies': failure(412, 'PRECONDITION_FAILED', 'Only the saved head can be applied.') });
  const { onChanged } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByText(/The saved configuration changed since this review/)).toBeInTheDocument();
  expect(onChanged).toHaveBeenCalled();
  expect(versionLists(fetchMock)).toHaveLength(2);
});

it('says which version was refused while it shows the newer one to check', async () => {
  let head = '5';
  routes({
    '/api/v1/versions?': () => jsonResponse(200, head === '5' ? history('5', '4', '3') : history('6', '5', '4', '3')),
    'POST /api/v1/applies': () => { head = '6'; return failure(412, 'PRECONDITION_FAILED', 'Only the saved head can be applied.')(); },
  });
  const { rerender } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  rerender({ ...unapplied, head: '6' });
  expect(await screen.findByRole('button', { name: 'Apply saved version 6' })).toBeInTheDocument();
  expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  expect(screen.getByText('The network preview of saved version 6 found nothing to report.')).toBeInTheDocument();
});

it('takes the focus for a refusal, which went with the button', async () => {
  let refuse: (response: Response) => void = () => {};
  routes({ 'POST /api/v1/applies': () => new Promise<Response>((resolve) => { refuse = resolve; }) });
  show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await act(async () => { refuse(failure(409, 'APPLY_IN_PROGRESS', 'Apply 7 is awaiting confirmation; confirm it or roll it back first.')()); });
  expect(await screen.findByRole('alert')).toHaveFocus();
});

it('reports any other refusal as the server words it, without a reload', async () => {
  const fetchMock = routes({ 'POST /api/v1/applies': failure(409, 'APPLY_IN_PROGRESS', 'Apply 7 is awaiting confirmation; confirm it or roll it back first.') });
  show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByText('Apply 7 is awaiting confirmation; confirm it or roll it back first.')).toBeInTheDocument();
  expect(screen.queryByText(/changed since this review/)).not.toBeInTheDocument();
  expect(versionLists(fetchMock)).toHaveLength(1);
});

it('links the refusal of a standby to the role on System › Backups, for an account that may change it', async () => {
  routes({ 'POST /api/v1/applies': failure(409, 'STANDBY', 'This node is a standby.', { key: 'api.apply.standby' }) });
  const roleAdmin = session(['configuration.read', 'configuration.apply', 'configuration.confirm', 'backups.create']);
  const { unmount } = render(<MemoryRouter><ChangesScreen api={new ApiClient('csrf')} session={roleAdmin} state={unapplied} stateError="" connected onChanged={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByText(/This node is a standby: it accepts no apply until it is taken over/)).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Change the role on System › Backups' })).toHaveAttribute('href', '/system/backups');
  unmount();

  show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByText(/This node is a standby: it accepts no apply until it is taken over/)).toBeInTheDocument();
  expect(screen.queryByRole('link')).not.toBeInTheDocument();
});

it('lists the findings of a refused apply', async () => {
  routes({ 'POST /api/v1/applies': failure(422, 'APPLY_REFUSED', 'This configuration cannot be applied to this firewall as it stands.', {
    findings: [{ severity: 'error', code: 'WOULD_UNCONFIGURE', path: 'enp1s0', message: 'Applying would unconfigure enp1s0.' }],
  }) });
  show(unapplied);
  const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView');

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  const refused = await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  expect(refused).toHaveTextContent('Applying would unconfigure enp1s0.');
  // The title and the findings say it, and the preview's "nothing to report" would contradict them.
  expect(refused).not.toHaveTextContent('as it stands');
  expect(screen.queryByText(/found nothing to report/)).not.toBeInTheDocument();
  expect(within(refused).getByText('Network › Interfaces › enp1s0')).toBeInTheDocument();
  // By the button, as the top of a long page is out of sight there, and with the focus the button lost.
  expect(refused).toHaveFocus();
  expect(scrolled.mock.contexts).toEqual([refused]);
  expect(refused.nextElementSibling).toContainElement(screen.getByRole('button', { name: 'Apply saved version 5' }));
});

it('shows a refusal without taking the focus from whoever went elsewhere, also when its notice moves', async () => {
  let refuse: (response: Response) => void = () => {};
  let applied = false;
  routes({
    '/api/v1/applies': () => jsonResponse(200, applied ? { ...live, unapplied: false } : live),
    'POST /api/v1/applies': () => new Promise<Response>((resolve) => { refuse = resolve; }),
  });
  show(unapplied, { who: session(['configuration.read', 'configuration.write', 'configuration.apply', 'configuration.confirm']) });
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  const elsewhere = await screen.findByRole('textbox');
  act(() => elsewhere.focus());
  await act(async () => { refuse(failure(409, 'APPLY_IN_PROGRESS', 'Apply 7 is awaiting confirmation; confirm it or roll it back first.')()); });
  expect(await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  expect(elsewhere).toHaveFocus();

  // The card with the button goes, as the review it reloads has nothing left to apply.
  await userEvent.click(screen.getByRole('button', { name: 'Apply saved version 5' }));
  const link = document.body.appendChild(document.createElement('button'));
  onTestFinished(() => link.remove());
  link.focus();
  applied = true;
  await act(async () => { refuse(failure(412, 'PRECONDITION_FAILED', 'Only the saved head can be applied.')()); });
  await waitFor(() => expect(screen.queryByRole('button', { name: /^Apply saved version/ })).not.toBeInTheDocument());
  expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  expect(link).toHaveFocus();
});

it.each([
  ['the connection is lost', () => new TypeError('Failed to fetch')],
  ['a proxy gives up waiting for the engine', () => new Response('<html>', { status: 504 })],
  ['the answer breaks off', () => new Response('{"id":', { status: 200 })],
])('says that the state is unknown when %s during the apply', async (_, answer) => {
  routes({ 'POST /api/v1/applies': answer });
  const { rerender } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByRole('alert', { name: 'Connection lost during the apply' })).toHaveTextContent('Its state is unknown.');
  // Until an apply newer than those of before shows what became of it.
  rerender({ applies: { ...live, items: [apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation' }), apply({})] }, head: '5' });
  expect(screen.queryByText('Connection lost during the apply')).not.toBeInTheDocument();
});

it('keeps the refusal on the page when the review it reloads has nothing left to apply', async () => {
  let applied = false;
  routes({
    '/api/v1/applies': () => jsonResponse(200, applied ? { ...live, unapplied: false } : live),
    'POST /api/v1/applies': () => { applied = true; return failure(412, 'PRECONDITION_FAILED', 'Only the saved head can be applied.')(); },
  });
  show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await waitFor(() => expect(screen.queryByRole('button', { name: /^Apply saved version/ })).not.toBeInTheDocument());
  expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toHaveTextContent('The saved configuration changed since this review.');
});

it('drops the refusal of an apply when the review is reloaded', async () => {
  routes({ 'POST /api/v1/applies': failure(409, 'APPLY_IN_PROGRESS', 'Apply 7 is awaiting confirmation; confirm it or roll it back first.') });
  const { rerender } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  rerender({ ...unapplied, head: '6' });
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it('keeps Apply disabled when a reload of the review fails', async () => {
  let reachable = true;
  routes({
    '/api/v1/versions?': () => (reachable ? jsonResponse(200, history('5', '4', '3')) : jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'The store is busy.' } })),
    'POST /api/v1/applies': () => { reachable = false; return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Only the saved head can be applied.' } }); },
  });
  show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByText('The store is busy.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Apply saved version 5' })).toBeDisabled();
});

it('shows only the error when the review cannot load', async () => {
  routes({ '/api/v1/versions?': failure(503, 'UNAVAILABLE', 'The store is busy.') });
  show(unapplied);

  expect(await screen.findByText('The store is busy.')).toBeInTheDocument();
  expect(screen.queryByText(/Nothing to apply/)).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Apply saved version/ })).not.toBeInTheDocument();
});

it('shows the apply that runs in place of Apply', async () => {
  routes({ 'POST /api/v1/applies': () => new Promise<Response>(() => {}) });
  const { rerender } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(screen.queryByRole('button', { name: /^Apply saved version/ })).not.toBeInTheDocument();
  expect(screen.getByRole('status', { name: 'Applying' })).toBeInTheDocument();
  // The shell hears of the apply while its checks run: the tab that applies keeps one status, its own.
  rerender({ applies: { ...live, items: [apply({ id: '2', savedVersion: '5', state: 'activating' }), apply({})] }, head: '5' });
  expect(screen.getByRole('status', { name: 'Applying' })).toBeInTheDocument();
  expect(screen.queryByRole('status', { name: 'Activating' })).not.toBeInTheDocument();
  // Another session's apply of another version, which this one waits behind, still shows.
  rerender({ applies: { ...live, items: [apply({ id: '2', savedVersion: '4', state: 'activating' }), apply({})] }, head: '5' });
  expect(screen.getByRole('status', { name: 'Activating' })).toHaveTextContent('Applying saved version 4');
});

it('names the version it sent while the apply runs, after a reload reviews a newer one', async () => {
  let head = '5';
  routes({ 'POST /api/v1/applies': () => new Promise<Response>(() => {}), '/api/v1/versions?': () => jsonResponse(200, head === '5' ? history('5', '4', '3', '2') : history('6', '5', '4', '3', '2')) });
  const { rerender } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  head = '6';
  rerender({ applies: { ...live, items: [apply({ id: '2', savedVersion: '5', state: 'activating' }), apply({})] }, head: '6' });
  await userEvent.click(within(await screen.findByRole('status', { name: 'Saved version 6 arrived since this review.' })).getByRole('button', { name: 'Reload' }));
  expect(await screen.findByText('Saved version 6 by admin', { exact: false })).toBeInTheDocument();
  expect(screen.getByRole('status', { name: 'Applying' })).toHaveTextContent('Saved version 5 is going live.');
  expect(screen.queryByRole('status', { name: 'Activating' })).not.toBeInTheDocument();
});

it('names the object of a refused setting as the refused version has it, also when a newer one is reviewed meanwhile', async () => {
  let head = '5';
  let refuse: (response: Response) => void = () => {};
  const nat = (name: string) => ({ schemaVersion: 3, links: [], segments: [], zones: [], roles: [], nat: { portForwards: [{ id: 'nat_a', name }] } });
  routes({
    '/api/v1/versions?': () => jsonResponse(200, head === '5' ? history('5', '4', '3', '2') : history('6', '5', '4', '3', '2')),
    '/api/v1/versions/5': { ...info('5'), state: 'saved', value: nat('Web'), changes: [] },
    '/api/v1/versions/6': { ...info('6'), state: 'saved', value: nat('Mail'), changes: [] },
    'POST /api/v1/applies': () => new Promise<Response>((resolve) => { refuse = resolve; }),
  });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  head = '6';
  rerender({ ...unapplied, head });
  await userEvent.click(within(await screen.findByRole('status', { name: 'Saved version 6 arrived since this review.' })).getByRole('button', { name: 'Reload' }));
  expect(await screen.findByText('Saved version 6 by admin', { exact: false })).toBeInTheDocument();

  refuse(failure(422, 'APPLY_REFUSED', 'Refused.', { findings: [{ severity: 'error', code: 'X', path: '/nat/portForwards/0', message: 'Not this one.' }] })());
  const refused = await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  expect(within(refused).getByRole('link', { name: 'Firewall › NAT › Web' })).toHaveAttribute('href', '/firewall/nat');
});

it('shows how the apply of another session ended that only the review knew when Apply was refused', async () => {
  const other = apply({ id: '2', savedVersion: '4', state: 'activating' });
  routes({ '/api/v1/applies': { ...live, items: [other, apply({})] }, 'POST /api/v1/applies': failure(409, 'STANDBY', 'This node is a standby.') });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  rerender({ ...unapplied, applies: { ...live, items: [{ ...other, state: 'failed' }, apply({})] } });
  expect(screen.getByRole('status', { name: 'The last apply failed' })).toBeInTheDocument();
});

it('keeps the notice of an older apply that stayed live beside a refusal', async () => {
  const kept = apply({ id: '2', savedVersion: '4', state: 'failed', reason: { message: 'There is nothing to restore.', key: 'generation.nothingToRestore', params: { detail: 'it cannot be read' } } });
  const applies = { ...live, items: [kept, apply({})] };
  routes({ '/api/v1/applies': applies, 'POST /api/v1/applies': failure(409, 'STANDBY', 'This node is a standby.') });
  show({ ...unapplied, applies });
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  expect(screen.getByRole('status', { name: 'The last apply failed' })).toBeInTheDocument();
});

it('does not show an older apply that was rolled back beside a refusal, but one that came after it', async () => {
  const older = apply({ id: '2', savedVersion: '4', state: 'rolled_back' });
  const applies = { ...live, items: [older, apply({})] };
  routes({ '/api/v1/applies': applies, 'POST /api/v1/applies': failure(409, 'STANDBY', 'This node is a standby.') });
  const { rerender } = show({ ...unapplied, applies });
  // Until then the page says it, and when it was.
  expect(await screen.findByRole('status', { name: 'The last apply was rolled back' })).toHaveTextContent('Apply 2 of saved version 4 at ');

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  expect(screen.queryByText('The last apply was rolled back')).not.toBeInTheDocument();
  expect(screen.getAllByRole('alert')).toHaveLength(1);

  rerender({ ...unapplied, applies: { ...applies, items: [apply({ id: '3', savedVersion: '4', state: 'rolled_back' }), ...applies.items] } });
  expect(screen.getByRole('status', { name: 'The last apply was rolled back' })).toHaveTextContent('Apply 3');
});

it.each([['', false], [' while the standby configuration runs', true]])('blocks the apply on a preview error and links to the page of its setting%s', async (_, standby) => {
  const applies = { ...live, items: [apply({ standby })] };
  const five = { ...info('5'), state: 'saved', value: { ...declaration([]), links: [{ id: 'lnk_a', name: 'Uplink', kind: 'ethernet' }] }, changes: [] };
  routes({ '/api/v1/applies': applies, '/api/v1/versions/5': five, '/api/v1/preview/network': preview([
    { severity: 'error', code: 'HARDWARE_MISSING', path: '/links/0/permanentMac', message: 'No interface with this permanent MAC is present.' },
    { severity: 'warning', code: 'DNS_NOT_APPLIED', path: '', message: 'DNS is not applied.' },
  ]) });
  show({ ...unapplied, applies }, { who: session(['configuration.read', 'configuration.apply', 'status.read']) });

  const blocking = await screen.findByRole('alert', { name: 'These problems block the apply' });
  expect(blocking).toHaveTextContent('No interface with this permanent MAC is present.');
  expect(blocking).not.toHaveTextContent('/links/0');
  expect(within(blocking).getByRole('link', { name: 'Network › Interfaces › Uplink' })).toHaveAttribute('href', '/network/interfaces');
  expect(screen.getByText('DNS is not applied.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Apply saved version 5' })).toBeDisabled();
});

const awaitingApplies = { pointers: { ...pointers, confirmed: '1', live: '2', pending: '2' }, unapplied: false, items: [apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation', deadline: '2026-11-21T12:05:00Z' }), apply({})] };
const awaiting: ChangeState = { applies: awaitingApplies, head: '5' };

it('leaves the focus elsewhere when the apply is accepted, and says it as a status then', async () => {
  let accept: (response: Response) => void = () => {};
  routes({ 'POST /api/v1/applies': () => new Promise<Response>((resolve) => { accept = resolve; }) });
  show(unapplied, { who: session(['configuration.read', 'configuration.write', 'configuration.apply', 'configuration.confirm']) });
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  const elsewhere = await screen.findByRole('textbox');
  act(() => elsewhere.focus());
  await act(async () => { accept(jsonResponse(200, apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation' }))); });
  const heading = await screen.findByRole('heading', { name: 'Awaiting confirmation' });
  expect(elsewhere).toHaveFocus();
  expect(heading.closest('[role=status]')).toHaveTextContent(/^Awaiting confirmation$/);
});

it('says at the top of a page opened during the wait that an apply waits, and leads to it', async () => {
  routes({ '/api/v1/applies': awaitingApplies });
  show(awaiting);
  const heading = await screen.findByRole('heading', { name: 'Awaiting confirmation' });
  expect(heading).not.toHaveFocus();
  // "Every saved change is live" would sound finished.
  expect(screen.queryByRole('heading', { name: 'What would change' })).not.toBeInTheDocument();
  // The countdown ticks outside of every status, or a screen reader would hear each second.
  expect(screen.getByText(/goes back to its previous settings at/).closest('[role=status], [role=alert]')).toBeNull();
  await userEvent.click(within(screen.getByRole('note')).getByRole('button', { name: 'Go to confirmation' }));
  expect(heading).toHaveFocus();
});

const waiting = apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation' });
const heardOf = (...items: Array<ReturnType<typeof apply>>): ChangeState => ({ applies: { ...live, unapplied: false, items: [...items, apply({})] }, head: '5' });
const accept = async (state = unapplied, answer: unknown = waiting) => {
  routes({ 'POST /api/v1/applies': answer });
  const shown = show(state);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('heading', { name: 'Awaiting confirmation' });
  return shown;
};

it('says the wait once: by the focus, and not as a status too', async () => {
  await accept();
  expect(screen.getByRole('heading', { name: 'Awaiting confirmation' }).closest('[role=status]')).toBeNull();
});

it('offers Confirm although the shell last read that the apply activates', async () => {
  const { rerender } = await accept();
  rerender(heardOf(apply({ id: '2', savedVersion: '5', state: 'activating' })));
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();
  expect(screen.queryByRole('status', { name: 'Activating' })).not.toBeInTheDocument();
  // A restore that failed is newer than the wait, though its state is called the same.
  rerender(heardOf(apply({ id: '2', savedVersion: '5', state: 'activating', reason: { message: 'fallback', key: 'generation.requested' } })));
  expect(screen.queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument();
});

it('follows the shell when the apply it accepted was rolled back', async () => {
  const { rerender } = await accept();
  rerender(heardOf(apply({ id: '2', savedVersion: '5', state: 'rolled_back' })));
  expect(screen.queryByRole('heading', { name: 'Awaiting confirmation' })).not.toBeInTheDocument();
  expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
});

it('counts down from the answer until the shell has read of the apply', async () => {
  vi.spyOn(performance, 'now').mockReturnValue(1000);
  await accept(unapplied, { ...waiting, remainingSeconds: 90 });
  expect(screen.getByText(/goes back to its previous settings at/)).toHaveTextContent('(1:30 left)');
});

it('shows the wait in place of Applying when the shell hears of it before the answer', async () => {
  routes({ 'POST /api/v1/applies': () => new Promise<Response>(() => {}) });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  rerender(heardOf(waiting));
  expect(screen.getByRole('heading', { name: 'Awaiting confirmation' })).toHaveFocus();
  expect(screen.queryByRole('status', { name: 'Applying' })).not.toBeInTheDocument();
});

it('does not say that live moved when only the shell is behind', async () => {
  const { rerender } = await accept();
  routes({ '/api/v1/applies': { ...live, pointers: { ...pointers, live: '2', pending: '2' }, items: [waiting, apply({})] } });
  rerender({ ...unapplied, head: '6' });
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
  rerender(unapplied);
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Reload' })).not.toBeInTheDocument());
  expect(screen.queryByText('The live configuration changed since this review.')).not.toBeInTheDocument();
});

it('keeps the answer to Confirm in place, with the focus, when the shell has read it too', async () => {
  const { rerender } = await accept();
  const confirmed = apply({ id: '2', savedVersion: '5', state: 'confirmed' });
  routes({ 'POST /api/v1/applies/2/confirmation': confirmed });
  secondLater();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  const answer = await screen.findByText('Apply 2: Confirmed.');
  const notice = answer.closest('[role=status]');
  expect(notice).toHaveFocus();
  // The wait is over with the answer, not only once the shell has read it.
  expect(screen.queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument();
  rerender(heardOf(confirmed));
  expect(notice).toBeInTheDocument();
  expect(notice).toHaveFocus();
  // It goes with its apply.
  rerender(heardOf(apply({ id: '3', savedVersion: '5', state: 'awaiting_confirmation' }), confirmed));
  expect(notice).not.toBeInTheDocument();
  expect(screen.getByRole('heading', { name: 'Awaiting confirmation' })).not.toHaveFocus();
});

it('keeps a refusal while the apply it waits for runs, and drops it for good when that ends', async () => {
  routes({ 'POST /api/v1/applies': failure(409, 'APPLY_IN_PROGRESS', 'Apply 2 is awaiting confirmation; confirm it or roll it back first.') });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  const other = apply({ id: '2', savedVersion: '4', state: 'awaiting_confirmation' });
  rerender(heardOf(other));
  // It moved out of the preview, and the focus went with it.
  expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toHaveFocus();
  const ended = apply({ id: '2', savedVersion: '4', state: 'rolled_back' });
  rerender({ ...heardOf(ended), applies: { ...live, items: [ended, apply({})] } });
  expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
  rerender(heardOf(apply({ id: '3', savedVersion: '4', state: 'awaiting_confirmation' }), ended));
  expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
});

it('keeps the reason of a refusal whose apply was stored, and failed', async () => {
  routes({ 'POST /api/v1/applies': failure(503, 'REALIZE_UNAVAILABLE', 'The apply machinery is unavailable; inspect the engine journal.') });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  const refused = await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  rerender({ ...unapplied, applies: { ...live, items: [apply({ id: '2', savedVersion: '5', state: 'failed' }), apply({})] } });
  expect(refused).toHaveTextContent('The apply machinery is unavailable');
  expect(refused).toHaveFocus();
});

it('confirms an apply whose own request never got an answer', async () => {
  const fetchMock = routes({ 'POST /api/v1/applies': () => new Promise<Response>(() => {}), 'POST /api/v1/applies/2/confirmation': apply({ id: '2', savedVersion: '5', state: 'confirmed' }) });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  rerender(heardOf(waiting));
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeEnabled();
  secondLater();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(fetchMock).toHaveBeenCalledWith('/api/v1/applies/2/confirmation', expect.objectContaining({ method: 'POST' }));
});

it.each(['confirmed', 'rolled_back', 'failed'] as const)('says no longer that it applies when the apply is %s and its request still hangs', async (state) => {
  routes({ 'POST /api/v1/applies': () => new Promise<Response>(() => {}) });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  const heard = (...items: Array<ReturnType<typeof apply>>) => rerender({ ...unapplied, applies: { ...live, items: [...items, apply({})] } });
  // One of another version says nothing about this request, nor does the standby configuration of this one.
  heard(apply({ id: '2', savedVersion: '4', state }));
  expect(screen.getByRole('status', { name: 'Applying' })).toBeInTheDocument();
  heard(apply({ id: '2', savedVersion: '5', state, standby: true }));
  expect(screen.getByRole('status', { name: 'Applying' })).toBeInTheDocument();
  heard(apply({ id: '3', savedVersion: '5', state }), apply({ id: '2', savedVersion: '4', state }));
  expect(screen.queryByRole('status', { name: 'Applying' })).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Apply saved version 5' })).toBeEnabled();
  // Nor when another apply came after it.
  heard(apply({ id: '4', savedVersion: '4', state: 'failed' }), apply({ id: '3', savedVersion: '5', state }));
  expect(screen.queryByRole('status', { name: 'Applying' })).not.toBeInTheDocument();
});

it('goes on applying when the shell hears of an ended apply that the review knew', async () => {
  const older = { ...live, items: [apply({ id: '2', savedVersion: '5', state: 'rolled_back' }), apply({})] };
  routes({ '/api/v1/applies': older, 'POST /api/v1/applies': () => new Promise<Response>(() => {}) });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  rerender({ ...unapplied, applies: older });
  expect(screen.getByRole('status', { name: 'Applying' })).toBeInTheDocument();
});

it('lets Confirm be sent again when it got no answer', async () => {
  let answers = 0;
  const fetchMock = routes({ '/api/v1/applies': awaitingApplies, 'POST /api/v1/applies/2/confirmation': () => answers++ === 0 ? Promise.reject(new DOMException('', 'TimeoutError')) : jsonResponse(200, apply({ id: '2', savedVersion: '5', state: 'confirmed' })) });
  show(awaiting);
  await screen.findByRole('button', { name: 'Confirm' });
  secondLater();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText(/Cannot reach/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeEnabled();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Apply 2: Confirmed.')).toBeInTheDocument();
  expect(fetchMock.mock.calls.filter(([url]) => String(url).endsWith('/confirmation'))).toHaveLength(2);
});

it('is free for the next apply when a rollback hangs, and its late answer leaves that one alone', async () => {
  let answer: (response: Response) => void = () => {};
  const rolledBack = apply({ id: '2', savedVersion: '5', state: 'rolled_back' });
  const next = apply({ id: '3', savedVersion: '5', state: 'awaiting_confirmation' });
  routes({ 'POST /api/v1/applies/2/rollback': () => new Promise<Response>((resolve) => { answer = resolve; }), 'POST /api/v1/applies': () => new Promise<Response>(() => {}) });
  const { rerender } = show(heardOf(waiting));
  await screen.findByRole('button', { name: 'Roll back' });
  secondLater();
  await userEvent.click(screen.getByRole('button', { name: 'Roll back' }));
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
  rerender({ ...unapplied, applies: { ...live, items: [rolledBack, apply({})] } });
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await act(async () => { answer(jsonResponse(200, rolledBack)); });
  expect(screen.getByRole('status', { name: 'Applying' })).toBeInTheDocument();
  rerender(heardOf(next, rolledBack));
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled();
});

it('gives the focus to the wait of an apply whose answer was lost', async () => {
  routes({ 'POST /api/v1/applies': () => Promise.reject(new TypeError('Failed to fetch')) });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByRole('alert', { name: 'Connection lost during the apply' })).toHaveFocus();
  rerender(heardOf(waiting));
  expect(screen.getByRole('heading', { name: 'Awaiting confirmation' })).toHaveFocus();
  expect(screen.getByRole('group', { name: 'Awaiting confirmation' })).toBeInTheDocument();
});

it.each([['another version', { savedVersion: '4' }], ['a standby configuration', { savedVersion: '5', standby: true }]])('takes no focus for the wait of %s when the answer was lost', async (_, other) => {
  routes({ 'POST /api/v1/applies': () => Promise.reject(new TypeError('Failed to fetch')) });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('alert', { name: 'Connection lost during the apply' });
  rerender(heardOf(apply({ id: '2', state: 'awaiting_confirmation', ...other })));
  expect(screen.getByRole('heading', { name: 'Awaiting confirmation' })).not.toHaveFocus();
});

it('drops a refusal when the apply that the review knew before the shell ends', async () => {
  const other = apply({ id: '2', savedVersion: '4', state: 'awaiting_confirmation' });
  routes({ '/api/v1/applies': { ...live, items: [other, apply({})] }, 'POST /api/v1/applies': failure(409, 'APPLY_IN_PROGRESS', 'Apply 2 is awaiting confirmation; confirm it or roll it back first.') });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  rerender({ ...unapplied, applies: { ...live, items: [other, apply({})] } });
  expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  rerender({ ...unapplied, applies: { ...live, items: [{ ...other, state: 'rolled_back' as const }, apply({})] } });
  expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
});

it('says that the standby configuration runs, not the saved version, while it waits', async () => {
  routes({});
  const { rerender } = show(heardOf(apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation', standby: true })));
  expect(await screen.findByText('The standby configuration is running and waits for you to confirm it.')).toBeInTheDocument();
  expect(screen.getByText(/^The standby configuration made from saved version 5 is running\. Confirm to keep it\. Otherwise the firewall goes back/)).toBeInTheDocument();
  expect(screen.queryByText(/changes are live|Saved version 5 is live/)).not.toBeInTheDocument();
  rerender(heardOf(apply({ id: '3', savedVersion: '5', state: 'awaiting_confirmation' })));
  expect(screen.getByText('Your changes are live and wait for you to confirm them.')).toBeInTheDocument();
  expect(screen.getByText(/^Saved version 5 is live\. Confirm to keep it\./)).toBeInTheDocument();
});

it('keeps a refusal when the standby configuration of its version goes live', async () => {
  routes({ 'POST /api/v1/applies': failure(503, 'REALIZE_UNAVAILABLE', 'The apply machinery is unavailable; inspect the engine journal.') });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  rerender(heardOf(apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation', standby: true })));
  expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  // It does not say that the standby configuration was rolled back.
  rerender(heardOf(apply({ id: '2', savedVersion: '5', state: 'rolled_back', standby: true })));
  expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toBeInTheDocument();
});

it('asks nobody to confirm who may not', async () => {
  routes({ '/api/v1/applies': awaitingApplies });
  show(awaiting, { who: { ...admin, capabilities: admin.capabilities.filter((item) => item !== 'configuration.confirm') } });
  expect(await screen.findByRole('heading', { name: 'Awaiting confirmation' })).toBeInTheDocument();
  expect(screen.queryByRole('note')).not.toBeInTheDocument();
});

describe('a late answer to Apply', () => {
  const rolledBack = apply({ id: '2', savedVersion: '5', state: 'rolled_back' });
  it('leaves Roll back alone, and hides no later apply', async () => {
    let answerApply: (response: Response) => void = () => {};
    let answerRollback: (response: Response) => void = () => {};
    routes({ 'POST /api/v1/applies': () => new Promise<Response>((resolve) => { answerApply = resolve; }), 'POST /api/v1/applies/2/rollback': () => new Promise<Response>((resolve) => { answerRollback = resolve; }) });
    const { rerender } = show(unapplied);
    await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
    rerender(heardOf(waiting));
    secondLater();
    await userEvent.click(screen.getByRole('button', { name: 'Roll back' }));
    await act(async () => { answerApply(failure(503, 'REALIZE_UNAVAILABLE', 'The apply machinery is unavailable; inspect the engine journal.')()); });
    expect(screen.getByRole('button', { name: 'Roll back' })).toBeDisabled();
    await act(async () => { answerRollback(jsonResponse(200, rolledBack)); });
    expect(await screen.findByRole('alert', { name: 'The last apply was rolled back' })).toBeInTheDocument();
    // Another session applies the same version.
    rerender(heardOf(apply({ id: '3', savedVersion: '5', state: 'activating' }), rolledBack));
    expect(screen.getByRole('status', { name: 'Activating' })).toBeInTheDocument();
  });

  // The first Apply hangs; its apply 2 is rolled back, and Apply is pressed again.
  const applyTwice = async (second: () => Response | Promise<Response>) => {
    const answers: Array<(response: Response) => void> = [];
    let first = true;
    routes({
      'POST /api/v1/applies': () => {
        if (!first) return second();
        first = false;
        return new Promise<Response>((resolve) => { answers.push(resolve); });
      },
      'POST /api/v1/applies/2/rollback': rolledBack,
    });
    const { rerender } = show(unapplied);
    await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
    rerender(heardOf(waiting));
    secondLater();
    await userEvent.click(screen.getByRole('button', { name: 'Roll back' }));
    rerender({ ...unapplied, applies: { ...live, items: [rolledBack, apply({})] } });
    const again = await screen.findByRole('button', { name: 'Apply saved version 5' });
    await waitFor(() => expect(again).toBeEnabled());
    await userEvent.click(again);
    return (response: Response) => act(async () => { answers[0](response); });
  };

  it('leaves the next request alone when it is an error', async () => {
    const late = await applyTwice(() => new Promise<Response>(() => {}));
    await late(failure(503, 'REALIZE_UNAVAILABLE', 'The apply machinery is unavailable; inspect the engine journal.')());
    expect(screen.getByRole('status', { name: 'Applying' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply saved version 5' })).not.toBeInTheDocument();
    expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
  });

  it('leaves the next wait alone when it is a success', async () => {
    const late = await applyTwice(() => jsonResponse(200, apply({ id: '3', savedVersion: '5', state: 'awaiting_confirmation' })));
    const heading = await screen.findByRole('heading', { name: 'Awaiting confirmation' });
    await late(jsonResponse(200, waiting));
    expect(heading).toHaveFocus();
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();
  });
});

it.each(['Confirm', 'Roll back'])('takes no other answer while %s runs', async (name) => {
  const never = () => new Promise<Response>(() => {});
  routes({ '/api/v1/applies': awaitingApplies, 'POST /api/v1/applies/2/confirmation': never, 'POST /api/v1/applies/2/rollback': never });
  show(awaiting);
  const button = await screen.findByRole('button', { name });
  secondLater();
  await userEvent.click(button);
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
});

it('drops a refusal once its version is applied after all, and never hides the failure of another', async () => {
  routes({ 'POST /api/v1/applies': failure(422, 'APPLY_REFUSED', 'This configuration cannot be applied.') });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  const failed = apply({ id: '2', savedVersion: '4', state: 'failed' });
  rerender({ ...unapplied, applies: { ...live, items: [failed, apply({})] } });
  expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  expect(screen.getByRole('status', { name: 'The last apply failed' })).toBeInTheDocument();
  rerender(heardOf(apply({ id: '3', savedVersion: '5', state: 'confirmed' }), failed));
  expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
});

it.each([['while it waited', true], ['at once', false]])('says that an apply of the refused version was rolled back, heard of %s', async (_, heardWaiting) => {
  routes({ 'POST /api/v1/applies': failure(422, 'APPLY_REFUSED', 'This configuration cannot be applied.') });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
  // Another session applies it after all.
  if (heardWaiting) {
    rerender(heardOf(waiting));
    expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
    // Its way back takes a while.
    rerender(heardOf({ ...waiting, state: 'activating', reason: { message: 'fallback', key: 'generation.requested' } }));
    expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
  }
  rerender({ ...unapplied, applies: { ...live, items: [apply({ id: '2', savedVersion: '5', state: 'rolled_back' }), apply({})] } });
  expect(screen.getByRole(heardWaiting ? 'alert' : 'status', { name: 'The last apply was rolled back' })).toBeInTheDocument();
  expect(screen.queryByRole('alert', { name: 'Saved version 5 could not be applied' })).not.toBeInTheDocument();
});

it('still says that the answer was lost when the connection is back and nothing started', async () => {
  routes({ 'POST /api/v1/applies': () => Promise.reject(new TypeError('Failed to fetch')) });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  await screen.findByRole('alert', { name: 'Connection lost during the apply' });
  rerender(unapplied, false);
  rerender(unapplied, true);
  expect(screen.getByRole('alert', { name: 'Connection lost during the apply' })).toBeInTheDocument();
});

it('does not call the review outdated when only the shell is behind', async () => {
  routes({ '/api/v1/applies': { ...live, unapplied: false, items: [waiting, apply({})] } });
  show(unapplied);
  await screen.findByText('Nothing to apply: every saved change is live.');
  expect(screen.queryByText(/has unapplied changes since this review/)).not.toBeInTheDocument();
});

it('keeps the wait in view as the page above it changes, until the person scrolls', async () => {
  let top = 100;
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(() => new DOMRect(0, top, 0, 0));
  const scroll = vi.spyOn(Element.prototype, 'scrollIntoView');
  const { rerender } = await accept();
  rerender(heardOf(waiting));
  scroll.mockClear();
  // The shell reads the same again: nothing moved, so nothing scrolls.
  rerender(heardOf(waiting));
  expect(scroll).not.toHaveBeenCalled();
  top = -200;
  rerender(heardOf(waiting));
  expect(scroll).toHaveBeenCalledTimes(1);
  act(() => { window.dispatchEvent(new Event('wheel')); });
  top = 300;
  rerender(heardOf(waiting));
  expect(scroll).toHaveBeenCalledTimes(1);
});

it('shows an apply that failed beside the Apply button', async () => {
  routes({ 'POST /api/v1/applies': apply({ id: '2', savedVersion: '5', state: 'rolled_back', reason: { message: 'fallback', key: 'generation.deadline' } }) });
  show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  const failed = await screen.findByRole('alert', { name: 'The last apply was rolled back' });
  expect(failed).toHaveTextContent('Apply 2 of saved version 5 is not live. Nobody confirmed the apply in time, so it was rolled back.');
  expect(failed).toHaveFocus();
  expect(failed.nextElementSibling).toContainElement(screen.getByRole('button', { name: 'Apply saved version 5' }));
  expect(failed.getAttribute('style')).toContain('--mantine-color-red-light');
  expect(screen.queryByText('The network preview of saved version 5 found nothing to report.')).not.toBeInTheDocument();
  // The one at the top stays, for whoever opens the page later, and is not announced too.
  expect(screen.getByRole('note', { name: 'The last apply was rolled back' })).toBeInTheDocument();
  expect(screen.queryByRole('status', { name: 'The last apply was rolled back' })).not.toBeInTheDocument();
});

interface Ends { resolve(response: Response): void; reject(error: Error): void }

describe('an apply that ends while the page shows its wait', () => {
  const over = (state: 'rolled_back' | 'failed'): ChangeState => ({ applies: { ...awaitingApplies, pointers: { ...pointers, confirmed: '1', live: '1' }, unapplied: true, items: [apply({ id: '2', savedVersion: '5', state, reason: { message: 'fallback', key: 'generation.deadline' } }), apply({})] }, head: '5' });

  it.each([['rolled_back', 'The last apply was rolled back'], ['failed', 'The last apply failed']] as const)('is said where the wait was when it is %s, with the focus that a button of the wait had', async (state, name) => {
    routes({ '/api/v1/applies': awaitingApplies });
    const { rerender } = show(awaiting);
    act(() => screen.getByRole('button', { name: 'Confirm' }).focus());
    rerender(over(state));
    const notice = screen.getByRole('alert', { name });
    expect(notice).toHaveTextContent('Apply 2 of saved version 5 is not live. Nobody confirmed the apply in time, so it was rolled back.');
    expect(notice).toHaveFocus();
  });

  // A browser drops the focus of a button that is disabled; jsdom keeps it.
  const dropFocus = () => act(() => (document.activeElement as HTMLElement).blur());

  it('takes the focus that Confirm lost when its time was over', () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    onTestFinished(() => { vi.useRealTimers(); });
    routes({ '/api/v1/applies': awaitingApplies });
    const now = vi.spyOn(performance, 'now').mockReturnValue(1000);
    const { rerender } = show({ ...awaiting, windowEnd: 5000 });
    act(() => screen.getByRole('button', { name: 'Confirm' }).focus());
    now.mockReturnValue(5000);
    act(() => { vi.advanceTimersByTime(1000); });
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
    dropFocus();
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
  });

  it('takes the focus from the answer of a Confirm that came too late', async () => {
    routes({ '/api/v1/applies': awaitingApplies, 'POST /api/v1/applies/2/confirmation': failure(409, 'APPLY_WINDOW_ENDED', 'The time to confirm has ended.') });
    const { rerender } = show(awaiting);
    secondLater();
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(await screen.findByText('The time to confirm has ended.')).toBeInTheDocument();
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
    expect(screen.queryByText('The time to confirm has ended.')).not.toBeInTheDocument();
  });

  it('keeps the focus as it moves into the preview that is read again when the connection is back', async () => {
    let applies: unknown = awaitingApplies;
    const fetchMock = routes({ '/api/v1/applies': () => jsonResponse(200, applies) });
    const { rerender } = show(awaiting);
    // The review must have been read, as it is read again only once no request is out.
    await waitFor(() => expect(versionLists(fetchMock)).toHaveLength(1));
    await act(async () => { await Promise.all(fetchMock.mock.results.map((result) => result.value)); });
    act(() => screen.getByRole('button', { name: 'Confirm' }).focus());
    rerender(awaiting, false);
    applies = over('rolled_back').applies;
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
    await screen.findByRole('button', { name: 'Apply saved version 5' });
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
  });

  it('leaves whoever applied, and then pressed elsewhere to read', async () => {
    const { rerender } = await accept();
    await userEvent.click(screen.getByRole('heading', { name: 'What is live' }));
    dropFocus();
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).not.toHaveFocus();
  });

  it.each([
    ['the wait for the answer', () => new Promise(() => {}), 'Applying'],
    ['the wait while it starts', apply({ id: '2', savedVersion: '5', state: 'activating' }), 'Activating'],
  ])('takes the focus of whoever applied, and then clicked %s', async (_, answer, title) => {
    routes({ 'POST /api/v1/applies': answer });
    const { rerender } = show(unapplied);
    await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
    await userEvent.click(await screen.findByRole('status', { name: title }));
    dropFocus();
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
  });

  it('does not say that an apply is not live when nothing could be restored', async () => {
    const { rerender } = await accept();
    const failed = apply({ id: '2', savedVersion: '5', state: 'failed', reason: { message: 'fallback', key: 'generation.nothingToRestore', params: { detail: 'it cannot be read' } } });
    rerender({ ...unapplied, applies: { ...live, pointers: { ...pointers, live: '2' }, items: [failed, apply({})] } });
    const notice = screen.getByRole('alert', { name: 'The last apply failed' });
    expect(notice).toHaveTextContent('The apply was not rolled back: there is nothing to restore: it cannot be read.');
    expect(notice).not.toHaveTextContent('is not live');
  });

  it.each([['another version', { savedVersion: '6' }], ['the standby configuration', { savedVersion: '5', standby: true }]])('is said beside an older refusal when it is of %s, and takes the focus of whoever was at its wait', async (_, other) => {
    routes({ 'POST /api/v1/applies': failure(422, 'APPLY_REFUSED', 'This configuration cannot be applied.') });
    const { rerender } = show(unapplied);
    await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
    await screen.findByRole('alert', { name: 'Saved version 5 could not be applied' });
    rerender(heardOf(apply({ id: '2', ...other, state: 'awaiting_confirmation' })));
    act(() => screen.getByRole('button', { name: 'Roll back' }).focus());
    rerender({ ...unapplied, applies: { ...live, items: [apply({ id: '2', ...other, state: 'rolled_back' }), apply({})] } });
    const notice = screen.getByRole('alert', { name: 'The last apply was rolled back' });
    expect(notice).toHaveTextContent(`Apply 2 of saved version ${other.savedVersion} is not live.`);
    expect(notice).toHaveFocus();
    expect(screen.getByRole('alert', { name: 'Saved version 5 could not be applied' })).toBeInTheDocument();
  });

  it('takes the focus of whoever applied, and then scrolled with a finger', async () => {
    const { rerender } = await accept();
    fireEvent.pointerDown(screen.getByRole('heading', { name: 'What is live' }));
    fireEvent.pointerCancel(screen.getByRole('heading', { name: 'What is live' }));
    dropFocus();
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
  });

  it('is said for the apply of another session, while the own request still hangs', async () => {
    routes({ 'POST /api/v1/applies': () => new Promise(() => {}) });
    const { rerender } = show(unapplied);
    await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
    const own = apply({ id: '2', savedVersion: '5', state: 'rolled_back' });
    rerender(heardOf(apply({ id: '3', savedVersion: '4', state: 'awaiting_confirmation' }), own));
    rerender({ ...unapplied, applies: { ...live, items: [apply({ id: '3', savedVersion: '4', state: 'rolled_back' }), own, apply({})] } });
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveTextContent('Apply 3 of saved version 4 is not live.');
  });

  it.each([
    ['is answered', (end: Ends) => end.resolve(jsonResponse(200, apply({ id: '3', savedVersion: '5', state: 'rolled_back' })))],
    ['loses its connection', (end: Ends) => end.reject(new TypeError('Failed to fetch'))],
  ])('goes with the next Apply, and with a reload, also when the own request %s after that', async (_, finish) => {
    let end: Ends = { resolve: () => {}, reject: () => {} };
    routes({ 'POST /api/v1/applies': () => new Promise((resolve, reject) => { end = { resolve, reject }; }) });
    const { rerender } = show(unapplied);
    const press = async () => { const button = await screen.findByRole('button', { name: 'Apply saved version 5' }); await waitFor(() => expect(button).toBeEnabled()); await userEvent.click(button); };
    await press();
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toBeInTheDocument();
    await press();
    expect(screen.queryByRole('alert', { name: 'The last apply was rolled back' })).not.toBeInTheDocument();
    const third = apply({ id: '3', savedVersion: '5', state: 'rolled_back' });
    rerender({ ...unapplied, head: '6', applies: { ...live, items: [third, apply({})] } });
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    await act(async () => finish(end));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('is said for an apply whose answer was lost, and which was over when the connection came back', async () => {
    routes({ 'POST /api/v1/applies': () => { throw new TypeError('Failed to fetch'); } });
    const { rerender } = show(unapplied);
    await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
    expect(await screen.findByRole('alert', { name: 'Connection lost during the apply' })).toHaveFocus();
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
  });

  it('is not contradicted by the review that was read during the wait', async () => {
    routes({ '/api/v1/applies': awaitingApplies });
    const { rerender } = show(awaiting);
    // The review was read: once it is confirmed, it says that nothing is left.
    rerender({ ...awaiting, applies: { ...awaitingApplies, items: [apply({ id: '2', savedVersion: '5', state: 'confirmed' })] } });
    expect(await screen.findByText('Nothing to apply: every saved change is live.')).toBeInTheDocument();
    rerender(over('rolled_back'));
    expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument();
    expect(screen.queryByText('Nothing to apply: every saved change is live.')).not.toBeInTheDocument();
  });

  it('leaves the focus and the page alone for whoever is elsewhere', async () => {
    routes({ '/api/v1/applies': awaitingApplies });
    const scroll = vi.spyOn(HTMLElement.prototype, 'scrollIntoView').mockImplementation(() => undefined);
    const { rerender } = show(awaiting);
    // Opened during the wait: the focus is nowhere yet, and the person reads.
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).not.toHaveFocus();
    expect(scroll).not.toHaveBeenCalled();
  });

  it('is not said there on a page opened later, nor when only the connection is lost', async () => {
    routes({ '/api/v1/applies': awaitingApplies });
    const { rerender } = show(awaiting);
    rerender(awaiting, false);
    expect(screen.queryByRole('alert', { name: 'The last apply was rolled back' })).not.toBeInTheDocument();
    cleanup();
    show(over('rolled_back'));
    expect(screen.getByRole('status', { name: 'The last apply was rolled back' })).toBeInTheDocument();
    expect(screen.queryByRole('alert', { name: 'The last apply was rolled back' })).not.toBeInTheDocument();
  });

  it('is said there for an apply that cut the connection until it was rolled back', async () => {
    routes({ 'POST /api/v1/applies': () => new Promise(() => {}) });
    const { rerender } = show(unapplied);
    await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
    rerender(over('rolled_back'));
    expect(screen.getByRole('alert', { name: 'The last apply was rolled back' })).toHaveFocus();
  });
});

// secondLater moves the clock past the second in which Confirm and Roll back ignore presses.
function secondLater() {
  const now = performance.now() + 1000;
  vi.spyOn(performance, 'now').mockReturnValue(now);
}

it.each([['Confirm', '/confirmation'], ['Roll back', '/rollback']])('ignores a press on %s in the first second after it appears', async (name, path) => {
  const now = vi.spyOn(performance, 'now').mockReturnValue(5000);
  const fetchMock = routes({ 'POST /api/v1/applies': waiting, [`POST /api/v1/applies/2${path}`]: apply({ id: '2', savedVersion: '5', state: 'confirmed' }) });
  const sent = () => fetchMock.mock.calls.filter(([url]) => String(url).endsWith(path));
  show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  const button = await screen.findByRole('button', { name });
  now.mockReturnValue(5999);
  await userEvent.click(button);
  expect(sent()).toHaveLength(0);
  expect(button).toBeEnabled();
  now.mockReturnValue(6000);
  await userEvent.click(button);
  expect(sent()).toHaveLength(1);
});

it('ignores a press meant for one apply when the next one took its place', async () => {
  const fetchMock = routes({ '/api/v1/applies': awaitingApplies });
  const { rerender } = show(awaiting);
  await screen.findByRole('button', { name: 'Confirm' });
  secondLater();
  rerender({ ...awaiting, applies: { ...awaitingApplies, items: [apply({ id: '3', savedVersion: '5', state: 'awaiting_confirmation' }), ...awaitingApplies.items] } });
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(fetchMock.mock.calls.filter(([url]) => String(url).endsWith('/confirmation'))).toHaveLength(0);
});

it('confirms an apply awaiting confirmation and reports the server answer', async () => {
  const fetchMock = routes({ '/api/v1/applies': awaitingApplies, 'POST /api/v1/applies/2/confirmation': apply({ id: '2', savedVersion: '5', state: 'confirmed' }) });
  const { onChanged } = show(awaiting);

  expect(screen.getByText(/goes back to its previous settings at/)).toHaveTextContent(clock('2026-11-21T12:05:00Z'));
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeInTheDocument();
  secondLater();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(fetchMock).toHaveBeenCalledWith('/api/v1/applies/2/confirmation', expect.objectContaining({ method: 'POST' }));
  expect(await screen.findByText('Apply 2: Confirmed.')).toBeInTheDocument();
  expect(onChanged).toHaveBeenCalled();
});

it('shows the time left to confirm beside the time of day', () => {
  routes({ '/api/v1/applies': awaitingApplies });
  vi.spyOn(performance, 'now').mockReturnValue(1000);
  show({ ...awaiting, windowEnd: 91_000 });

  expect(screen.getByText(/goes back to its previous settings at/)).toHaveTextContent(`${clock('2026-11-21T12:05:00Z')} (1:30 left)`);
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled();
});

it('offers no Confirm once the time to confirm is over', () => {
  routes({ '/api/v1/applies': awaitingApplies });
  vi.spyOn(performance, 'now').mockReturnValue(1000);
  show({ ...awaiting, windowEnd: 1000 });

  expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeEnabled();
});

it.each(['generation.requested', 'generation.requestedLastKnownGood'])('rolls back an apply awaiting confirmation, for the reason %s', async (key) => {
  const fetchMock = routes({ '/api/v1/applies': awaitingApplies, 'POST /api/v1/applies/2/rollback': apply({ id: '2', savedVersion: '5', state: 'rolled_back', reason: { message: 'fallback', key } }) });
  show(awaiting);

  secondLater();
  await userEvent.click(screen.getByRole('button', { name: 'Roll back' }));
  expect(fetchMock).toHaveBeenCalledWith('/api/v1/applies/2/rollback', expect.objectContaining({ method: 'POST' }));
  // It is what was asked for: no alarm.
  const [notice] = await screen.findAllByRole('status', { name: 'The last apply was rolled back' });
  expect(notice).toHaveTextContent('Apply 2 of saved version 5 is not live. The apply was rolled back on request');
  expect(notice).toHaveFocus();
  expect(notice.getAttribute('style')).toContain('--mantine-color-blue-light');
  expect(screen.getAllByText('The last apply was rolled back')).toHaveLength(2);
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(screen.queryByText(/^Apply 2: Rolled back/)).not.toBeInTheDocument();
  // The shell has yet to hear of it, and the review was read during the wait.
  await act(async () => { await Promise.all(fetchMock.mock.results.map((result) => result.value)); });
  expect(screen.queryByText('Nothing to apply: every saved change is live.')).not.toBeInTheDocument();
});

it('keeps the notice of a lost apply when the shell hears of an older one that the review knew', async () => {
  const reapplied = { pointers: { ...pointers, confirmed: '2', live: '2' }, unapplied: true, items: [apply({ id: '2', savedVersion: '4' }), apply({})] };
  routes({ '/api/v1/applies': reapplied, 'POST /api/v1/applies': () => { throw new TypeError('Failed to fetch'); } });
  const { rerender } = show(unapplied);
  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByRole('alert', { name: 'Connection lost during the apply' })).toBeInTheDocument();

  rerender({ applies: reapplied, head: '5' });
  expect(screen.getByRole('alert', { name: 'Connection lost during the apply' })).toBeInTheDocument();
  rerender({ applies: { ...reapplied, items: [apply({ id: '3', savedVersion: '5' }), ...reapplied.items] }, head: '5' });
  expect(screen.queryByRole('alert', { name: 'Connection lost during the apply' })).not.toBeInTheDocument();
});

it('says the state is unknown when the connection is lost while awaiting confirmation, and still offers the actions', async () => {
  routes({ '/api/v1/applies': awaitingApplies });
  show(awaiting, { connected: false });

  expect(await screen.findByRole('alert', { name: 'Connection lost' })).toHaveTextContent(`Connection lost: the firewall will roll back at ${clock('2026-11-21T12:05:00Z')} unless this apply is confirmed. Its state is unknown until the firewall answers again.`);
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeInTheDocument();
});

it('shows the review read-only without the apply and confirm capabilities', async () => {
  routes();
  show(unapplied, { who: session(['configuration.read']) });

  expect(await screen.findByLabelText('Zone DMZ, new')).toBeInTheDocument();
  expect(screen.getByText('Your account can review changes but not apply them.')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Apply saved version/ })).not.toBeInTheDocument();
});

it('says the factory network runs when nothing was applied', async () => {
  const none = { pointers, unapplied: false, items: [] };
  routes({ '/api/v1/applies': none, '/api/v1/versions?': history('0') });
  show({ applies: none, head: '0' });

  expect(screen.getByText('Nothing has been applied; the firewall runs its factory network.')).toBeInTheDocument();
  expect(await screen.findByText('Nothing to apply: every saved change is live.')).toBeInTheDocument();
  expect(screen.getByText('No apply yet.')).toBeInTheDocument();
});

it('lists the last 20 applies', async () => {
  const many = { pointers: { ...pointers, confirmed: '25', live: '25' }, unapplied: false, items: Array.from({ length: 25 }, (_, index) => apply({ id: String(25 - index), savedVersion: '5' })) };
  routes({ '/api/v1/applies': many });
  show({ applies: many, head: '5' });

  const table = screen.getByRole('table', { name: 'Apply history' });
  expect(within(table).getAllByRole('row')).toHaveLength(21);
  expect(await screen.findByText('Nothing to apply: every saved change is live.')).toBeInTheDocument();
});

const refusal = failure(422, 'APPLY_REFUSED', 'This configuration cannot be applied to this firewall as it stands.', {
  findings: [{ severity: 'error', code: 'WOULD_UNCONFIGURE', path: 'enp1s0', message: 'Applying would unconfigure enp1s0.' }],
});

it('is not stale when the review saw a newer apply than the shell last polled', async () => {
  // Another session applied version 4 after the shell's last poll, which still shows apply 1 of version 3.
  const reapplied = { pointers: { ...pointers, confirmed: '2', live: '2' }, unapplied: true, items: [apply({ id: '2', savedVersion: '4' }), apply({})] };
  routes({ '/api/v1/applies': reapplied });
  show(unapplied);

  expect(await screen.findByRole('button', { name: 'Apply saved version 5' })).toBeEnabled();
  expect(screen.queryByText(/since this review/)).not.toBeInTheDocument();
  expect(screen.queryByLabelText('Zone DMZ, new')).not.toBeInTheDocument();
});

it('is stale when the shell saw a newer apply that moved live, and Reload refreshes the shell too', async () => {
  routes();
  const { onChanged } = show({ applies: { ...live, pointers: { ...live.pointers, live: '2' }, items: [apply({ id: '2', savedVersion: '3', state: 'confirmed' }), apply({})] }, head: '5' });

  expect(await screen.findByRole('status', { name: 'The live configuration changed since this review.' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Apply saved version 5' })).toBeDisabled();
  await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
  expect(onChanged).toHaveBeenCalled();
});

it.each(['failed', 'rolled_back'] as const)('is not stale when a newer apply %s and left live as the review read it', async (state) => {
  routes();
  show({ applies: { ...live, items: [apply({ id: '2', savedVersion: '3', state }), apply({})] }, head: '5' });

  expect(await screen.findByRole('button', { name: 'Apply saved version 5' })).toBeEnabled();
  expect(screen.queryByText(/since this review/)).not.toBeInTheDocument();
});

it('is stale when the apply the review saw live was rolled back', async () => {
  // The review loaded while apply 2 awaited confirmation; it has since rolled back to apply 1.
  routes({ '/api/v1/applies': { pointers: { ...pointers, confirmed: '1', pending: '2', live: '2' }, unapplied: true, items: [apply({ id: '2', savedVersion: '4', state: 'awaiting_confirmation' }), apply({})] } });
  show({ applies: { ...live, items: [apply({ id: '2', savedVersion: '4', state: 'rolled_back' }), apply({})] }, head: '5' });

  expect(await screen.findByRole('status', { name: 'The live configuration changed since this review.' })).toBeInTheDocument();
});

it('offers a reload when the review cannot load', async () => {
  let reachable = false;
  routes({ '/api/v1/versions?': () => (reachable ? jsonResponse(200, history('5', '4', '3')) : jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'The store is busy.' } })) });
  show(unapplied);

  const failed = await screen.findByRole('alert', { name: 'Review request failed' });
  reachable = true;
  await userEvent.click(within(failed).getByRole('button', { name: 'Reload' }));
  expect(await screen.findByRole('button', { name: 'Apply saved version 5' })).toBeEnabled();
});

it('reloads the review when the connection comes back, dropping old answers', async () => {
  const fetchMock = routes({ 'POST /api/v1/applies': refusal });
  const { rerender } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByText('Applying would unconfigure enp1s0.')).toBeInTheDocument();
  rerender(unapplied, false);
  rerender(unapplied, true);
  expect(versionLists(fetchMock)).toHaveLength(2);
  expect(screen.queryByText('Applying would unconfigure enp1s0.')).not.toBeInTheDocument();
  expect(screen.queryByText('This configuration cannot be applied to this firewall as it stands.')).not.toBeInTheDocument();
});

it('drops the findings of a refused apply on confirm or roll back', async () => {
  routes({ 'POST /api/v1/applies': refusal, 'POST /api/v1/applies/2/confirmation': apply({ id: '2', savedVersion: '5', state: 'confirmed' }) });
  const { rerender } = show(unapplied);

  await userEvent.click(await screen.findByRole('button', { name: 'Apply saved version 5' }));
  expect(await screen.findByText('Applying would unconfigure enp1s0.')).toBeInTheDocument();
  rerender(awaiting);
  secondLater();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Apply 2: Confirmed.')).toBeInTheDocument();
  expect(screen.queryByText('Applying would unconfigure enp1s0.')).not.toBeInTheDocument();
});

it('treats immediate-effect saves (unapplied: false) as already live and skips preview and Apply', async () => {
  const synced = { pointers: { ...pointers, confirmed: '1', live: '1' }, unapplied: false, items: [apply({})] };
  const fetchMock = routes({ '/api/v1/applies': synced });
  show({ applies: synced, head: '5' });

  expect(screen.getByRole('status', { name: 'Confirmed' })).toHaveTextContent('Apply 1 of saved version 3 is confirmed.');
  expect(await screen.findByText('Nothing to apply: every saved change is live.')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Apply saved version/ })).not.toBeInTheDocument();
  expect(fetchMock.mock.calls.some(([url]) => String(url).startsWith('/api/v1/preview/network'))).toBe(false);
});

it('shows nothing for a reason whose text is empty', async () => {
  routes();
  const empty = { message: '', key: 'common.detail', params: { detail: '' } };
  show({ applies: { ...live, items: [apply({ id: '2', savedVersion: '3', state: 'failed', reason: empty }), apply({})] }, head: '5' });
  expect(screen.getByRole('status', { name: 'The last apply failed' }).textContent).toMatch(/Apply 2 of saved version 3 at [^.]+\.$/);
  const history = screen.getByRole('table', { name: 'Apply history' });
  expect(within(history).getAllByRole('row')[1]).toHaveTextContent('—');
});

it('offers the saved head when the live generation is the standby configuration derived from it', async () => {
  const standbyLive = { pointers: { ...pointers, confirmed: '1', live: '1' }, unapplied: true, items: [apply({ savedVersion: '5', standby: true })] };
  const fetchMock = routes({ '/api/v1/applies': standbyLive, 'POST /api/v1/applies': apply({ id: '2', savedVersion: '5', state: 'awaiting_confirmation' }) });
  show({ applies: standbyLive, head: '5' });

  expect(await screen.findByRole('status', { name: 'The standby configuration runs' })).toHaveTextContent('Apply 1 runs the standby configuration derived from saved version 5. Applying a saved version runs it in full.');
  // No saved version describes the live network: the review tells no difference from one, and the network preview stays.
  expect(await screen.findByText('The live network is the standby configuration, which no saved version describes. Once the node is active, applying saved version 5 runs it in full.')).toBeInTheDocument();
  expect(screen.queryByText('Saved version 5 by admin', { exact: false })).not.toBeInTheDocument();
  expect(screen.queryByText('The saved versions end where the live one started.')).not.toBeInTheDocument();
  expect(screen.getByRole('heading', { name: 'Network preview' })).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Apply saved version 5' }));
  const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
  expect(JSON.parse(String(post?.[1]?.body))).toMatchObject({ savedVersion: '5' });
});
