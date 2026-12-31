// SPDX-License-Identifier: AGPL-3.0-or-later
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import { emptyFlow, emptyState, emptyTopology } from '../../test/fleet';
import { FakeEventSource } from '../../test/events';
import { answered, fetchRoutes, jsonResponse } from '../../test/fetch';
import { act, render, renderHook, screen, waitFor, within } from '../../test/render';
import { formatTimestamp } from '../../timezone';
import { configureNetplaneApi, type TargetConfig } from '../api';
import { FleetWorkspace } from '../FleetWorkspace';
import { setRoutePrefix } from '../routing';
import { useFleetData } from '../useFleetData';

const local: TargetConfig = { id: 'local', name: 'Local Andaru Host', driver: 'andaru', endpoint: 'local://engine', enabled: true, poll_interval: 15e9, status: {} };
const ap: TargetConfig = {
  id: 'ap', name: 'Attic AP', driver: 'openwrt', endpoint: 'https://192.0.2.7', enabled: true, poll_interval: 30e9, version: '3',
  status: { last_attempt: '2026-01-02T03:04:05Z', last_error: { message: 'fallback', key: 'netplane.poller.pollFailed', params: { detail: 'connection refused' } } },
};

// An engine that keeps the targets it is sent, but not their secrets, as the real one never answers with them.
function engine(initial: TargetConfig[], refuse?: () => Response) {
  let items = initial;
  const writes: Record<string, unknown>[] = [];
  const mock = fetchRoutes({
    '/api/v1/fleet/state': emptyState,
    '/api/v1/fleet/topology': emptyTopology,
    '/api/v1/fleet/vlans/flow': emptyFlow,
    '/api/v1/fleet/diagnostics': { items: [] },
    'GET /api/v1/fleet/targets': () => jsonResponse(200, { items }),
    'POST /api/v1/fleet/targets': (init) => {
      if (refuse) return refuse();
      const { secrets, ...target } = JSON.parse(String(init?.body)) as TargetConfig & { secrets?: unknown };
      writes.push({ ...target, secrets });
      // The old status stays, so that a screen that shows it for a disabled device is caught.
      const status = items.find((item) => item.id === target.id)?.status;
      items = [...items.filter((item) => item.id !== target.id), { ...target, poll_interval: 30e9, status }];
      return jsonResponse(200, target);
    },
    'DELETE /api/v1/fleet/targets/ap': () => {
      items = items.filter((item) => item.id !== 'ap');
      return jsonResponse(200, { deleted: 'ap' });
    },
  });
  return { mock, writes };
}

function open(props: Partial<Parameters<typeof FleetWorkspace>[0]> = {}, path = '/network/*') {
  render(
    <MemoryRouter initialEntries={['/network/devices']}>
      <Routes><Route path={path} element={<FleetWorkspace csrfToken="csrf" canReadTargets canWrite onSessionLost={() => {}} {...props} />} /></Routes>
    </MemoryRouter>,
  );
}

afterEach(() => {
  configureNetplaneApi(null);
  setRoutePrefix('');
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it('adds a device with the credentials its type needs', async () => {
  const { writes } = engine([local]);
  open();
  expect(await screen.findByText(/^No other devices yet/)).toBeInTheDocument();
  expect(screen.queryByText('Local Andaru Host')).not.toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: 'Add device' }));
  const dialog = within(await screen.findByRole('dialog', { name: 'Add device' }));
  await userEvent.type(dialog.getByRole('textbox', { name: 'Name' }), 'Attic AP');
  await userEvent.click(dialog.getByRole('combobox', { name: 'Type' }));
  await userEvent.click(await screen.findByRole('option', { name: 'OpenWrt' }));
  await userEvent.type(dialog.getByRole('textbox', { name: 'Address' }), 'https://192.0.2.7');
  await userEvent.type(dialog.getByRole('textbox', { name: 'User name' }), 'reader');

  await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
  const password = dialog.getByLabelText(/^Password/);
  expect(password).toHaveAccessibleDescription('This is required.');
  expect(password).toHaveFocus();
  expect(writes).toEqual([]);

  await userEvent.type(password, 'hunter2');
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(writes).toEqual([expect.objectContaining({
    expected_version: '0', name: 'Attic AP', driver: 'openwrt', endpoint: 'https://192.0.2.7', enabled: true, poll_interval: '30s', settings: {}, secrets: { username: 'reader', password: 'hunter2' },
  })]);
  expect(await screen.findByRole('row', { name: /Attic AP.*Not polled yet/ })).toBeInTheDocument();
});

it('says why a device could not be polled, and edits it without asking for its credentials', async () => {
  const { writes } = engine([local, ap]);
  open();
  expect(await screen.findByText('Polling the target failed: connection refused')).toBeInTheDocument();
  expect(screen.getByText(formatTimestamp('2026-01-02T03:04:05Z', 'local'))).toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: 'Edit Attic AP' }));
  const dialog = within(await screen.findByRole('dialog', { name: 'Edit Attic AP' }));
  expect(dialog.queryByLabelText(/^Password/)).not.toBeInTheDocument();
  await userEvent.click(dialog.getByRole('switch', { name: /^Enabled/ }));
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }));

  // A device that is off is not polled: its last failure no longer matters.
  expect(await screen.findByRole('row', { name: /Attic AP.*Disabled/ })).toBeInTheDocument();
  expect(screen.queryByText(/connection refused/)).not.toBeInTheDocument();
  expect(writes[0]).toMatchObject({ id: 'ap', enabled: false, expected_version: '3' });
  expect(writes[0].secrets).toBeUndefined();
});

it('reads nothing while the page is hidden, and reads again when it is shown', async () => {
  let visibility = 'visible';
  vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility as DocumentVisibilityState);
  const { mock } = engine([local, ap]);
  open();
  await screen.findByRole('row', { name: /Attic AP/ });
  const streams = () => FakeEventSource.opened.filter((source) => source.url.endsWith('/fleet/events/stream'));
  const reads = () => mock.mock.calls.filter(([url]) => String(url).endsWith('/state')).length;
  const polled = () => act(() => { streams()[0].dispatchEvent(new MessageEvent('topology.updated', { data: '{"type":"topology.updated"}' })); });
  const before = reads();
  visibility = 'hidden';
  polled();
  expect(reads()).toBe(before);
  visibility = 'visible';
  act(() => { document.dispatchEvent(new Event('visibilitychange')); });
  await waitFor(() => expect(reads()).toBe(before + 1));
  polled();
  await waitFor(() => expect(reads()).toBe(before + 2));
});

// In Andaru the stream that opens again may be of another sign-in, which only a read can tell.
it('reads when the event stream opens again, on a hidden page too, but not when it first opens on one', async () => {
  vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
  const { mock } = engine([local, ap]);
  open();
  await screen.findByRole('row', { name: /Attic AP/ });
  const stream = FakeEventSource.opened.find((source) => source.url.endsWith('/fleet/events/stream'))!;
  const reads = () => mock.mock.calls.filter(([url]) => String(url).endsWith('/state')).length;
  const before = reads();
  act(() => stream.open());
  expect(reads()).toBe(before);
  act(() => { stream.fail(false); stream.open(); });
  await waitFor(() => expect(reads()).toBe(before + 1));
  expect(reads()).toBe(before + 1);
});

it.each([['answered', 200], ['failed', 500]])('uses nothing that a stream which opened again says before the read is %s', async (_, status) => {
  const { mock } = engine([local, ap]);
  open();
  await screen.findByRole('row', { name: /Attic AP/ });
  const stream = FakeEventSource.opened.find((source) => source.url.endsWith('/fleet/events/stream'))!;
  const reads = () => mock.mock.calls.filter(([url]) => String(url).endsWith('/state')).length;
  const polled = () => act(async () => { stream.dispatchEvent(new MessageEvent('topology.updated', { data: '{"type":"topology.updated"}' })); });
  const first = reads();
  act(() => stream.open());
  await waitFor(() => expect(reads()).toBe(first + 1));
  await answered();

  let answer: (response: Response) => void = () => {};
  mock.mockImplementationOnce(() => new Promise((resolve) => { answer = resolve; }));
  act(() => { stream.fail(false); stream.open(); });
  await polled();
  expect(reads()).toBe(first + 2);
  await act(async () => { answer(new Response('{}', { status })); });
  await waitFor(() => expect(reads()).toBe(first + 3));
  await answered();
  await polled();
  await waitFor(() => expect(reads()).toBe(first + 4));
});

it('keeps no event of a stream that opened again before the read is answered', async () => {
  const { mock } = engine([local, ap]);
  configureNetplaneApi({ apiPrefix: '/api/v1/fleet', csrfToken: 'csrf' });
  const { result } = renderHook(() => useFleetData());
  await answered();
  const stream = FakeEventSource.opened.find((source) => source.url.endsWith('/fleet/events/stream'))!;
  const say = (id: string) => act(() => { stream.dispatchEvent(new MessageEvent('link.up', { data: JSON.stringify({ id, type: 'link.up' }) })); });
  act(() => stream.open());
  await answered();
  let answer: () => void = () => {};
  mock.mockImplementationOnce(() => new Promise((resolve) => { answer = () => resolve(jsonResponse(200, emptyState)); }));
  act(() => { stream.fail(false); stream.open(); });
  say('before');
  act(() => { answer(); });
  await answered();
  say('after');
  expect(result.current.events.map((event) => event.id)).toEqual(['after']);
});

it('reads again when the event stream opens, as the poll of its first read may have ended before', async () => {
  const { mock } = engine([local, ap]);
  open();
  await screen.findByRole('row', { name: /Attic AP/ });
  const reads = () => mock.mock.calls.filter(([url]) => String(url).endsWith('/state')).length;
  const before = reads();
  act(() => { FakeEventSource.opened.find((source) => source.url.endsWith('/fleet/events/stream'))!.open(); });
  await waitFor(() => expect(reads()).toBe(before + 1));
});

it.each([[5e9, 5_000], [30e9, 15_000]])('reads as often as the shortest interval of a device needs: %d ns', async (interval, milliseconds) => {
  const timers = vi.spyOn(globalThis, 'setInterval');
  engine([local, { ...ap, poll_interval: interval }, { ...ap, id: 'off', name: 'Off', enabled: false, poll_interval: 7e9 }]);
  open();
  await screen.findByRole('row', { name: /Attic AP/ });
  await waitFor(() => expect(timers).toHaveBeenCalledWith(expect.any(Function), milliseconds));
  expect(timers).not.toHaveBeenCalledWith(expect.any(Function), 7_000);
});

it('keeps the form open on the reason the engine refuses it', async () => {
  engine([ap], () => jsonResponse(400, { error: { code: 'INVALID_TARGET', message: 'fallback', key: 'api.fleet.targetInvalid', params: { detail: 'no such host' } } }));
  open();
  await userEvent.click(await screen.findByRole('button', { name: 'Edit Attic AP' }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
  expect(await dialog.findByRole('alert')).toHaveTextContent('The target settings are not valid: no such host');
  expect(dialog.getByRole('button', { name: 'Save' })).toBeEnabled();
});

it('replaces the saved credentials when asked to', async () => {
  const { writes } = engine([ap]);
  open();
  await userEvent.click(await screen.findByRole('button', { name: 'Edit Attic AP' }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.click(dialog.getByRole('checkbox', { name: /^Replace the saved credentials/ }));
  await userEvent.type(dialog.getByRole('textbox', { name: 'User name' }), 'reader');
  await userEvent.type(dialog.getByLabelText(/^Password/), 'hunter3');
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(writes).toMatchObject([{ id: 'ap', secrets: { username: 'reader', password: 'hunter3' } }]));
});

it('says why a device could not be removed', async () => {
  const { mock } = engine([ap]);
  const answer = mock.getMockImplementation()!;
  mock.mockImplementation((input, init) => init?.method === 'DELETE'
    ? Promise.resolve(jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'fallback', key: 'api.config.changedSinceRead' } }))
    : answer(input, init));
  open();
  await userEvent.click(await screen.findByRole('button', { name: 'Remove Attic AP' }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.click(dialog.getByRole('button', { name: 'Remove' }));
  expect(await dialog.findByRole('alert')).toHaveTextContent('The configuration changed since you read it; reload it and try again.');
});

it.each([
  { button: 'Edit Attic AP', submit: 'Save', method: 'POST', title: 'Your changes may have been saved' },
  { button: 'Remove Attic AP', submit: 'Remove', method: 'DELETE', title: 'This may have been done' },
])('frees the dialog and reads the list again when a $method gets no answer', async ({ button, submit, method, title }) => {
  const { mock } = engine([ap]);
  const answer = mock.getMockImplementation()!;
  const deadline = new AbortController();
  vi.spyOn(AbortSignal, 'timeout').mockReturnValue(deadline.signal);
  mock.mockImplementation((input, init) => init?.method === method
    ? new Promise((_, reject) => { init.signal?.addEventListener('abort', () => reject(deadline.signal.reason as Error)); })
    : answer(input, init));
  open();
  await userEvent.click(await screen.findByRole('button', { name: button }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.click(dialog.getByRole('button', { name: submit }));
  expect(dialog.getByRole('button', { name: 'Cancel' })).toBeDisabled();
  const lists = () => mock.mock.calls.filter(([url, init]) => url === '/api/v1/fleet/targets' && (init?.method ?? 'GET') === 'GET').length;
  const before = lists();

  deadline.abort(new DOMException('signal timed out', 'TimeoutError'));
  expect(await dialog.findByRole('alert', { name: title })).toBeInTheDocument();
  expect(dialog.getByRole('button', { name: 'Cancel' })).toBeEnabled();
  await waitFor(() => expect(lists()).toBeGreaterThan(before));
});

it.each([
  { what: 'the connection was lost', answer: () => Promise.reject(new TypeError('Failed to fetch')) },
  { what: 'the engine did not answer the web server', answer: () => Promise.resolve(jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } })) },
  { what: 'a proxy gave up', answer: () => Promise.resolve(new Response('<html>Gateway Timeout</html>', { status: 504 })) },
  { what: 'the answer broke off', answer: () => Promise.resolve(new Response('{"id":', { status: 200 })) },
])('says that a device may have been saved when $what', async ({ answer: lost }) => {
  const { mock } = engine([ap]);
  const answer = mock.getMockImplementation()!;
  mock.mockImplementation((input, init) => init?.method === 'POST' ? lost() : answer(input, init));
  open();
  await userEvent.click(await screen.findByRole('button', { name: 'Edit Attic AP' }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
  expect(await dialog.findByRole('alert', { name: 'Your changes may have been saved' })).toBeInTheDocument();
});

it('removes a device once confirmed', async () => {
  const { mock } = engine([ap]);
  open();
  await userEvent.click(await screen.findByRole('button', { name: 'Remove Attic AP' }));
  const dialog = within(await screen.findByRole('dialog', { name: 'Remove Attic AP?' }));
  await userEvent.click(dialog.getByRole('button', { name: 'Remove' }));
  expect(await screen.findByText(/^No other devices yet/)).toBeInTheDocument();
  const [, init] = mock.mock.calls.find(([, request]) => request?.method === 'DELETE')!;
  expect(init?.headers).toMatchObject({ 'X-Andaru-CSRF': 'csrf', 'If-Match': '"ap.3"' });
});

it('only lists the devices without configuration.write', async () => {
  engine([ap]);
  open({ canWrite: false });
  expect(await screen.findByText('Attic AP')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Add device|Edit|Remove/ })).not.toBeInTheDocument();
});

it.each([
  ['the targets cannot be read', { canReadTargets: false }],
  // Its targets come from its configuration file.
  ['Netplane runs standalone', { overview: true }],
])('leaves them out when %s', async (_, props) => {
  engine([ap]);
  open(props, 'overview' in props ? '/*' : undefined);
  expect(await screen.findByText('No devices polled yet.')).toBeInTheDocument();
  expect(screen.queryByText('Device connections')).not.toBeInTheDocument();
});
