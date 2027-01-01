import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { answered, fetchQueue, fetchRoutes, jsonResponse } from './test/fetch';
import { openStreams } from './test/events';
import { act, render, screen, waitFor, within } from './test/render';
import { pointers } from './test/fixtures';
import { App } from './App';
import { chooseLocale } from './i18n';

vi.mock('./i18n', async (importOriginal) => ({ ...await importOriginal<typeof import('./i18n')>(), locales: ['en', 'de'], chooseLocale: vi.fn() }));

const account = { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' };
const session = (capabilities: string[]) => ({ account, capabilities, csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800 });

beforeEach(() => {
  vi.mocked(chooseLocale).mockClear();
  window.history.pushState({}, '', '/');
  // jsdom here has no storage; the shell must work without one, and one test needs it to remember.
  const stored = new Map<string, string>();
  vi.stubGlobal('localStorage', { getItem: (key: string) => stored.get(key) ?? null, setItem: (key: string, value: string) => { stored.set(key, value); } });
});

it('shows a session-expiry state instead of leaving stale privileged controls', async () => {
  let expired = false;
  fetchRoutes({
    '/api/v1/session': () => (expired ? signedOut() : jsonResponse(200, session(['audit.read']))),
    '/api/v1/audit/events': () => { expired = true; return jsonResponse(401, { error: { code: 'SESSION_EXPIRED', message: 'Sign in again.', details: [] } }); },
  });
  window.history.pushState({}, '', '/system/audit');
  render(<App />);

  expect(await screen.findByRole('alert')).toHaveTextContent('Your session expired or was revoked. Any unsaved changes were lost.');
  expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
});

it("applies the account's language once signed in", async () => {
  fetchRoutes({
    '/api/v1/session': session([]),
    '/api/v1/session/preferences': { language: 'de' },
  });
  render(<App />);

  await vi.waitFor(() => expect(chooseLocale).toHaveBeenCalledWith('de'));
});

it('offers a bounded retry when the web service is disconnected', async () => {
  fetchQueue(new TypeError('connection refused'));
  render(<App />);

  expect(await screen.findByRole('alert')).toHaveTextContent('Cannot reach the Andaru service');
  expect(screen.getByRole('button', { name: 'Retry connection' })).toBeInTheDocument();
});

it('shows only the navigation the capabilities allow and routes between pages', async () => {
  fetchRoutes({
    '/api/v1/session': session(['users.read', 'audit.read']),
    '/api/v1/users': { items: [] },
    '/api/v1/roles': { items: [] },
    '/api/v1/audit/events': { items: [] },
  });
  render(<App />);

  const navigation = await screen.findByRole('navigation', { name: 'Main navigation' });
  await userEvent.click(within(navigation).getByRole('button', { name: 'System' }));
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'Users', 'Roles', 'Audit']);
  expect(within(navigation).queryByText('Network')).not.toBeInTheDocument();
  expect(within(navigation).queryByText('Changes')).not.toBeInTheDocument();
  expect(window.location.pathname).toBe('/');
  expect(within(navigation).getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page');
  expect(screen.getByText('Connected')).toBeInTheDocument();

  await userEvent.click(within(navigation).getByRole('link', { name: 'Audit' }));
  expect(await screen.findByRole('heading', { name: 'Security audit' })).toBeInTheDocument();
  expect(window.location.pathname).toBe('/system/audit');
  expect(within(navigation).getByRole('link', { name: 'Audit' })).toHaveAttribute('aria-current', 'page');
});

it('shows every branch to an administrator and starts on the dashboard', async () => {
  fetchRoutes({
    '/api/v1/session': session(['status.read', 'configuration.read', 'configuration.apply', 'users.read', 'tokens.manageSelf', 'audit.read']),
    '/api/v1/applies': { pointers: { confirmed: null, lastKnownGood: null, pending: null, live: null }, unapplied: false, items: [] },
    '/api/v1/versions?': { state: 'saved', items: [{ id: '0', createdAt: '2026-11-21T10:00:00Z', actor: 'system.root', changedObjectCount: 0 }] },
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
    '/api/v1/audit/events': { items: [] },
    '/api/v1/config': { state: 'saved', savedVersion: '0', value: { links: [], segments: [], zones: [] }, unusedSecrets: [] },
    '/api/v1/preview/network': { state: 'preview', savedVersion: '0', realizable: true, resolved: [], files: [], findings: [] },
  });
  render(<App />);

  const navigation = await screen.findByRole('navigation', { name: 'Main navigation' });
  // A branch label is a button, so the keyboard reaches it; it says whether it is open. The dashboard is in none.
  const branch = (label: string) => within(navigation).getByRole('button', { name: label });
  for (const label of ['Network', 'Firewall', 'VPN', 'Diagnostics', 'Changes', 'System']) expect(branch(label)).toHaveAttribute('aria-expanded', 'false');
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard']);
  expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument();
  expect(window.location.pathname).toBe('/');

  // Opening a branch closes the one that was open.
  await userEvent.click(branch('System'));
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'Details', 'Certificates', 'Updates', 'Metrics', 'Notifications', 'Users', 'Roles', 'Tokens', 'Audit', 'Logs']);
  await userEvent.click(branch('Firewall'));
  expect(branch('System')).toHaveAttribute('aria-expanded', 'false');
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'Rules', 'NAT', 'Aliases', 'Schedules', 'Zones']);
  await userEvent.click(branch('VPN'));
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'WireGuard', 'IPsec', 'OpenVPN']);
  await userEvent.click(branch('Diagnostics'));
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'Traffic simulator', 'Connections', 'Tools & events']);
  await userEvent.click(branch('Network'));
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'Interfaces', 'DHCP', 'DNS', 'Virtual IPs', 'Routes', 'Topology', 'VLANs & segments', 'VLAN flow', 'Devices', 'Clients']);

  await userEvent.click(within(navigation).getByRole('link', { name: 'Interfaces' }));
  expect(await screen.findByRole('heading', { name: 'Interfaces', level: 2 })).toBeInTheDocument();
});

it('opens only the branch of the page it lands on', async () => {
  window.history.pushState({}, '', '/system/audit');
  fetchRoutes({
    '/api/v1/session': session(['status.read', 'users.read', 'audit.read']),
    '/api/v1/users': { items: [] },
    '/api/v1/roles': { items: [] },
    '/api/v1/audit/events': { items: [] },
  });
  render(<App />);
  expect(await screen.findByRole('button', { name: 'System' })).toHaveAttribute('aria-expanded', 'true');
  expect(screen.getByRole('button', { name: 'Network' })).toHaveAttribute('aria-expanded', 'false');
  expect(await screen.findByRole('heading', { name: 'Security audit' })).toBeInTheDocument();
});

it('opens a closed branch when a link inside the session leads into it, and Space toggles a branch', async () => {
  fetchRoutes({
    '/api/v1/session': session(['status.read', 'audit.read']),
    '/api/v1/status/links': { items: [] },
    '/api/v1/status/prefixes': { wans: [] },
    '/api/v1/audit/events': { items: [] },
  });
  render(<App />);
  const network = await screen.findByRole('button', { name: 'Network' });
  network.focus();
  await userEvent.keyboard(' ');
  expect(network).toHaveAttribute('aria-expanded', 'true');
  await userEvent.keyboard(' ');
  expect(network).toHaveAttribute('aria-expanded', 'false');

  // The Interfaces widget's link leads into the closed branch.
  await userEvent.click(screen.getByRole('link', { name: 'Interfaces: Manage' }));
  expect(await screen.findByRole('heading', { name: 'Interfaces', level: 2 })).toBeInTheDocument();
  expect(network).toHaveAttribute('aria-expanded', 'true');
});

it('marks the connection lost when a request gets no response', async () => {
  let reachable = true;
  fetchRoutes({
    '/api/v1/session': session(['audit.read']),
    '/api/v1/audit/events': () => (reachable ? jsonResponse(200, { items: [], nextCursor: '1' }) : new TypeError('offline')),
  });
  window.history.pushState({}, '', '/system/audit');
  render(<App />);

  const more = await screen.findByRole('button', { name: 'Load older events' });
  reachable = false;
  await userEvent.click(more);
  expect(await screen.findByText('Connection lost', { selector: '.mantine-Badge-label' })).toBeInTheDocument();
});

it('says the user signed out as information, not as a warning', async () => {
  fetchRoutes({ '/api/v1/session': session([]), 'DELETE /api/v1/session': new Response(null, { status: 204 }) });
  render(<App />);

  await userEvent.click(await screen.findByRole('button', { name: 'Account (admin)' }));
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  expect(await screen.findByRole('status')).toHaveTextContent('You signed out.');
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it('simulates a blocked DNS log row locally and keeps standalone simulation unchanged after sign-in', async () => {
  const client = '192.0.2.10';
  const host = 'blocked.example.test';
  const current = session(['logs.read', 'configuration.read']);
  const fetch = fetchRoutes({
    '/api/v1/session': current,
    'DELETE /api/v1/session': new Response(null, { status: 204 }),
    'POST /api/v1/session': jsonResponse(200, { ...current, csrfToken: 'next' }),
    '/api/v1/session/oidc': { configured: false },
    '/api/v1/applies': { pointers, unapplied: false, items: [] },
    '/api/v1/config': { state: 'saved', savedVersion: '1', value: {
      links: [{ id: 'lnk_lan', name: 'eth1', enabled: true }],
      segments: [{ id: 'seg_lan', name: 'LAN', link: 'lnk_lan', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.0.2.1/24'] }, ipv6: { mode: 'none' } } }],
      zones: [],
    } },
    '/api/v1/config/pki/cas': { items: [] },
    '/api/v1/logs?source=dns': { items: [{ time: '2026-12-03T17:00:00Z', priority: 6, message: 'raw line', dns: { action: 'block', name: host, client, type: 'A', group: 'Ads' } }] },
    'POST /api/v1/traffic/simulate': {
      mode: 'saved', version: '1', targetKind: 'domain', target: host, verdict: 'drop', verdictCode: 'label.dnsBlocked', chain: 'none', warnings: [],
      steps: [{ id: 'verdict', stage: 'verdict', status: 'blocked', code: 'verdict.dnsBlocked' }],
    },
  });
  window.history.pushState({}, '', '/system/logs?source=dns&period=all');
  const push = vi.spyOn(window.history, 'pushState');
  const replace = vi.spyOn(window.history, 'replaceState');
  render(<App />);

  await userEvent.click(await screen.findByText('Simulate', { exact: true }));
  expect(await screen.findByLabelText(/^Source address/)).toHaveValue(client);
  expect(screen.getByLabelText(/^Destination address/)).toHaveValue(host);
  expect(window.location.pathname + window.location.search + window.location.hash).toBe('/diagnostics/traffic-flow');
  const submitted = () => fetch.mock.calls
    .filter(([url]) => url === '/api/v1/traffic/simulate')
    .map(([, request]) => JSON.parse(String(request?.body)));
  expect(submitted()).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Simulate traffic' }));
  expect((await screen.findAllByText('Blocked by DNS')).length).toBeGreaterThan(0);
  expect(submitted()).toEqual([expect.objectContaining({ srcIp: client, destination: host, resolveUpstream: false })]);

  act(() => window.history.back());
  expect(await screen.findByText('Simulate', { exact: true })).toBeInTheDocument();
  act(() => window.history.forward());
  expect(await screen.findByLabelText(/^Source address/)).toHaveValue('');
  expect(screen.getByLabelText(/^Destination address/)).toHaveValue('');
  expect(submitted()).toHaveLength(1);

  await userEvent.click(screen.getByRole('button', { name: 'Account (admin)' }));
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  expect(await screen.findByText('You signed out.')).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/, { selector: 'input' }), 'my-password');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(await screen.findByLabelText(/^Source address/)).toHaveValue('');
  expect(screen.getByLabelText(/^Destination address/)).toHaveValue('');
  const historyWrites = JSON.stringify([...push.mock.calls, ...replace.mock.calls]);
  expect(historyWrites).not.toContain(client);
  expect(historyWrites).not.toContain(host);

  await userEvent.type(screen.getByLabelText(/^Source address/), client);
  await userEvent.type(screen.getByLabelText(/^Destination address/), host);
  await userEvent.click(screen.getByRole('button', { name: 'Simulate traffic' }));
  expect(submitted()[1]).toEqual(expect.objectContaining({ srcIp: client, destination: host, resolveUpstream: true }));
});

it('keeps the token of a sign-in that overtakes the answer to the sign-out before', async () => {
  let over = false;
  let signOut: () => void = () => {};
  let signIn: () => void = () => {};
  const fetch = fetchRoutes({
    '/api/v1/session': () => (over ? signedOut() : jsonResponse(200, session(['configuration.read']))),
    'DELETE /api/v1/session': () => { over = true; return new Promise((resolve) => { signOut = () => resolve(new Response(null, { status: 204 })); }); },
    'POST /api/v1/session': () => new Promise((resolve) => { signIn = () => { over = false; resolve(jsonResponse(200, { ...session(['configuration.read']), csrfToken: 'csrf-next' })); }; }),
    '/api/v1/session/oidc': { configured: false },
    '/api/v1/applies': () => (over ? signedOut() : jsonResponse(200, { pointers, unapplied: false, items: [] })),
    '/api/v1/versions': { state: 'saved', items: [] },
  });
  render(<App />);
  await userEvent.click(await screen.findByRole('button', { name: 'Account (admin)' }));
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  act(() => { openStreams()[0].message(); });
  await userEvent.type(await screen.findByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/, { selector: 'input' }), 'my-password');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  act(() => { signOut(); });
  await answered();
  const before = fetch.mock.calls.length;
  await act(async () => { signIn(); });
  expect(await screen.findByRole('button', { name: 'Account (admin)' })).toBeInTheDocument();
  const applies = () => fetch.mock.calls.slice(before).filter(([url]) => String(url).startsWith('/api/v1/applies'));
  await waitFor(() => expect(applies()).not.toHaveLength(0));
  expect(applies().map(([, init]) => new Headers(init?.headers).get('X-Andaru-CSRF'))).toEqual(applies().map(() => 'csrf-next'));
});

it('says so also when a read is refused before the answer to the sign-out arrives', async () => {
  let over = false;
  let answer: () => void = () => {};
  let refuse: () => void = () => {};
  fetchRoutes({
    '/api/v1/session': () => (over ? new Promise((resolve) => { refuse = () => resolve(signedOut()); }) : jsonResponse(200, session(['configuration.read']))),
    'DELETE /api/v1/session': () => { over = true; return new Promise((resolve) => { answer = () => resolve(new Response(null, { status: 204 })); }); },
    '/api/v1/session/oidc': { configured: false },
    '/api/v1/applies': () => (over ? signedOut() : jsonResponse(200, { pointers, unapplied: false, items: [] })),
    '/api/v1/versions': { state: 'saved', items: [] },
  });
  render(<App />);
  await userEvent.click(await screen.findByRole('button', { name: 'Account (admin)' }));
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  act(() => { openStreams()[0].message(); });
  expect(await screen.findByLabelText('Connecting to Andaru')).toBeInTheDocument();
  await act(async () => { answer(); });
  expect(await screen.findByRole('status')).toHaveTextContent('You signed out.');
  act(() => { refuse(); });
  await answered();
  expect(screen.getByRole('status')).toHaveTextContent('You signed out.');
  expect(screen.queryByText(/^Your session expired/)).not.toBeInTheDocument();
});

it('keeps the page and says so when a sign-out is refused, and signs out on the next try', async () => {
  let answer = () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Try again later.', details: [] } });
  const fetchMock = fetchRoutes({ '/api/v1/session': session([]), 'DELETE /api/v1/session': () => answer() });
  vi.spyOn(window, 'scrollTo').mockImplementation(() => {});
  render(<App />);
  const signOut = async () => {
    await userEvent.click(await screen.findByRole('button', { name: 'Account (admin)' }));
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  };
  await signOut();
  expect(await screen.findByRole('alert', { name: 'You are still signed in' })).toHaveTextContent('Try again later.');
  expect(window.scrollTo).toHaveBeenLastCalledWith(0, 0);
  answer = () => new Response(null, { status: 204 });
  await signOut();
  expect(await screen.findByText('You signed out.')).toBeInTheDocument();
  const last = fetchMock.mock.calls.filter(([, init]) => init?.method === 'DELETE').at(-1);
  expect(new Headers(last?.[1]?.headers).get('X-Andaru-CSRF')).toBe('csrf');
});

it('leaves the next session alone when the answer to an earlier sign-out comes late', async () => {
  let answer!: (response: Response) => void;
  let lost = false;
  fetchRoutes({
    '/api/v1/session': () => (lost ? jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in.', details: [] } }) : jsonResponse(200, session(['audit.read']))),
    '/api/v1/session/oidc': { configured: false },
    'POST /api/v1/session': () => jsonResponse(200, session([])),
    'DELETE /api/v1/session': () => new Promise<Response>((resolve) => { answer = resolve; }),
    '/api/v1/audit/events': () => (lost ? jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in.', details: [] } }) : jsonResponse(200, { items: [], nextCursor: '5' })),
  });
  window.history.pushState({}, '', '/system/audit');
  render(<App />);
  await userEvent.click(await screen.findByRole('button', { name: 'Account (admin)' }));
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  lost = true;
  await userEvent.click(await screen.findByRole('button', { name: 'Load older events' }));
  await userEvent.type(await screen.findByLabelText(/Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/), 'password');
  lost = false;
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  await screen.findByRole('button', { name: 'Account (admin)' });
  await act(async () => { answer(jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Not available.', details: [] } })); });
  expect(screen.getByRole('button', { name: 'Account (admin)' })).toBeInTheDocument();
});

it('offers a retry instead of the sign-in form when the service cannot answer yet, and keeps the session', async () => {
  let ready = false;
  fetchRoutes({ '/api/v1/session': () => (ready ? jsonResponse(200, session([])) : jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Try again later.', details: [] } })) });
  render(<App />);

  expect(await screen.findByRole('alert', { name: 'Andaru could not be opened' })).toHaveTextContent('Try again later.');
  expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument();
  ready = true;
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByRole('button', { name: 'Account (admin)' })).toBeInTheDocument();
});

async function resetBox(answer: (init?: RequestInit) => Response | Promise<Response>, offer: object, routes = {}) {
  fetchRoutes({
    '/api/v1/session': session(['backups.restore', 'backups.exportSecrets']),
    '/api/v1/system/factory-reset': offer,
    'POST /api/v1/system/factory-reset': answer,
    'POST /api/v1/session': () => jsonResponse(401, { error: { code: 'AUTHENTICATION_FAILED', message: 'Wrong login or password.', details: [] } }),
    ...routes,
  });
  window.history.pushState({}, '', '/system/backups');
  render(<App />);
  await userEvent.click(await screen.findByRole('button', { name: 'Factory reset…' }));
  const dialog = await screen.findByRole('dialog');
  const submit = await within(dialog).findByRole('button', { name: 'Erase and reset' });
  await waitFor(() => expect(submit).toBeEnabled());
  await userEvent.type(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' }), 'my-password');
  for (const label of [/^New password for admin/, /^Confirm the new password/]) {
    await userEvent.type(within(dialog).getByLabelText(label, { selector: 'input' }), 'violet-lemur-session-key-2026');
  }
  await userEvent.click(submit);
}

it('says after a factory reset how to come back, at the address, also after a try to sign in', async () => {
  let sent: unknown;
  await resetBox((init) => { sent = JSON.parse(String(init?.body)); return jsonResponse(202, { state: 'resetting', url: 'https://192.168.1.1:8443' }); }, { dhcp: { enabled: false }, droppedKernelArguments: [], url: 'https://192.168.0.1:8443' });
  const notice = await screen.findByRole('status');
  expect(sent).toEqual({ password: 'my-password', newPassword: 'violet-lemur-session-key-2026', dhcp: { enabled: false } });
  expect(notice).toHaveTextContent('The box is restarting.');
  expect(notice).toHaveFocus();
  const link = within(notice).getByRole('link', { name: 'Open the box at https://192.168.1.1:8443' });
  expect(link).toHaveAttribute('href', 'https://192.168.1.1:8443/');
  expect(link).toHaveAttribute('target', '_blank');
  await userEvent.type(screen.getByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/, { selector: 'input' }), 'too-early');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Wrong login or password.');
  expect(screen.getByRole('status')).toHaveTextContent('The box is restarting.');
});

it('says after a factory reset whose answer did not arrive whole how to come back, at the offer\'s address', async () => {
  await resetBox(() => new Response('{"state":', { status: 202 }), { dhcp: { enabled: false }, droppedKernelArguments: [], url: 'https://192.168.1.1:8443' });
  const notice = await screen.findByRole('status');
  expect(notice).toHaveTextContent('The box is restarting.');
  expect(within(notice).getByRole('link', { name: 'Open the box at https://192.168.1.1:8443' })).toHaveAttribute('href', 'https://192.168.1.1:8443/');
});

it('says what an old password that still works means when the connection was lost, without a link it cannot make', async () => {
  await resetBox(() => jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.', details: [] } }), { dhcp: { enabled: false } });
  const notice = await screen.findByRole('alert');
  expect(notice).toHaveTextContent('If you are still signed in there, or your previous account and password work, the box was not reset.');
  expect(within(notice).queryByRole('link')).not.toBeInTheDocument();
});

it('keeps saying how to come back when reads were refused before the answer to the reset, and the box is gone after it', async () => {
  let over = false;
  let restarting: (response: Response) => void = () => {};
  let gone: (error: Error) => void = () => {};
  await resetBox(() => { over = true; return new Promise((resolve) => { restarting = resolve; }); }, { dhcp: { enabled: false }, droppedKernelArguments: [], url: 'https://192.168.0.1:8443' }, {
    '/api/v1/session': () => (over ? new Promise((_, reject) => { gone = reject; }) : jsonResponse(200, session(['backups.restore', 'backups.exportSecrets', 'configuration.read']))),
    '/api/v1/session/oidc': { configured: false },
    '/api/v1/applies': () => (over ? signedOut() : jsonResponse(200, { pointers, unapplied: false, items: [] })),
    '/api/v1/versions': { state: 'saved', items: [] },
  });
  await waitFor(() => expect(over).toBe(true));
  act(() => { openStreams()[0].message(); });
  expect(await screen.findByLabelText('Connecting to Andaru')).toBeInTheDocument();
  await act(async () => { restarting(jsonResponse(202, { state: 'resetting', url: 'https://192.168.1.1:8443' })); });
  expect(await screen.findByRole('status')).toHaveTextContent('The box is restarting.');
  act(() => { gone(new TypeError('connection refused')); });
  await answered();
  expect(screen.getByRole('status')).toHaveTextContent('The box is restarting.');
});

const signedOut = () => jsonResponse(401, { error: { code: 'AUTHENTICATION_REQUIRED', message: 'Sign in.', details: [] } });

it.each([
  ['failed', 'Single sign-on failed. Try again, or use a password.'],
  ['expired', 'This sign-in expired. Start again.'],
  ['unavailable', 'The single sign-on service cannot be reached. Use a password.'],
  ['noAccess', 'Your account has no access to this device. Ask its administrator.'],
  ['standby', 'This device is on standby. Sign in on the active one first, or use a password.'],
  ['<b>Call 555</b>', 'Single sign-on failed. Try again, or use a password.'],
  ['toString', 'Single sign-on failed. Try again, or use a password.'],
  ['', 'Single sign-on failed. Try again, or use a password.'],
])('says what stopped a sign-in through the provider for %j, and drops the code from the address', async (code, text) => {
  fetchRoutes({ '/api/v1/session/oidc': { configured: true }, '/api/v1/session': signedOut });
  window.history.pushState({}, '', `/?signIn=${encodeURIComponent(code)}`);
  render(<App />);

  expect((await screen.findByRole('alert')).textContent).toBe(text);
  expect(window.location.pathname + window.location.search).toBe('/');
  expect(await screen.findByRole('button', { name: 'Sign in with single sign-on' })).toBeEnabled();
});

it('opens the page wanted once back from the provider', async () => {
  const stored = new Map([['andaru.returnPath', '/system/audit']]);
  vi.stubGlobal('sessionStorage', { getItem: (key: string) => stored.get(key) ?? null, removeItem: (key: string) => { stored.delete(key); } });
  fetchRoutes({ '/api/v1/session': session(['audit.read']), '/api/v1/audit/events': { items: [] } });
  render(<App />);

  expect(await screen.findByRole('heading', { name: 'Security audit' })).toBeInTheDocument();
  expect(window.location.pathname).toBe('/system/audit');
  expect(stored.size).toBe(0);
});

it('keeps a new session when a request of the one before it is refused late, and ends it when its own is', async () => {
  let refuse: (response: Response) => void = () => {};
  const held = new Promise<Response>((resolve) => { refuse = resolve; });
  let reads = 0;
  let expired = false;
  fetchRoutes({
    '/api/v1/session': () => (expired ? signedOut() : jsonResponse(200, session(['users.read']))),
    'DELETE /api/v1/session': () => new Response(null, { status: 204 }),
    'POST /api/v1/session': session(['users.read']),
    '/api/v1/capabilities': { items: [] },
    '/api/v1/roles': () => (expired ? signedOut() : jsonResponse(200, { items: [] })),
    '/api/v1/users': () => (reads++ === 0 ? held : jsonResponse(200, { items: [] })),
  });
  window.history.pushState({}, '', '/system/users');
  render(<App />);
  await waitFor(() => expect(reads).toBe(1));
  await userEvent.click(screen.getByRole('button', { name: 'Account (admin)' }));
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  await userEvent.type(await screen.findByLabelText(/^Login/), 'admin');
  await userEvent.type(screen.getByLabelText(/^Password/, { selector: 'input' }), 'my-password');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(await screen.findByRole('heading', { name: 'Users' })).toBeInTheDocument();

  act(() => { refuse(signedOut()); });
  await answered();

  expect(screen.getByRole('heading', { name: 'Users' })).toBeInTheDocument();
  expect(screen.queryByText(/^Your session expired/)).not.toBeInTheDocument();
  expired = true;
  await userEvent.click(screen.getByRole('link', { name: 'Roles' }));
  expect(await screen.findByText(/^Your session expired/)).toBeInTheDocument();
});

// The browser's session, as the engine sees it: a request with the token of another one is refused, whoever is signed in.
function tabs(...logins: string[]) {
  const signIns = logins.map((login, index) => ({ ...session(['users.read']), account: { ...account, login }, csrfToken: `csrf-${index}` }));
  const engine = { now: 0, down: false, refuseAll: false, capabilities: ['users.read'] };
  const answer = (init: RequestInit | undefined, body: () => unknown) => {
    if (engine.down) return new TypeError('connection refused');
    const token = new Headers(init?.headers).get('X-Andaru-CSRF');
    if (token !== null && (engine.refuseAll || token !== `csrf-${engine.now}`)) return jsonResponse(403, { error: { code: 'CSRF_FAILED', message: 'Reload the page.', details: [] } });
    return jsonResponse(200, body());
  };
  const fetch = fetchRoutes({
    '/api/v1/session': (init) => answer(init, () => ({ ...signIns[engine.now], capabilities: engine.capabilities })),
    '/api/v1/session/preferences': (init) => answer(init, () => ({})),
    'PUT /api/v1/session/preferences': (init) => answer(init, () => ({})),
    '/api/v1/capabilities': (init) => answer(init, () => ({ items: [] })),
    '/api/v1/roles': (init) => answer(init, () => ({ items: [] })),
    '/api/v1/users': (init) => answer(init, () => ({ items: [] })),
  });
  window.history.pushState({}, '', '/system/users');
  return { engine, fetch };
}

it('says that another tab signed in anew, and opens as that account only when asked to', async () => {
  const { engine } = tabs('admin', 'viewer', 'auditor');
  render(<App />);
  expect(await screen.findByRole('heading', { name: 'Users' })).toBeInTheDocument();

  engine.now = 1;
  await userEvent.click(screen.getByRole('link', { name: 'Roles' }));
  expect(await screen.findByRole('group', { name: 'This page belongs to an earlier sign-in' })).toHaveTextContent('This page belongs to an earlier sign-inAnother tab is now signed in as viewer. Any unsaved changes on this page were lost.');
  expect(screen.queryByRole('navigation')).not.toBeInTheDocument();
  expect(screen.getByText('This page belongs to an earlier sign-in')).toHaveFocus();
  await userEvent.keyboard('{Enter}');
  expect(screen.getByRole('button', { name: 'Open Andaru as viewer' })).toBeInTheDocument();

  // Yet another sign-in before the click: it opens as whoever is signed in then.
  engine.now = 2;
  await userEvent.click(screen.getByRole('button', { name: 'Open Andaru as viewer' }));
  expect(await screen.findByRole('button', { name: 'Account (auditor)' })).toBeInTheDocument();
  expect(await screen.findByRole('heading', { name: 'Roles' })).toBeInTheDocument();
});

it('asks for the choice also after the engine could not be reached', async () => {
  const { engine } = tabs('admin', 'viewer');
  render(<App />);
  await screen.findByRole('heading', { name: 'Users' });
  engine.now = 1;
  const asked = globalThis.fetch;
  vi.stubGlobal('fetch', async (...request: Parameters<typeof globalThis.fetch>) => {
    const response = await asked(...request);
    if (response.status === 403) engine.down = true;
    return response;
  });
  await userEvent.click(screen.getByRole('link', { name: 'Roles' }));
  const retry = await screen.findByRole('button', { name: 'Retry connection' });
  engine.down = false;
  await userEvent.click(retry);
  expect(await screen.findByRole('button', { name: 'Open Andaru as viewer' })).toBeInTheDocument();
});

it('does not open again by itself when the engine refuses a session it still has', async () => {
  const { engine, fetch } = tabs('admin', 'viewer');
  render(<App />);
  await screen.findByRole('heading', { name: 'Users' });
  engine.refuseAll = true;
  await userEvent.click(screen.getByRole('link', { name: 'Roles' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Andaru could not be opened');
  const asked = fetch.mock.calls.length;
  await answered();
  expect(fetch.mock.calls.length).toBe(asked);
  engine.refuseAll = false;
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByRole('heading', { name: 'Roles' })).toBeInTheDocument();

  // The same, but another account signs in before the click.
  engine.refuseAll = true;
  await userEvent.click(screen.getByRole('link', { name: 'Users' }));
  const again = await screen.findByRole('button', { name: 'Try again' });
  engine.refuseAll = false;
  engine.now = 1;
  await userEvent.click(again);
  expect(await screen.findByRole('button', { name: 'Open Andaru as viewer' })).toBeInTheDocument();
});

it('never saves for the next account what the page of the one before began to save', async () => {
  const { engine, fetch } = tabs('admin', 'viewer');
  window.history.pushState({}, '', '/system/session');
  render(<App />);
  await userEvent.click(await screen.findByRole('combobox', { name: /language/i }));
  // The save reads the preferences first, and that answer is slow.
  let send: () => void = () => {};
  const held = new Promise<void>((resolve) => { send = resolve; });
  const answers = globalThis.fetch;
  let holding = true;
  vi.stubGlobal('fetch', async (...request: Parameters<typeof globalThis.fetch>) => {
    const response = await answers(...request);
    if (holding && request[0] === '/api/v1/session/preferences') { holding = false; await held; }
    return response;
  });
  await userEvent.click(await screen.findByRole('option', { name: 'Deutsch' }));
  await waitFor(() => expect(holding).toBe(false));
  engine.now = 1;
  await userEvent.click(screen.getByRole('button', { name: 'System' }));
  await userEvent.click(screen.getByRole('link', { name: 'Users' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Open Andaru as viewer' }));
  await screen.findByRole('button', { name: 'Account (viewer)' });
  act(() => { send(); });
  await answered();

  const saves = fetch.mock.calls.filter(([url, init]) => url === '/api/v1/session/preferences' && init?.method === 'PUT');
  expect(saves.map(([, init]) => new Headers(init?.headers).get('X-Andaru-CSRF'))).toEqual(['csrf-0']);
  expect(screen.getByRole('button', { name: 'Account (viewer)' })).toBeInTheDocument();
  expect(chooseLocale).not.toHaveBeenCalledWith('de');
});

it('shows the sign-in form when nobody is signed in any more at the click', async () => {
  const { engine } = tabs('admin', 'viewer');
  render(<App />);
  await screen.findByRole('heading', { name: 'Users' });
  engine.now = 1;
  await userEvent.click(screen.getByRole('link', { name: 'Roles' }));
  const open = await screen.findByRole('button', { name: 'Open Andaru as viewer' });
  vi.stubGlobal('fetch', async () => signedOut());
  await userEvent.click(open);
  expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
});

it('opens on the dashboard when the account may not open the page', async () => {
  const { engine } = tabs('admin', 'viewer');
  render(<App />);
  await screen.findByRole('heading', { name: 'Users' });
  engine.now = 1;
  engine.capabilities = ['audit.read'];
  await userEvent.click(screen.getByRole('link', { name: 'Roles' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Open Andaru as viewer' }));
  expect(await screen.findByRole('button', { name: 'Account (viewer)' })).toBeInTheDocument();
  await waitFor(() => expect(window.location.pathname).toBe('/'));
});
