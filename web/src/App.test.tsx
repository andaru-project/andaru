import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { fetchQueue, fetchRoutes, jsonResponse } from './test/fetch';
import { act, render, screen, waitFor, within } from './test/render';
import { App } from './App';
import { chooseLocale } from './i18n';

vi.mock('./i18n', async (importOriginal) => ({ ...await importOriginal<typeof import('./i18n')>(), chooseLocale: vi.fn() }));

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
  fetchQueue(
    jsonResponse(200, session(['audit.read'])),
    jsonResponse(200, {}),
    jsonResponse(401, { error: { code: 'SESSION_EXPIRED', message: 'Sign in again.', details: [] } }),
  );
  window.history.pushState({}, '', '/system/audit');
  render(<App />);

  expect(await screen.findByRole('alert')).toHaveTextContent('Your session expired');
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
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'Rules', 'NAT', 'Aliases', 'Zones']);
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

async function signOutAnswers(first: () => Response | Error | Promise<Response>) {
  let answer = first;
  const fetchMock = fetchRoutes({ '/api/v1/session': session([]), 'DELETE /api/v1/session': () => answer() });
  vi.spyOn(window, 'scrollTo').mockImplementation(() => {});
  render(<App />);
  const signOut = async () => {
    await userEvent.click(await screen.findByRole('button', { name: 'Account (admin)' }));
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
  };
  await signOut();
  const signedOut = async () => {
    expect(await screen.findByText('You signed out.')).toBeInTheDocument();
    const last = fetchMock.mock.calls.filter(([, init]) => init?.method === 'DELETE').at(-1);
    expect(new Headers(last?.[1]?.headers).get('X-Andaru-CSRF')).toBe('csrf');
  };
  return { fetchMock, signOut, signedOut, next: (then: () => Response | Error | Promise<Response>) => { answer = then; } };
}
const refusedSignOut = () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Try again later.', details: [] } });

it('keeps the page and says so when a sign-out is refused, and signs out on the next try', async () => {
  const { signOut, signedOut, next } = await signOutAnswers(refusedSignOut);
  expect(await screen.findByRole('alert', { name: 'You are still signed in' })).toHaveTextContent('Try again later.');
  expect(window.scrollTo).toHaveBeenLastCalledWith(0, 0);
  next(() => new Response(null, { status: 204 }));
  await signOut();
  await signedOut();
});

it.each([
  ['the engine does not answer the web server', () => jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Not available.', details: [] } }), 'Not available.'],
  ['a proxy in front gives up', () => jsonResponse(504, { error: { code: 'TIMEOUT', message: 'Took too long.', details: [] } }), 'Took too long.'],
  ['no answer comes', () => new TypeError('offline'), 'Cannot reach the Andaru service.'],
])('closes the page and says that it is not certain when %s on a sign-out, until a try is answered', async (_, lost, text) => {
  const { signedOut, next } = await signOutAnswers(lost);
  expect(await screen.findByRole('alert', { name: 'Andaru did not confirm that you signed out' })).toHaveTextContent(text);
  expect(screen.queryByRole('button', { name: 'Account (admin)' })).not.toBeInTheDocument();

  // The first try may have ended the session, so a refusal of the next one does not say that it is still there.
  next(refusedSignOut);
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByText('Try again later.')).toBeInTheDocument();
  expect(screen.getByRole('alert', { name: 'Andaru did not confirm that you signed out' })).toBeInTheDocument();

  next(() => new Response(null, { status: 204 }));
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  await signedOut();
});

it('sends one sign-out at a time, and opens what the browser holds when another tab signed in meanwhile', async () => {
  const { fetchMock, next } = await signOutAnswers(() => new TypeError('offline'));
  const retry = await screen.findByRole('button', { name: 'Try again' });
  let answer!: (response: Response) => void;
  next(() => new Promise<Response>((resolve) => { answer = resolve; }));
  await userEvent.click(retry);
  await userEvent.click(retry);
  expect(retry).toHaveAttribute('aria-busy', 'true');
  expect(retry).toHaveFocus();
  expect(fetchMock.mock.calls.filter(([, init]) => init?.method === 'DELETE')).toHaveLength(2);

  answer(jsonResponse(403, { error: { code: 'CSRF_FAILED', message: 'Refused.', details: [] } }));
  expect(await screen.findByRole('button', { name: 'Account (admin)' })).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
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

it('opens the sign-in form when the engine says that the session is over after a sign-out without an answer', async () => {
  let answer!: (response: Response) => void;
  fetchRoutes({
    '/api/v1/session': session(['users.read']),
    '/api/v1/session/oidc': { configured: false },
    'DELETE /api/v1/session': () => new TypeError('offline'),
    [`/api/v1/users/${account.id}`]: () => new Promise<Response>((resolve) => { answer = resolve; }),
  });
  render(<App />);
  for (const name of ['Change password', 'Sign out']) {
    await userEvent.click(await screen.findByRole('button', { name: 'Account (admin)' }));
    await userEvent.click(await screen.findByRole('menuitem', { name }));
  }
  await screen.findByRole('alert', { name: 'Andaru did not confirm that you signed out' });

  answer(jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in.', details: [] } }));
  expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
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

async function resetBox(answer: () => Response, offer: object) {
  fetchRoutes({
    '/api/v1/session': session(['backups.restore', 'backups.exportSecrets']),
    '/api/v1/system/factory-reset': offer,
    'POST /api/v1/system/factory-reset': answer,
    'POST /api/v1/session': () => jsonResponse(401, { error: { code: 'AUTHENTICATION_FAILED', message: 'Wrong login or password.', details: [] } }),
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
  await resetBox(() => jsonResponse(202, { state: 'resetting', url: 'https://192.168.1.1:8443' }), { dhcp: { enabled: false }, droppedKernelArguments: [], url: 'https://192.168.0.1:8443' });
  const notice = await screen.findByRole('status');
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
    '/api/v1/session': session(['users.read']),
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

  await act(async () => { refuse(signedOut()); await new Promise((resolve) => { setTimeout(resolve); }); });

  expect(screen.getByRole('heading', { name: 'Users' })).toBeInTheDocument();
  expect(screen.queryByText(/^Your session expired/)).not.toBeInTheDocument();
  expired = true;
  await userEvent.click(screen.getByRole('link', { name: 'Roles' }));
  expect(await screen.findByText(/^Your session expired/)).toBeInTheDocument();
});
