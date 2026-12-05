import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { fetchQueue, fetchRoutes, jsonResponse } from './test/fetch';
import { render, screen, within } from './test/render';
import { App } from './App';
import { chooseLocale } from './i18n';

vi.mock('./i18n', async (importOriginal) => ({ ...await importOriginal<typeof import('./i18n')>(), chooseLocale: vi.fn() }));

const account = { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' };
const session = (capabilities: string[], passwordChangeRequired = false) => ({ account, capabilities, csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800, passwordChangeRequired });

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
  expect(within(navigation).getAllByRole('link').map((link) => link.textContent)).toEqual(['Dashboard', 'Interfaces', 'DHCP', 'DNS', 'Virtual IPs', 'Routes', 'Topology', 'VLANs & Segments', 'VLAN Flow', 'Devices', 'Clients']);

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

it('lets an account with the default password do nothing but change it, then sign in again', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/session': session(['users.read', 'audit.read'], true),
    [`/api/v1/users/${account.id}`]: { ...account, kind: 'human', enabled: true, roleIds: ['administrator'], revision: 4 },
    [`PUT /api/v1/users/${account.id}/password`]: { operationId: 'op', result: 'success', target: account.id, metadata: {} },
  });
  render(<App />);

  expect(await screen.findByRole('heading', { name: 'Change the default password' })).toBeInTheDocument();
  expect(screen.queryByRole('navigation')).not.toBeInTheDocument();
  await userEvent.type(screen.getByLabelText(/^Your current password/, { selector: 'input' }), 'admin');
  await userEvent.type(screen.getByLabelText(/^New password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(screen.getByLabelText(/^Confirm new password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.click(screen.getByRole('button', { name: 'Change password' }));

  // Done, not a warning.
  expect(await screen.findByRole('status')).toHaveTextContent('Password changed. Sign in with the new password.');
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
  const sent = fetchMock.mock.calls.find(([url, init]) => url === `/api/v1/users/${account.id}/password` && init?.method === 'PUT');
  expect(JSON.parse(String(sent?.[1]?.body))).toEqual({ currentPassword: 'admin', newPassword: 'violet-lemur-session-key-2026', expectedRevision: 4 });
  expect(fetchMock.mock.calls.some(([url]) => url === '/api/v1/session/preferences')).toBe(false);
});

it('keeps the default-password screen when the current password is wrong', async () => {
  fetchRoutes({
    '/api/v1/session': session([], true),
    [`/api/v1/users/${account.id}`]: { ...account, kind: 'human', enabled: true, roleIds: ['administrator'], revision: 4 },
    [`PUT /api/v1/users/${account.id}/password`]: () => jsonResponse(401, { error: { code: 'AUTHENTICATION_FAILED', message: 'The current password is wrong.', details: [] } }),
  });
  render(<App />);

  await userEvent.type(await screen.findByLabelText(/^Your current password/, { selector: 'input' }), 'admim');
  await userEvent.type(screen.getByLabelText(/^New password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(screen.getByLabelText(/^Confirm new password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.click(screen.getByRole('button', { name: 'Change password' }));

  expect(await screen.findByRole('alert')).toHaveTextContent('The password was not changed');
  expect(screen.getByRole('heading', { name: 'Change the default password' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument();
  // Only the current password is typed again.
  const current = screen.getByLabelText(/^Your current password/, { selector: 'input' });
  expect(current).toHaveValue('');
  await vi.waitFor(() => expect(current).toHaveFocus());
  expect(screen.getByLabelText(/^New password/, { selector: 'input' })).toHaveValue('violet-lemur-session-key-2026');
  expect(screen.getByLabelText(/^Confirm new password/, { selector: 'input' })).toHaveValue('violet-lemur-session-key-2026');
});

it('keeps the current password when the engine refuses the change for another reason', async () => {
  fetchRoutes({
    '/api/v1/session': session([], true),
    [`/api/v1/users/${account.id}`]: { ...account, kind: 'human', enabled: true, roleIds: ['administrator'], revision: 4 },
    [`PUT /api/v1/users/${account.id}/password`]: () => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The account changed.', details: [] } }),
  });
  render(<App />);

  await userEvent.type(await screen.findByLabelText(/^Your current password/, { selector: 'input' }), 'admin');
  await userEvent.type(screen.getByLabelText(/^New password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(screen.getByLabelText(/^Confirm new password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.click(screen.getByRole('button', { name: 'Change password' }));

  expect(await screen.findByRole('alert')).toHaveTextContent('The password was not changed');
  expect(screen.getByLabelText(/^Your current password/, { selector: 'input' })).toHaveValue('admin');
});

it('refuses a new password on its field and keeps what was typed', async () => {
  const fetchMock = fetchRoutes({ '/api/v1/session': session([], true) });
  render(<App />);

  await userEvent.type(await screen.findByLabelText(/^Your current password/, { selector: 'input' }), 'admin');
  await userEvent.type(screen.getByLabelText(/^New password/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(screen.getByLabelText(/^Confirm new password/, { selector: 'input' }), 'violet-lemur-session-key-2025');
  await userEvent.click(screen.getByRole('button', { name: 'Change password' }));

  const confirm = screen.getByLabelText(/^Confirm new password/, { selector: 'input' });
  expect(confirm).toHaveFocus();
  expect(confirm).toHaveAccessibleDescription(/do not match/);
  expect(confirm).toHaveValue('violet-lemur-session-key-2025');
  expect(screen.getByLabelText(/^Your current password/, { selector: 'input' })).toHaveValue('admin');
  expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
});

it('says the user signed out as information, not as a warning', async () => {
  fetchRoutes({ '/api/v1/session': session([], true), 'DELETE /api/v1/session': new Response(null, { status: 204 }) });
  render(<App />);

  await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
  expect(await screen.findByRole('status')).toHaveTextContent('You signed out.');
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});
