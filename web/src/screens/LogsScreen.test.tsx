import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { MemoryRouter } from 'react-router';
import { render, screen, waitFor, within } from '../test/render';
import type { Session } from '../types';
import { LogsScreen } from './LogsScreen';

const session = (capabilities: string[]): Session => ({
  account: { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' },
  capabilities, csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800, passwordChangeRequired: false,
});

it('reads a source newest first and pages to older entries by the server cursor', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/logs?source=andaru': () => jsonResponse(200, { items: [{ time: '2026-12-03T17:44:19Z', priority: 3, identifier: 'andaru-engine', message: 'apply failed' }], nextCursor: 's=1' }),
    '/api/v1/logs?source=firewall': { items: [{ time: '2026-12-03T17:00:00Z', priority: 4, identifier: 'kernel', message: 'andaru rul_1 IN=ens18 SRC=192.0.2.1' }] },
  });
  render(<LogsScreen api={new ApiClient()} session={session(['logs.read'])} onSaved={vi.fn()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('apply failed')).toBeInTheDocument();
  expect(screen.getByText('Error')).toBeInTheDocument();
  expect(fetchMock).toHaveBeenLastCalledWith(expect.stringMatching(/source=andaru&since=/), expect.anything());
  // Retention needs configuration.read.
  expect(screen.queryByText('Retention')).not.toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: 'Load older entries' }));
  await waitFor(() => expect(fetchMock).toHaveBeenLastCalledWith(expect.stringContaining('cursor=s%3D1'), expect.anything()));
  // An older page adds to the entries shown.
  await waitFor(() => expect(screen.getAllByText('apply failed')).toHaveLength(2));

  await userEvent.click(screen.getByLabelText('Source', { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Firewall rules' }));
  expect(await screen.findByText('andaru rul_1 IN=ens18 SRC=192.0.2.1')).toBeInTheDocument();
  expect(screen.queryByText('apply failed')).not.toBeInTheDocument();
});

const region = (name: string) => within(screen.getByRole('region', { name }));

it('saves the retention as a change to apply, keeping the forwarding', async () => {
  const bodies: unknown[] = [];
  const forwarding = { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'] };
  fetchRoutes({
    '/api/v1/config/logs': { value: { forwarding }, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      bodies.push(JSON.parse(String(init?.body)));
      return jsonResponse(200, { value: { retentionDays: 7, forwarding }, version: '3' });
    },
  });
  const onSaved = vi.fn();
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['configuration.read', 'configuration.write'])} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);

  const input = await screen.findByRole('textbox', { name: /Keep logs for/ });
  expect(input).toHaveValue('30');
  expect(region('Retention').getByRole('button', { name: 'Save' })).toBeDisabled();
  await userEvent.clear(input);
  await userEvent.type(input, '7');
  await userEvent.click(region('Retention').getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use the new retention.')).toBeInTheDocument();
  expect(bodies).toEqual([{ retentionDays: 7, forwarding }]);
  expect(onSaved).toHaveBeenCalled();
});

it('forwards logs over TLS with a CA chosen from the certificates, keeping the retention', async () => {
  const bodies: unknown[] = [];
  fetchRoutes({
    '/api/v1/config/logs': { value: { retentionDays: 14 }, version: '1' },
    '/api/v1/config/pki/cas': { state: 'saved', savedVersion: '1', items: [{ value: { id: 'ca_1', name: 'Logging CA', subject: 'CN=Logging CA' }, version: '1' }] },
    'PUT /api/v1/config/logs': (init) => {
      const body = JSON.parse(String(init?.body));
      bodies.push(body);
      return jsonResponse(200, { value: body, version: '1' });
    },
  });
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['configuration.read', 'configuration.write'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);

  const panel = await screen.findByRole('region', { name: 'Remote forwarding' });
  const save = within(panel).getByRole('button', { name: 'Save' });
  expect(save).toBeDisabled();
  await userEvent.click(within(panel).getByRole('switch', { name: 'Forward logs to a syslog server' }));
  // UDP, the default, sends in cleartext.
  expect(within(panel).getByText('Logs travel in cleartext')).toBeInTheDocument();
  expect(within(panel).getByRole('textbox', { name: 'Port' })).toHaveAttribute('placeholder', '514');
  expect(save).toBeDisabled();
  await userEvent.type(within(panel).getByRole('textbox', { name: /Server/ }), 'logs.example.com');
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'DHCP' }));

  await userEvent.click(within(panel).getByLabelText('Transport', { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: 'TLS' }));
  expect(within(panel).queryByText('Logs travel in cleartext')).not.toBeInTheDocument();
  expect(within(panel).getByRole('textbox', { name: 'Port' })).toHaveAttribute('placeholder', '6514');
  await userEvent.click(within(panel).getByLabelText('Certificate authority', { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: 'Logging CA (CN=Logging CA)' }));
  await userEvent.type(within(panel).getByRole('textbox', { name: 'Port' }), '7514');

  await userEvent.click(save);
  expect(await screen.findByText('Saved. Apply the changes to use these forwarding settings.')).toBeInTheDocument();
  expect(bodies).toEqual([{ retentionDays: 14, forwarding: { enabled: true, host: 'logs.example.com', port: 7514, transport: 'tls', sources: ['firewall', 'dns', 'andaru'], caId: 'ca_1' } }]);
  expect(save).toBeDisabled();
});

it('shows a refused server beside its field and asks for a source', async () => {
  fetchRoutes({
    '/api/v1/config/logs': { value: { retentionDays: 14, forwarding: { enabled: true, host: 'logs', port: 1514, transport: 'tcp', sources: ['andaru'] } }, version: '4' },
    'PUT /api/v1/config/logs': jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The settings were refused.', details: [{ path: '/logs/forwarding/host', message: 'Expected a host name or an IP address, with no scheme, port or path.' }] } }),
  });
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['configuration.read', 'configuration.write'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);

  const panel = await screen.findByRole('region', { name: 'Remote forwarding' });
  await waitFor(() => expect(within(panel).getByRole('textbox', { name: 'Port' })).toHaveValue('1514'));
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'Andaru' }));
  expect(within(panel).getByText('Choose at least one source.')).toBeInTheDocument();
  expect(within(panel).getByRole('button', { name: 'Save' })).toBeDisabled();
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'DNS' }));
  await userEvent.type(within(panel).getByRole('textbox', { name: /Server/ }), ':514');
  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  expect(await within(panel).findByText('Expected a host name or an IP address, with no scheme, port or path.')).toBeInTheDocument();
});

it('keeps what is typed in one panel when the other saves, and drops the CA off TLS', async () => {
  const bodies: Array<{ retentionDays?: number; forwarding?: unknown }> = [];
  const forwarding = { enabled: true, host: 'logs.example.com', transport: 'tls', sources: ['dns'], caId: 'ca_1' };
  fetchRoutes({
    '/api/v1/config/logs': { value: { retentionDays: 30, forwarding }, version: '2' },
    'PUT /api/v1/config/logs': (init) => {
      const body = JSON.parse(String(init?.body));
      bodies.push(body);
      return jsonResponse(200, { value: body, version: String(2 + bodies.length) });
    },
  });
  render(<MemoryRouter><LogsScreen api={new ApiClient()} session={session(['configuration.read', 'configuration.write'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);

  const panel = await screen.findByRole('region', { name: 'Remote forwarding' });
  const host = within(panel).getByRole('textbox', { name: /Server/ });
  await waitFor(() => expect(host).toHaveValue('logs.example.com'));
  await userEvent.clear(host);
  await userEvent.type(host, 'new.example.com');

  const days = screen.getByRole('textbox', { name: /Keep logs for/ });
  await userEvent.clear(days);
  await userEvent.type(days, '7');
  await userEvent.click(region('Retention').getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use the new retention.')).toBeInTheDocument();
  expect(bodies[0]).toEqual({ retentionDays: 7, forwarding });
  expect(host).toHaveValue('new.example.com');

  await userEvent.click(within(panel).getByLabelText('Transport', { selector: 'input' }));
  await userEvent.click(await screen.findByRole('option', { name: 'TCP' }));
  await userEvent.click(within(panel).getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use these forwarding settings.')).toBeInTheDocument();
  expect(bodies[1]).toEqual({ retentionDays: 7, forwarding: { enabled: true, host: 'new.example.com', transport: 'tcp', sources: ['dns'] } });
  expect(days).toHaveValue('7');
});
