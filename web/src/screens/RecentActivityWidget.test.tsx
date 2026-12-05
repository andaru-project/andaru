import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes } from '../test/fetch';
import { render, screen } from '../test/render';
import { RecentActivityWidget } from './RecentActivityWidget';

type Actor = { kind: string; id: string; name?: string };
const event = (id: number, action: string, result = 'success', count = 1, actor: Actor = { kind: 'account', id: 'admin-id', name: 'admin' }) => ({ id, at: '2026-11-22T10:00:00Z', actor, source: '192.0.2.1', action, target: '', result, category: 'general', count, metadata: {} });

it('asks for the newest events and lists them newest first, marking what did not succeed', async () => {
  const fetch = fetchRoutes({ '/api/v1/audit/events': { items: [event(9, 'configuration.applied'), event(8, 'login.failure', 'failure', 3), event(7, 'login.success')] } });
  render(<RecentActivityWidget api={new ApiClient()} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('Configuration applied')).toBeInTheDocument();
  const query = new URL(String(fetch.mock.calls[0][0]), 'http://box').searchParams;
  expect([query.get('order'), query.get('limit')]).toEqual(['desc', '10']);
  expect(screen.getAllByText(/· admin/)).toHaveLength(3);
  // A count only where the event repeated, said in words to whoever hears the page.
  expect(screen.getByText('×3')).toBeInTheDocument();
  expect(screen.getByText('repeated 3 times')).toBeInTheDocument();
  expect(screen.queryByText(/×1/)).not.toBeInTheDocument();
  expect(screen.getByText('failure')).toBeInTheDocument();
  expect(screen.queryByText('success')).not.toBeInTheDocument();
});

it('leaves out successful reads of the log, its own polling among them, and shows five at most', async () => {
  const items = [event(20, 'audit.queried', 'success', 40), event(19, 'audit.queried', 'unavailable'), ...[18, 17, 16, 15, 14, 13].map((id) => event(id, `action.${id}`))];
  fetchRoutes({ '/api/v1/audit/events': { items } });
  render(<RecentActivityWidget api={new ApiClient()} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('unavailable')).toBeInTheDocument();
  expect(screen.queryByText(/×40/)).not.toBeInTheDocument();
  expect(screen.getAllByText(/^(Audit log read|action\.\d+)$/).map((node) => node.textContent)).toEqual(['Audit log read', 'action.18', 'action.17', 'action.16', 'action.15']);
});

// Events read as text and actors by name: the engine as the system, an account by its login, or by the start of
// its ID when the engine no longer knows it. An action this page does not know shows as sent.
it('names events and who acted', async () => {
  fetchRoutes({ '/api/v1/audit/events': { items: [
    event(4, 'setup.completed', 'success', 1, { kind: 'system', id: 'root' }),
    event(3, 'login.success', 'success', 1, { kind: 'account', id: '1330a4f3-65c3-4db8-b918-692eaf938cbc' }),
    event(2, 'future.thing', 'success', 1, { kind: 'token', id: 'abcdef0123456789' }),
    event(1, '', 'success', 1, { kind: '', id: '' }),
    event(0, 'session.logout', 'success', 1, { kind: 'account', id: '' }),
  ] } });
  render(<RecentActivityWidget api={new ApiClient()} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('Setup completed')).toBeInTheDocument();
  expect(screen.getByText(/· System$/)).toBeInTheDocument();
  expect(screen.getByText('Signed in')).toBeInTheDocument();
  expect(screen.getByText(/· Account 1330a4f3$/)).toBeInTheDocument();
  expect(screen.getByText('future.thing')).toBeInTheDocument();
  expect(screen.getByText(/· API token abcdef01$/)).toBeInTheDocument();
  expect(screen.getAllByText(/—/)).toHaveLength(2);
  // An account without an ID is still an account: no empty ID after its name.
  expect(screen.getByText(/· Account$/)).toBeInTheDocument();
});

it('says so when the log is empty', async () => {
  fetchRoutes({ '/api/v1/audit/events': { items: [] } });
  render(<RecentActivityWidget api={new ApiClient()} onSessionLost={vi.fn()} />);
  expect(await screen.findByText('No audit events yet.')).toBeInTheDocument();
});
