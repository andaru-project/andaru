import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render, screen, waitFor } from '../test/render';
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

it('saves the retention as a change to apply', async () => {
  const bodies: unknown[] = [];
  fetchRoutes({
    '/api/v1/config/logs': jsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found.' } }),
    'PUT /api/v1/config/logs': (init) => {
      bodies.push(JSON.parse(String(init?.body)));
      return jsonResponse(200, { value: { retentionDays: 7 }, version: '3' });
    },
  });
  const onSaved = vi.fn();
  render(<LogsScreen api={new ApiClient()} session={session(['configuration.read', 'configuration.write'])} onSaved={onSaved} onSessionLost={vi.fn()} />);

  const input = await screen.findByRole('textbox', { name: /Keep logs for/ });
  expect(input).toHaveValue('30');
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  await userEvent.clear(input);
  await userEvent.type(input, '7');
  await userEvent.click(screen.getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. Apply the changes to use the new retention.')).toBeInTheDocument();
  expect(bodies).toEqual([{ retentionDays: 7 }]);
  expect(onSaved).toHaveBeenCalled();
});
