import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session, syncStatus } from '../test/fixtures';
import { render, screen, within } from '../test/render';
import type { SyncStatus } from '../types';
import { SyncPanel } from './SyncPanel';

const label = /^Include Netplane devices/;

afterEach(() => {
  vi.restoreAllMocks();
});

function renderPanel(caps = ['backups.create', 'backups.exportSecrets']) {
  return render(<SyncPanel api={new ApiClient('csrf-tok')} session={session(caps)} onRestored={vi.fn()} onSessionLost={vi.fn()} />);
}

describe('SyncNetplane', () => {
  it('includes the devices, and removes them, with the password', async () => {
    const user = userEvent.setup();
    const sent: Array<Record<string, unknown>> = [];
    let st: SyncStatus = syncStatus({ enabled: true });
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'PUT /api/v1/sync/netplane': (init) => {
        const body = JSON.parse(String(init?.body)) as { include: boolean; password: string };
        sent.push(body);
        if (body.password !== 'hunter22') return jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Wrong password' } });
        st = { ...st, netplane: body.include };
        return jsonResponse(200, st);
      },
    });
    renderPanel();
    await user.click(await screen.findByRole('switch', { name: label }));
    let dialog = await screen.findByRole('dialog', { name: 'Include Netplane devices in the repository?' });
    await user.click(within(dialog).getByRole('button', { name: 'Include the devices' }));
    expect(within(dialog).getByLabelText(/^Account password/)).toHaveAccessibleDescription(/Enter your current account password\./);
    await user.type(within(dialog).getByLabelText(/^Account password/), 'wrong');
    await user.click(within(dialog).getByRole('button', { name: 'Include the devices' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Wrong password');
    expect(screen.getByRole('switch', { name: label, hidden: true })).not.toBeChecked();
    await user.type(within(dialog).getByLabelText(/^Account password/), 'hunter22');
    await user.click(within(dialog).getByRole('button', { name: 'Include the devices' }));
    await vi.waitFor(() => expect(screen.getByRole('switch', { name: label })).toBeChecked());

    await user.click(screen.getByRole('switch', { name: label }));
    dialog = await screen.findByRole('dialog', { name: 'Remove Netplane devices from the repository?' });
    await user.type(within(dialog).getByLabelText(/^Account password/), 'hunter22');
    await user.click(within(dialog).getByRole('button', { name: 'Remove from the repository' }));
    await vi.waitFor(() => expect(screen.getByRole('switch', { name: label })).not.toBeChecked());
    expect(sent.map((s) => s.include)).toEqual([true, true, false]);
  });

  it('changes nothing for an account that may not export secrets', async () => {
    fetchRoutes({ '/api/v1/sync': syncStatus({ enabled: true, netplane: true }) });
    renderPanel(['backups.create']);
    const choice = await screen.findByRole('switch', { name: label });
    expect(choice).toBeChecked();
    expect(choice).toBeDisabled();
  });

  it('is offered only while sync is enabled', async () => {
    fetchRoutes({ '/api/v1/sync': syncStatus() });
    renderPanel();
    expect(await screen.findByLabelText(/^Repository URL/)).toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: label })).not.toBeInTheDocument();
  });
});
