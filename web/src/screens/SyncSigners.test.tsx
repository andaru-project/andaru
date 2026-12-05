import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render, screen } from '../test/render';
import type { SyncStatus } from '../types';
import { SyncSigners } from './SyncSigners';

const own = { principal: 'node:gw1', key: 'ssh-ed25519 AAAAOWN', fingerprint: 'SHA256:own' };
const ops = { principal: 'admin:ops', key: 'ssh-ed25519 AAAAOPS', fingerprint: 'SHA256:ops' };

function renderSigners(signers: SyncStatus['allowedSigners'], canEdit = true, onSaved = vi.fn()) {
  render(<SyncSigners api={new ApiClient('csrf-tok')} signers={signers} canEdit={canEdit} onSaved={onSaved} onSessionLost={vi.fn()} />);
  return onSaved;
}

describe('SyncSigners', () => {
  it('lists the signers by principal and fingerprint, and offers no edit without exportSecrets', () => {
    fetchRoutes({});
    renderSigners([own, ops], false);
    expect(screen.getByRole('table', { name: 'Allowed signers' })).toHaveTextContent(/node:gw1SHA256:own.*admin:opsSHA256:ops/);
    expect(screen.queryByRole('button', { name: 'Edit allowed signers' })).not.toBeInTheDocument();
  });

  it('replaces the list with the password, and shows a refused line', async () => {
    const user = userEvent.setup();
    const sent: unknown[] = [];
    let answer = jsonResponse(400, { error: { code: 'INVALID_REQUEST', message: 'x', key: 'api.sync.signersInvalid', params: { line: 2 } } });
    fetchRoutes({
      'PUT /api/v1/sync/signers': (init) => {
        sent.push(JSON.parse(String(init?.body)));
        return answer;
      },
    });
    const onSaved = renderSigners([own]);
    await user.click(screen.getByRole('button', { name: 'Edit allowed signers' }));
    const lines = screen.getByRole('textbox', { name: 'Allowed signers' });
    expect(lines).toHaveValue('node:gw1 ssh-ed25519 AAAAOWN');
    await user.type(lines, '\nadmin:ops bad');
    await user.click(screen.getByRole('button', { name: 'Save allowed signers' }));
    expect(screen.getByLabelText(/^Account password/)).toHaveAccessibleDescription(/Enter your current account password\./);
    expect(sent).toEqual([]);

    await user.type(screen.getByLabelText(/^Account password/), 'pw');
    await user.click(screen.getByRole('button', { name: 'Save allowed signers' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Allowed signer 2 must be');
    expect(sent).toEqual([{ allowedSigners: ['node:gw1 ssh-ed25519 AAAAOWN', 'admin:ops bad'], password: 'pw' }]);
    expect(onSaved).not.toHaveBeenCalled();

    answer = jsonResponse(200, {});
    await user.type(screen.getByLabelText(/^Account password/), 'pw');
    await user.click(screen.getByRole('button', { name: 'Save allowed signers' }));
    expect(await screen.findByRole('button', { name: 'Edit allowed signers' })).toBeInTheDocument();
    expect(onSaved).toHaveBeenCalledOnce();
  });
});
