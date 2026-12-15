import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { ProviderAccountContext } from '../providerAccount';
import { fetchRoutes } from '../test/fetch';
import { session, syncStatus } from '../test/fixtures';
import { render, screen, within } from '../test/render';
import type { SyncStatus, User } from '../types';
import { BackupScreen } from './BackupScreen';
import { FactoryResetPanel } from './FactoryResetPanel';
import { PasswordDialog } from './PasswordDialog';
import { SyncPanel } from './SyncPanel';
import { TokenDialog } from './TokenDialog';

const caps = ['backups.create', 'backups.exportSecrets', 'backups.restore', 'configuration.apply'];
const head = 'aaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const needed = /uses single sign-on\. Sign in with a local account to do this\.$/;
const api = () => new ApiClient('csrf');
const asProvider = (children: ReactNode) => render(<ProviderAccountContext value>{children}</ProviderAccountContext>);
const local = { id: 'u1', login: 'ops', displayName: 'Ops', kind: 'human', enabled: true, roleIds: [], revision: 1, createdAt: 1, updatedAt: 1 } satisfies User;

// expectNoPrompt holds a part of the page to saying what is needed in place of the field.
function expectNoPrompt(part: HTMLElement = document.body) {
  expect(within(part).getAllByText(needed)).not.toHaveLength(0);
  expect(part.querySelector('input[autocomplete="current-password"]')).toBeNull();
}

function sync(status: Partial<SyncStatus>, routes: Parameters<typeof fetchRoutes>[0] = {}) {
  fetchRoutes({ '/api/v1/sync': syncStatus(status), ...routes });
  asProvider(<MemoryRouter><SyncPanel api={api()} session={session(caps)} onRestored={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
}

const repository = { repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey: 'ssh-ed25519 KEY', hostKeyFingerprint: 'SHA256:x' };

afterEach(() => { vi.restoreAllMocks(); });

describe('an account with no password, where one is asked for again', () => {
  it('resetting to factory settings', async () => {
    const client = api();
    vi.spyOn(client, 'factoryResetOffer').mockResolvedValue({ dhcp: null });
    asProvider(<FactoryResetPanel api={client} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
    const open = screen.queryByRole('button', { name: 'Factory reset…' });
    if (open) await userEvent.click(open);
    expectNoPrompt();
    expect(screen.queryByRole('button', { name: 'Erase and reset' })).not.toBeInTheDocument();
  });

  it('resetting a password', () => {
    asProvider(<PasswordDialog api={api()} user={local} selfAccountId="me" onClose={vi.fn()} onSessionLost={vi.fn()} onSave={vi.fn()} />);
    expectNoPrompt(screen.getByRole('dialog'));
    expect(screen.getByRole('button', { name: 'Reset password' })).toBeDisabled();
  });

  it('creating a token that may do everything', async () => {
    asProvider(<TokenDialog account={local} capabilities={['status.read', 'users.read']} everyCapability={['status.read', 'users.read']} onClose={vi.fn()} onSessionLost={vi.fn()} onSave={vi.fn()} onIssued={vi.fn()} />);
    const dialog = screen.getByRole('dialog');
    await userEvent.click(within(dialog).getByLabelText('status.read'));
    expect(within(dialog).getByRole('button', { name: 'Create token' })).toBeEnabled();
    await userEvent.click(within(dialog).getByLabelText('users.read'));
    expectNoPrompt(dialog);
    expect(within(dialog).getByRole('button', { name: 'Create token' })).toBeDisabled();
  });

  it('downloading a backup with secrets, and restoring one', async () => {
    const manifest = {
      formatVersion: 1, backupId: 'b1', createdAt: '2026-11-26T12:00:00Z', andaruVersion: '0.5.0', savedVersion: '12', scopes: ['configuration'],
      payloads: { 'config.json': { schemaVersion: 4, size: 1, sha256: 'aa' } }, network: { live: 3, pending: null, liveSavedVersion: '11' }, savedButUnappliedAreas: [],
    };
    const counts = { created: 0, updated: 1, deleted: 0 };
    fetchRoutes({
      '/api/v1/sync': syncStatus(),
      'POST /api/v1/restores/preview': (init) => {
        const { stores } = JSON.parse(String((init?.body as FormData).get('options'))) as { stores?: string[] };
        return new Response(JSON.stringify(stores?.length ? {
          state: 'restore-preview', manifest, expectedSavedVersion: '0', expectedIdentityRevision: 0, configurationChanges: counts, secretChanges: counts, userChanges: counts,
          credentialChanges: counts, unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
        } : { state: 'inspection', manifest }), { headers: { 'Content-Type': 'application/json' } });
      },
    });
    asProvider(<MemoryRouter><BackupScreen api={api()} session={session(caps)} hostname="gw" onRestored={vi.fn()} onFactoryReset={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
    const section = (name: string) => screen.getByRole('heading', { name }).closest<HTMLElement>('.mantine-Paper-root')!;
    const create = section('Create backup');
    expect(within(create).queryByText(needed)).not.toBeInTheDocument();
    await userEvent.click(within(create).getByRole('switch', { name: /Include configuration secrets/ }));
    expectNoPrompt(create);
    expect(within(create).getByRole('button', { name: 'Download encrypted backup' })).toBeDisabled();

    const restore = section('Restore from backup');
    expect(within(restore).queryByText(needed)).not.toBeInTheDocument();
    await userEvent.upload(document.querySelector<HTMLInputElement>('input[type="file"]')!, new File(['zip'], 'backup.zip', { type: 'application/zip' }));
    await userEvent.click(screen.getByRole('button', { name: 'Inspect archive' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Preview restore' }));
    await screen.findByRole('table', { name: 'Restore change summary' });
    expectNoPrompt(restore);
    expect(screen.queryByRole('button', { name: 'Restore selected data…' })).not.toBeInTheDocument();
  });

  it('setting up settings sync, and switching the role', async () => {
    sync({ ...repository, probe: { id: '1', pending: false, hostKey: 'ssh-ed25519 KEY', fingerprint: 'SHA256:x', empty: true, at: '2026-12-03T10:00:00Z' } });
    await userEvent.click(await screen.findByRole('radio', { name: 'Standby' }));
    expectNoPrompt();
    // The role, the identity and the allowed signers.
    expect(screen.getAllByText(needed)).toHaveLength(3);
    for (const name of ['Switch to standby', 'Generate identity', 'Enable settings sync']) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
  });

  it('accepting what settings sync brought, and editing who may sign it', async () => {
    const counts = { created: 0, updated: 0, deleted: 0 };
    sync({
      ...repository, enabled: true, head, savedVersion: '7', allowedSigners: [{ principal: 'node:gw1', key: 'ssh-ed25519 AAAA', fingerprint: 'SHA256:own' }],
      held: { head, principal: 'node:gw1', date: '2026-12-08T09:00:00Z', at: '2026-12-08T09:01:00Z', kind: 'import' },
    }, {
      '/api/v1/sync/import/preview': {
        state: 'restore-preview', manifest: {}, expectedSavedVersion: '7', expectedIdentityRevision: 3, configurationChanges: counts, secretChanges: counts, userChanges: counts,
        credentialChanges: counts, unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
        changes: [], changeCount: 0, accounts: [], head, principal: 'node:gw1', date: '2026-12-08T09:00:00Z', kind: 'import', join: { dropped: [], moved: [], kept: [], upgraded: false }, errors: [], signsOut: false,
      },
    });
    await screen.findByRole('heading', { name: 'Settings from the repository are waiting' });
    await screen.findAllByText(needed);
    expectNoPrompt();
    for (const name of ['Accept', 'Edit allowed signers']) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
  });

  it('accepting a rewritten history', async () => {
    sync({ ...repository, enabled: true, head, savedVersion: '7', accepted: head, refused: { head, principal: 'node:gw1', date: '2026-12-08T09:00:00Z', at: '2026-12-08T09:01:00Z', reason: { key: 'gitsync.diverged', message: 'x' } } });
    await userEvent.click(await screen.findByRole('button', { name: 'Accept this history' }));
    const dialog = await screen.findByRole('dialog');
    expectNoPrompt(dialog);
    expect(within(dialog).getByRole('button', { name: 'Accept this history' })).toBeDisabled();
  });
});
