import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { maxBackupUploadBytes } from '../backup';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session, syncStatus } from '../test/fixtures';
import { render, screen, within } from '../test/render';
import { BackupScreen } from './BackupScreen';

const sampleManifest = {
  formatVersion: 1,
  backupId: '0123456789abcdef0123456789abcdef',
  createdAt: '2026-11-26T12:00:00Z',
  andaruVersion: '0.5.0-a.5',
  savedVersion: '12',
  scopes: ['configuration', 'users', 'configurationSecrets'],
  payloads: {
    'config.json': { schemaVersion: 5, size: 1024, sha256: 'aa' },
    'users.json': { schemaVersion: 1, size: 512, sha256: 'bb' },
    'configuration-secrets.json': { schemaVersion: 1, size: 256, sha256: 'cc' },
  },
  network: { live: 3, pending: null, liveSavedVersion: '11' },
  savedButUnappliedAreas: ['network'],
};

const origCreateObjectURL = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
const origRevokeObjectURL = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');

afterEach(() => {
  if (origCreateObjectURL) Object.defineProperty(URL, 'createObjectURL', origCreateObjectURL);
  else delete (URL as unknown as Record<string, unknown>).createObjectURL;
  if (origRevokeObjectURL) Object.defineProperty(URL, 'revokeObjectURL', origRevokeObjectURL);
  else delete (URL as unknown as Record<string, unknown>).revokeObjectURL;
  vi.restoreAllMocks();
});

function renderScreen(caps: string[], onRestored = vi.fn(), onSessionLost = vi.fn()) {
  return render(
    <MemoryRouter>
      <BackupScreen api={new ApiClient('csrf-tok')} session={session(caps)} hostname="andaru-gw" onRestored={onRestored} onFactoryReset={vi.fn()} onSessionLost={onSessionLost} />
    </MemoryRouter>,
  );
}

// confirmRestore gives the account password the restore asks for and confirms it.
async function confirmRestore(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText(/^Account password/), 'account-password');
  await user.click(screen.getByRole('button', { name: 'Restore selected data…' }));
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm restore' }));
}

describe('BackupScreen', () => {
  it('tells an operator who may restore but not create backups what the settings repository needs', async () => {
    const fetchMock = fetchRoutes({});
    const { unmount } = renderScreen(['backups.restore', 'backups.exportSecrets']);
    expect(await screen.findByText('Setting up the settings repository, or restoring from it, needs permission to create backups.')).toBeInTheDocument();
    expect(fetchMock.mock.calls.map(([input]) => String(input))).not.toContain('/api/v1/sync');
    unmount();

    // Lacking the secret export too, it names both.
    renderScreen(['backups.restore']);
    expect(await screen.findByText(/needs permission to create backups and permission to export secrets\.$/)).toBeInTheDocument();
    // Restoring a backup needs the secret export as well: the screen says so instead of offering it.
    expect(screen.getByText(/^Restoring a backup needs permission to export secrets/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Inspect archive' })).not.toBeInTheDocument();
    // A factory reset follows the restore's rule, so it is not offered either.
    expect(screen.queryByRole('button', { name: 'Factory reset…' })).not.toBeInTheDocument();
  });

  it('offers a factory reset to an account that may restore and export secrets', async () => {
    fetchRoutes({});
    renderScreen(['backups.restore', 'backups.exportSecrets']);
    expect(await screen.findByRole('button', { name: 'Factory reset…' })).toBeInTheDocument();
  });

  it('downloads plain and encrypted backups (including credentials-only), validates passphrase, and clears secrets', async () => {
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => 'blob:mock');
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectURL, configurable: true, writable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectURL, configurable: true, writable: true });
    const downloadedNames: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloadedNames.push(this.download);
    });

    const createCalls: Array<Record<string, unknown>> = [];
    fetchRoutes({
      '/api/v1/sync': syncStatus(),
      'POST /api/v1/backups': (init) => {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        createCalls.push(body);
        const sensitive = Boolean(body.includeSecrets || body.includeCredentials);
        return new Response(new Blob(['archive-bytes']), {
          status: 200,
          headers: {
            'Content-Type': sensitive ? 'application/octet-stream' : 'application/zip',
            'Andaru-Saved-Version': '12',
            'Andaru-Identity-Revision': '4',
            'Andaru-Captured-At': '2026-11-26T14:05:00Z',
          },
        });
      },
    });

    renderScreen(['backups.create', 'backups.exportSecrets']);
    expect(screen.queryByRole('heading', { name: 'Restore from backup' })).not.toBeInTheDocument();

    // Standard plain ZIP backup omits passphrase and password.
    await user.click(screen.getByRole('button', { name: 'Download backup' }));
    expect(await screen.findByText(/andaru-backup-andaru-gw-v12-20261126-140500Z\.zip/)).toBeInTheDocument();
    expect(createCalls[0]).toEqual({ includeSecrets: false });
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(downloadedNames[0]).toBe('andaru-backup-andaru-gw-v12-20261126-140500Z.zip');

    // Credentials-only export (`includeSecrets: false, includeCredentials: true`).
    await user.click(screen.getByRole('switch', { name: /Include user credentials/ }));
    await user.type(screen.getByLabelText(/^Archive passphrase/), 'my-strong-passphrase');
    await user.type(screen.getByLabelText(/^Confirm passphrase/), 'mismatch');
    await user.click(screen.getByRole('button', { name: 'Download encrypted backup' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Passphrases do not match.');
    expect(createCalls).toHaveLength(1);

    const confirmInput = screen.getByLabelText(/^Confirm passphrase/);
    await user.clear(confirmInput);
    await user.type(confirmInput, 'my-strong-passphrase');
    await user.type(screen.getByLabelText(/^Your current password/), 'admin-pass');
    await user.click(screen.getByRole('button', { name: 'Download encrypted backup' }));

    expect(await screen.findByText(/andaru-backup-andaru-gw-v12-20261126-140500Z\.age/)).toBeInTheDocument();
    expect(createCalls[1]).toEqual({
      includeSecrets: false,
      includeCredentials: true,
      includeNetplane: false,
      passphrase: 'my-strong-passphrase',
      password: 'admin-pass',
    });
    expect(downloadedNames[1]).toBe('andaru-backup-andaru-gw-v12-20261126-140500Z.age');
    expect(screen.getByLabelText(/^Archive passphrase/)).toHaveValue('');
    expect(screen.getByLabelText(/^Confirm passphrase/)).toHaveValue('');
    expect(screen.getByLabelText(/^Your current password/)).toHaveValue('');
  });

  it('backs up and restores the Netplane devices as a part of their own', async () => {
    const user = userEvent.setup();
    Object.defineProperty(URL, 'createObjectURL', { value: vi.fn(() => 'blob:mock'), configurable: true, writable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: vi.fn(), configurable: true, writable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    const creates: unknown[] = [];
    const restores: Record<string, unknown>[] = [];
    // An archive of standalone Netplane holds its devices alone.
    const manifest = { ...sampleManifest, scopes: ['netplane'], payloads: { 'netplane.json': { schemaVersion: 1, size: 10, sha256: 'aa' } }, savedButUnappliedAreas: [] };
    const none = { created: 0, updated: 0, deleted: 0 };
    const optionsOf = (init?: RequestInit) => JSON.parse(String((init!.body as FormData).get('options'))) as Record<string, unknown>;
    fetchRoutes({
      '/api/v1/sync': syncStatus(),
      'POST /api/v1/backups': (init) => {
        creates.push(JSON.parse(String(init?.body)));
        return new Response(new Blob(['x']), { status: 200, headers: { 'Content-Type': 'application/octet-stream' } });
      },
      'POST /api/v1/restores/preview': (init) => jsonResponse(200, optionsOf(init).stores ? {
        state: 'restore-preview', manifest, expectedSavedVersion: '7', expectedIdentityRevision: 0,
        configurationChanges: none, secretChanges: none, userChanges: none, credentialChanges: none, netplaneChanges: { created: 3, updated: 0, deleted: 0 },
        unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
      } : { state: 'inspection', manifest }),
      'POST /api/v1/restores': (init) => {
        restores.push(optionsOf(init));
        return jsonResponse(200, { state: 'saved', savedVersion: '8', unresolvedSecrets: [], replayed: false });
      },
    });
    renderScreen(['backups.create', 'backups.restore', 'backups.exportSecrets', 'configuration.read']);

    await user.click(screen.getByRole('switch', { name: /Include Netplane devices/ }));
    await user.type(screen.getByLabelText(/^Archive passphrase/, { selector: '[autocomplete="new-password"]' }), 'my-strong-passphrase');
    await user.type(screen.getByLabelText(/^Confirm passphrase/), 'my-strong-passphrase');
    await user.type(screen.getByLabelText(/^Your current password/), 'admin-pass');
    await user.click(screen.getByRole('button', { name: 'Download encrypted backup' }));
    expect(await screen.findByText('Backup downloaded')).toBeInTheDocument();
    expect(creates).toEqual([{ includeSecrets: false, includeCredentials: false, includeNetplane: true, passphrase: 'my-strong-passphrase', password: 'admin-pass' }]);

    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File(['age'], 'netplane.age'));
    await user.click(screen.getByRole('button', { name: 'Inspect archive' }));
    await user.click(await screen.findByRole('button', { name: 'Preview restore' }));
    expect(within(await screen.findByRole('table', { name: 'Restore change summary' })).getByRole('row', { name: /Netplane devices/ })).toHaveTextContent('3');
    await confirmRestore(user);
    expect(await screen.findByText(/^Restored Netplane devices\./)).toBeInTheDocument();
    expect(restores[0]).toMatchObject({ stores: ['netplane'], expectedSavedVersion: '7' });
    // The devices need no apply.
    expect(screen.queryByRole('link', { name: 'Open Review and apply' })).not.toBeInTheDocument();
  });

  it('hides secret export switches without permission to export secrets', () => {
    renderScreen(['backups.create']);
    expect(screen.queryByRole('switch', { name: /Include configuration secrets/ })).not.toBeInTheDocument();
    expect(screen.getByText(/does not have permission to export secrets/)).toBeInTheDocument();
  });

  it('inspects, previews, handles 412 and transient retry idempotency, and gates post-restore links by capability', async () => {
    const user = userEvent.setup();
    const onRestored = vi.fn();
    const previewOptions: Array<Record<string, unknown>> = [];
    const restoreOptions: Array<Record<string, unknown>> = [];

    fetchRoutes({
      '/api/v1/sync': syncStatus(),
      'POST /api/v1/restores/preview': (init) => {
        const form = init?.body as FormData;
        const opts = JSON.parse(String(form.get('options'))) as Record<string, unknown>;
        previewOptions.push(opts);
        if (!Array.isArray(opts.stores) || opts.stores.length === 0) {
          return jsonResponse(200, { state: 'inspection', manifest: sampleManifest });
        }
        return jsonResponse(200, {
          state: 'restore-preview',
          manifest: sampleManifest,
          expectedSavedVersion: '0',
          expectedIdentityRevision: 0,
          configurationChanges: { created: 1, updated: 2, deleted: 0 },
          secretChanges: { created: 0, updated: 1, deleted: 0 },
          userChanges: { created: 0, updated: 1, deleted: 0 },
          credentialChanges: { created: 0, updated: 0, deleted: 0 },
          unresolvedSecrets: ['WAN_PASSWORD'],
          blockingSecrets: [],
          missingRoleIds: [],
          requiresRootAdministrator: false,
          recoveryAdministrators: [],
          hardwareFindings: [{ code: 'HARDWARE_MISSING', path: '/links/0/permanentMac', message: 'No interface with this permanent MAC is present.' }],
        });
      },
      'POST /api/v1/restores': (init) => {
        const form = init?.body as FormData;
        const opts = JSON.parse(String(form.get('options'))) as Record<string, unknown>;
        restoreOptions.push(opts);
        if (restoreOptions.length === 1) {
          return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Version changed.' } });
        }
        if (restoreOptions.length === 2) {
          return jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Temporary busy.' } });
        }
        return jsonResponse(200, {
          state: 'saved',
          savedVersion: '1',
          identityRevision: 1,
          unresolvedSecrets: ['WAN_PASSWORD'],
          replayed: true,
        });
      },
    });

    renderScreen(['backups.restore', 'backups.exportSecrets', 'configuration.read', 'status.read'], onRestored);
    expect(screen.queryByRole('heading', { name: 'Create backup' })).not.toBeInTheDocument();

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    const archive1 = new File(['dummy-age-data'], 'backup.age', { type: 'application/octet-stream' });
    await user.upload(fileInput, archive1);
    await user.type(screen.getByLabelText(/^Archive passphrase/), 'restore-pass');

    // Switching to another file clears the previous archive's passphrase.
    const archive2 = new File(['dummy-age-data-2'], 'backup2.age', { type: 'application/octet-stream' });
    await user.upload(fileInput, archive2);
    expect(screen.getByLabelText(/^Archive passphrase/)).toHaveValue('');

    await user.type(screen.getByLabelText(/^Archive passphrase/), 'restore-pass-2');
    await user.click(screen.getByRole('button', { name: 'Inspect archive' }));

    expect(await screen.findByText('0123456789abcdef0123456789abcdef')).toBeInTheDocument();
    expect(screen.getByText(/Backup contained unapplied changes/)).toBeInTheDocument();
    expect(previewOptions[0]).toEqual({ passphrase: 'restore-pass-2' });

    // Uncheck configurationSecrets so only configuration and users are restored.
    await user.click(screen.getByRole('checkbox', { name: /Configuration secrets/ }));
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));

    const table = await screen.findByRole('table', { name: 'Restore change summary' });
    expect(within(table).getByText('Configuration')).toBeInTheDocument();
    expect(within(table).getByText('Users')).toBeInTheDocument();
    expect(screen.getByText(/Hardware differences detected/)).toBeInTheDocument();
    expect(screen.getByText(/Secrets will be marked unresolved/)).toBeInTheDocument();

    // First execute returns 412 -> clears stale preview (button gone) while keeping error visible.
    await confirmRestore(user);
    expect(await screen.findByText(/The firewall changed after this restore was previewed/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Restore selected data…' })).not.toBeInTheDocument();
    expect(restoreOptions[0]).toMatchObject({
      password: 'account-password',
      passphrase: 'restore-pass-2',
      stores: ['configuration', 'users'],
      expectedSavedVersion: '0',
      expectedIdentityRevision: 0,
    });

    // Re-preview gets a fresh operationId; transient 503 preserves operationId for idempotent retry.
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    await confirmRestore(user);
    expect(await screen.findByText('Temporary busy.')).toBeInTheDocument();
    // A failed restore does not keep the password.
    expect(screen.getByLabelText(/^Account password/)).toHaveValue('');

    // Retry reuses the exact same operationId and handles replayed: true.
    await confirmRestore(user);
    expect(await screen.findByText('Restore already completed (replayed)')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open Review and apply' })).toHaveAttribute('href', '/changes');
    expect(screen.getByRole('link', { name: 'Open Interfaces' })).toHaveAttribute('href', '/network/interfaces');
    expect(onRestored).toHaveBeenCalledTimes(1);
    expect(restoreOptions[1].operationId).not.toBe(restoreOptions[0].operationId);
    expect(restoreOptions[2].operationId).toBe(restoreOptions[1].operationId);
    expect(screen.getByLabelText(/^Archive passphrase/)).toHaveValue('');
  });

  it('omits post-restore navigation links when the account lacks configuration.read and status.read', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/sync': syncStatus(),
      'POST /api/v1/restores/preview': (init) => {
        const form = init?.body as FormData;
        const opts = JSON.parse(String(form.get('options'))) as Record<string, unknown>;
        if (!Array.isArray(opts.stores) || opts.stores.length === 0) {
          return jsonResponse(200, { state: 'inspection', manifest: sampleManifest });
        }
        return jsonResponse(200, {
          state: 'restore-preview',
          manifest: sampleManifest,
          expectedSavedVersion: '1',
          expectedIdentityRevision: 1,
          configurationChanges: { created: 0, updated: 1, deleted: 0 },
          secretChanges: { created: 0, updated: 0, deleted: 0 },
          userChanges: { created: 0, updated: 0, deleted: 0 },
          credentialChanges: { created: 0, updated: 0, deleted: 0 },
          unresolvedSecrets: ['WAN_PASSWORD'],
          blockingSecrets: [],
          missingRoleIds: [],
          requiresRootAdministrator: false,
          recoveryAdministrators: [],
          hardwareFindings: [],
        });
      },
      'POST /api/v1/restores': () => jsonResponse(200, {
        state: 'saved',
        savedVersion: '2',
        unresolvedSecrets: ['WAN_PASSWORD'],
        replayed: false,
      }),
    });
    renderScreen(['backups.restore', 'backups.exportSecrets']);
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    await user.upload(fileInput, new File(['zip'], 'backup.zip', { type: 'application/zip' }));
    await user.click(screen.getByRole('button', { name: 'Inspect archive' }));
    await user.click(await screen.findByRole('button', { name: 'Preview restore' }));
    // Without the account password, nothing is asked of the engine.
    await user.click(await screen.findByRole('button', { name: 'Restore selected data…' }));
    expect(screen.getByText('Enter your current account password.')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await confirmRestore(user);

    expect(await screen.findByText('Backup restored')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Open Review and apply' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Open Interfaces' })).not.toBeInTheDocument();
    expect(screen.getByText(/An operator with configuration access must review and apply them/)).toBeInTheDocument();
  });

  it('blocks restore on blocking secrets/roles/root-console and handles SETTINGS_UPGRADE_PENDING, RESTORE_ABANDONED, and 401', async () => {
    const user = userEvent.setup();
    const onSessionLost = vi.fn();
    let previewCount = 0;
    fetchRoutes({
      '/api/v1/sync': syncStatus(),
      'POST /api/v1/restores/preview': (init) => {
        const form = init?.body as FormData;
        const opts = JSON.parse(String(form.get('options'))) as Record<string, unknown>;
        if (!Array.isArray(opts.stores) || opts.stores.length === 0) {
          return jsonResponse(200, { state: 'inspection', manifest: sampleManifest });
        }
        previewCount += 1;
        if (previewCount === 1) {
          return jsonResponse(409, { error: { code: 'SETTINGS_UPGRADE_PENDING', message: 'Conflict' } });
        }
        if (previewCount === 2) {
          return jsonResponse(200, {
            state: 'restore-preview',
            manifest: sampleManifest,
            expectedSavedVersion: '15',
            expectedIdentityRevision: 7,
            configurationChanges: { created: 0, updated: 0, deleted: 0 },
            secretChanges: { created: 0, updated: 0, deleted: 1 },
            userChanges: { created: 0, updated: 1, deleted: 0 },
            credentialChanges: { created: 0, updated: 0, deleted: 0 },
            unresolvedSecrets: [],
            blockingSecrets: ['DSL_PASSWORD'],
            missingRoleIds: ['rol_missing'],
            requiresRootAdministrator: true,
            recoveryAdministrators: [],
            hardwareFindings: [],
          });
        }
        return jsonResponse(200, {
          state: 'restore-preview',
          manifest: sampleManifest,
          expectedSavedVersion: '15',
          expectedIdentityRevision: 7,
          configurationChanges: { created: 0, updated: 1, deleted: 0 },
          secretChanges: { created: 0, updated: 0, deleted: 0 },
          userChanges: { created: 0, updated: 0, deleted: 0 },
          credentialChanges: { created: 0, updated: 0, deleted: 0 },
          unresolvedSecrets: [],
          blockingSecrets: [],
          missingRoleIds: [],
          requiresRootAdministrator: false,
          recoveryAdministrators: [],
          hardwareFindings: [],
        });
      },
      'POST /api/v1/restores': (() => {
        let calls = 0;
        return () => {
          calls += 1;
          if (calls === 1) return jsonResponse(409, { error: { code: 'RESTORE_ABANDONED', message: 'Restore abandoned.' } });
          return jsonResponse(401, { error: { code: 'SESSION_EXPIRED', message: 'Sign in again.' } });
        };
      })(),
    });

    renderScreen(['backups.restore', 'backups.exportSecrets'], vi.fn(), onSessionLost);
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    await user.upload(fileInput, new File(['zip'], 'backup.zip', { type: 'application/zip' }));
    await user.click(screen.getByRole('button', { name: 'Inspect archive' }));

    // SETTINGS_UPGRADE_PENDING shows actionable upgrade message instead of bare "Conflict".
    await user.click(await screen.findByRole('button', { name: 'Preview restore' }));
    expect(await screen.findByText(/Saved settings require upgrade decisions before restoring/)).toBeInTheDocument();

    // Blockers prevent confirmation.
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Restore cannot proceed');
    expect(alert).toHaveTextContent('DSL_PASSWORD');
    expect(alert).toHaveTextContent('rol_missing');
    expect(alert).toHaveTextContent('andaru ctl restore');
    expect(screen.queryByRole('button', { name: 'Restore selected data…' })).not.toBeInTheDocument();

    // RESTORE_ABANDONED clears stale preview and dead operationId.
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    await confirmRestore(user);
    expect(await screen.findByText(/Restore abandoned\. Run Preview restore/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Restore selected data…' })).not.toBeInTheDocument();

    // 401 invokes onSessionLost.
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    await confirmRestore(user);
    await vi.waitFor(() => expect(onSessionLost).toHaveBeenCalledTimes(1));
  });

  it('rejects empty and oversized backup files before uploading', async () => {
    const user = userEvent.setup();
    const fetchMock = fetchRoutes({});
    renderScreen(['backups.restore', 'backups.exportSecrets']);

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    const emptyFile = new File([], 'empty.zip', { type: 'application/zip' });
    await user.upload(fileInput, emptyFile);
    expect(screen.getByRole('alert')).toHaveTextContent('The selected archive file is empty.');
    await user.click(screen.getByRole('button', { name: 'Inspect archive' }));
    expect(fetchMock).not.toHaveBeenCalled();

    const oversized = new File(['x'], 'huge.age', { type: 'application/octet-stream' });
    Object.defineProperty(oversized, 'size', { value: maxBackupUploadBytes + 1 });
    await user.upload(fileInput, oversized);
    expect(screen.getByRole('alert')).toHaveTextContent(/Archive exceeds the .* upload limit/);
    await user.click(screen.getByRole('button', { name: 'Inspect archive' }));
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
