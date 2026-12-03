import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session, syncStatus } from '../test/fixtures';
import { render, screen } from '../test/render';
import type { SyncStatus } from '../types';
import { SyncPanel } from './SyncPanel';

const hostKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const fingerprint = 'SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU';
const allCaps = ['backups.create', 'backups.exportSecrets'];

const origCreateObjectURL = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');

afterEach(() => {
  if (origCreateObjectURL) Object.defineProperty(URL, 'createObjectURL', origCreateObjectURL);
  else delete (URL as unknown as Record<string, unknown>).createObjectURL;
  vi.restoreAllMocks();
});

function renderPanel(caps = allCaps) {
  return render(<SyncPanel api={new ApiClient('csrf-tok')} session={session(caps)} onSessionLost={vi.fn()} />);
}

const body = (init: RequestInit | undefined) => JSON.parse(String(init?.body)) as Record<string, string>;

describe('SyncPanel', () => {
  it('sets up the repository, confirms its host key, downloads the identity and enables sync', async () => {
    const user = userEvent.setup();
    Object.defineProperty(URL, 'createObjectURL', { value: vi.fn(() => 'blob:mock'), configurable: true, writable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: vi.fn(), configurable: true, writable: true });
    const downloaded: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloaded.push(this.download);
    });

    let st: SyncStatus = syncStatus();
    const calls: Array<[string, Record<string, string> | undefined]> = [];
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'PUT /api/v1/sync/settings': (init) => {
        const b = body(init);
        calls.push(['settings', b]);
        st = { ...st, repositoryUrl: b.repositoryUrl, nodeName: b.nodeName, deployKey: 'ssh-ed25519 DEPLOY', signingKey: 'ssh-ed25519 SIGNING',
          ...(b.hostKey ? { hostKey: b.hostKey, hostKeyFingerprint: fingerprint } : {}) };
        return jsonResponse(200, st);
      },
      'POST /api/v1/sync/probe': () => {
        calls.push(['probe', undefined]);
        st = { ...st, probe: st.hostKey
          ? { id: '2', pending: false, hostKey, fingerprint, empty: true, at: '2026-12-03T10:00:00Z' }
          : { id: '1', pending: false, hostKey, fingerprint, at: '2026-12-03T10:00:00Z' } };
        return jsonResponse(202, { id: st.probe?.id });
      },
      'POST /api/v1/sync/identity/export': (init) => {
        calls.push(['export', body(init)]);
        st = { ...st, identityExported: true };
        return new Response(new Blob(['age']), { status: 200, headers: { 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment; filename="andaru-sync-identity.age"' } });
      },
      'POST /api/v1/sync/identity': (init) => {
        calls.push(['identity', body(init)]);
        st = { ...st, identity: true };
        return jsonResponse(200, { recipient: 'age1abc' });
      },
      'POST /api/v1/sync/enable': (init) => {
        calls.push(['enable', body(init)]);
        st = { ...st, enabled: true };
        return jsonResponse(200, st);
      },
      'POST /api/v1/sync/disable': () => {
        calls.push(['disable', undefined]);
        st = { ...st, enabled: false };
        return jsonResponse(200, st);
      },
    });

    renderPanel();
    await user.type(await screen.findByLabelText(/^Repository URL/), 'git@example.com:settings.git');
    await user.type(screen.getByLabelText(/^Node name/), 'gw1');
    await user.click(screen.getByRole('button', { name: 'Save and probe' }));

    // The probe offers the host key; nothing is pinned until it is confirmed.
    expect(await screen.findByText(fingerprint)).toBeInTheDocument();
    expect(calls.slice(0, 2)).toEqual([['settings', { repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1' }], ['probe', undefined]]);
    await user.click(screen.getByRole('button', { name: 'Confirm host key' }));
    expect(await screen.findByText('Confirmed host key:')).toBeInTheDocument();
    expect(calls[2]).toEqual(['settings', { repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey }]);
    expect(screen.queryByRole('button', { name: 'Confirm host key' })).not.toBeInTheDocument();

    // The public keys, with copy buttons and the reason to keep the signing key.
    expect(screen.getByText('ssh-ed25519 DEPLOY')).toBeInTheDocument();
    expect(screen.getByText('ssh-ed25519 SIGNING')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy the Signing key' })).toBeInTheDocument();
    expect(screen.getByText(/a restore from the repository asks for it/)).toBeInTheDocument();

    // Enabling waits for the identity file.
    expect(screen.getByRole('button', { name: 'Enable settings sync' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Generate identity' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Enter your current account password.');
    await user.type(screen.getByLabelText(/^Your current password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Generate identity' }));
    await user.type(await screen.findByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.type(screen.getByLabelText(/^Confirm passphrase/), 'wrong horse');
    await user.click(screen.getByRole('button', { name: 'Download identity file' }));
    expect(screen.getAllByText('Passphrases do not match.').length).toBeGreaterThan(0);
    expect(calls.some(([name]) => name === 'export')).toBe(false);
    await user.clear(screen.getByLabelText(/^Confirm passphrase/));
    await user.type(screen.getByLabelText(/^Confirm passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Download identity file' }));
    expect(await screen.findByText(/The identity file was downloaded/)).toBeInTheDocument();
    expect(downloaded).toEqual(['andaru-sync-identity.age']);
    expect(calls).toContainEqual(['export', { password: 'hunter22', passphrase: 'correct horse' }]);

    await user.click(screen.getByRole('button', { name: 'Enable settings sync' }));
    expect(await screen.findByRole('button', { name: 'Disable settings sync' })).toBeInTheDocument();
    expect(calls).toContainEqual(['enable', { password: 'hunter22' }]);
    expect(screen.queryByLabelText(/^Repository URL/)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Disable settings sync' }));
    expect(await screen.findByRole('button', { name: 'Save and probe' })).toBeInTheDocument();
  });

  it('refuses a repository that already holds commits', async () => {
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint, identity: true, identityExported: true,
        deployKey: 'ssh-ed25519 DEPLOY', signingKey: 'ssh-ed25519 SIGNING',
        probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
      }),
    });
    renderPanel();
    expect(await screen.findByRole('alert')).toHaveTextContent(/already holds commits.*restore from the repository/);
    expect(screen.getByRole('button', { name: 'Enable settings sync' })).toBeDisabled();
  });

  it('shows the last commit, the last push and their keyed errors', async () => {
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        enabled: true, repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
        head: '0123456789abcdef0123456789abcdef01234567', savedVersion: '42',
        commitError: { message: 'English fallback', key: 'sync.commitFailed', params: { detail: 'disk full' } },
        lastPush: { commit: 'fedcba9876543210fedcba9876543210fedcba98', state: 'rejected', at: '2026-12-03T10:00:00Z',
          error: { message: 'English fallback', key: 'outbound.sync.pushRejected', params: { detail: 'non-fast-forward' } } },
      }),
    });
    renderPanel();
    expect(await screen.findByText('0123456789ab')).toBeInTheDocument();
    expect(screen.getByText(/settings version 42/)).toBeInTheDocument();
    expect(screen.getByText(/Refused by the repository/)).toBeInTheDocument();
    expect(screen.getByText('The settings could not be committed to the local repository: disk full')).toBeInTheDocument();
    expect(screen.getByText('The repository refused the push: non-fast-forward')).toBeInTheDocument();
    expect(screen.queryByText('English fallback')).not.toBeInTheDocument();
  });

  it('shows why a probe failed', async () => {
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1',
        probe: { id: '1', pending: false, error: { message: 'English fallback', key: 'outbound.sync.probeFailed', params: { detail: 'connection refused' } }, at: '2026-12-03T10:00:00Z' },
      }),
    });
    renderPanel();
    expect(await screen.findByText('The repository could not be reached: connection refused')).toBeInTheDocument();
  });

  it('leaves the identity and enabling to accounts that may export secrets', async () => {
    fetchRoutes({ '/api/v1/sync': syncStatus({ repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1' }) });
    renderPanel(['backups.create']);
    expect(await screen.findByText(/need the backups.exportSecrets capability/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Generate identity' })).not.toBeInTheDocument();
  });
});
