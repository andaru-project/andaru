import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { apply, plain, pointers, session, syncStatus } from '../test/fixtures';
import { act, render, screen, waitForElementToBeRemoved, within } from '../test/render';
import { fakePolls } from '../test/timers';
import type { SyncStatus } from '../types';
import { setTimeZone } from '../timezone';
import { SyncPanel } from './SyncPanel';

const hostKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const fingerprint = 'SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU';
const allCaps = ['backups.create', 'backups.exportSecrets'];
// A switch to standby applies the standby configuration: it takes configuration.apply too.
const standbyCaps = [...allCaps, 'configuration.apply'];

const origURL = { createObjectURL: Object.getOwnPropertyDescriptor(URL, 'createObjectURL'), revokeObjectURL: Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL') };

afterEach(() => {
  for (const [name, orig] of Object.entries(origURL)) {
    if (orig) Object.defineProperty(URL, name, orig);
    else Reflect.deleteProperty(URL, name);
  }
  vi.restoreAllMocks();
  vi.useRealTimers();
  setTimeZone('local');
});

function renderPanel(caps = allCaps, onRestored = vi.fn()) {
  return render(<MemoryRouter><SyncPanel api={new ApiClient('csrf-tok')} session={session(caps)} onRestored={onRestored} onSessionLost={vi.fn()} /></MemoryRouter>);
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
    // Nothing was committed or pushed before sync is set up: no status to show.
    expect(await screen.findByLabelText(/^Repository URL/)).toBeInTheDocument();
    expect(screen.queryByText('Last commit')).not.toBeInTheDocument();
    await user.type(await screen.findByLabelText(/^Repository URL/), 'git@example.com:settings.git');
    await user.type(screen.getByLabelText(/^Node name/), 'gw1');
    await user.click(screen.getByRole('button', { name: 'Save and check connection' }));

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
    expect(screen.getByRole('button', { name: 'Copy: Signing key' })).toBeInTheDocument();
    expect(screen.getByText(/Keep a copy to verify commits during a restore/)).toBeInTheDocument();

    // Enabling waits for the identity file, and says so.
    const enable = screen.getByRole('button', { name: 'Enable settings sync' });
    expect(enable).toBeDisabled();
    expect(enable).toHaveAccessibleDescription(/Generate the identity\..*Download the identity file/);
    await user.click(screen.getByRole('button', { name: 'Generate identity' }));
    // A missing password shows on its field, which takes the focus, and nowhere else.
    expect(screen.getByLabelText(/^Account password/)).toHaveFocus();
    expect(screen.getByLabelText(/^Account password/)).toHaveAccessibleDescription(/Enter your current account password\./);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Generate identity' }));
    await user.type(await screen.findByLabelText(/^Identity file passphrase/), 'correct horse');
    // The password is asked for once for the whole setup.
    expect(screen.getByLabelText(/^Account password/)).toHaveValue('hunter22');
    // An empty confirmation is refused on its field, and typing in it clears the refusal.
    await user.click(screen.getByRole('button', { name: 'Download identity file' }));
    expect(screen.getByLabelText(/^Confirm identity file passphrase/)).toHaveFocus();
    expect(screen.getByLabelText(/^Confirm identity file passphrase/)).toHaveAccessibleDescription('Passphrases do not match.');
    await user.type(screen.getByLabelText(/^Confirm identity file passphrase/), 'wrong horse');
    await user.click(screen.getByRole('button', { name: 'Download identity file' }));
    expect(screen.getAllByText('Passphrases do not match.').length).toBeGreaterThan(0);
    expect(calls.some(([name]) => name === 'export')).toBe(false);
    await user.clear(screen.getByLabelText(/^Confirm identity file passphrase/));
    await user.type(screen.getByLabelText(/^Confirm identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Download identity file' }));
    expect(await screen.findByText(/The identity file was downloaded/)).toBeInTheDocument();
    expect(downloaded).toEqual(['andaru-sync-identity.age']);
    expect(calls).toContainEqual(['export', { password: 'hunter22', passphrase: 'correct horse' }]);
    expect(screen.getByLabelText(/^Account password/)).toHaveValue('hunter22');
    expect(screen.getByLabelText(/^Identity file passphrase/)).toHaveValue('');
    expect(screen.getByLabelText(/^Confirm identity file passphrase/)).toHaveValue('');
    expect(screen.getByRole('button', { name: 'Enable settings sync' })).not.toHaveAccessibleDescription();

    await user.click(screen.getByRole('button', { name: 'Enable settings sync' }));
    expect(await screen.findByRole('button', { name: 'Disable settings sync' })).toBeInTheDocument();
    expect(calls).toContainEqual(['enable', { password: 'hunter22' }]);
    expect(screen.queryByLabelText(/^Repository URL/)).not.toBeInTheDocument();
    // Enabled, the public keys are kept out of the way until asked for.
    const keys = screen.getByRole('button', { name: 'Public keys' });
    expect(keys).toHaveAttribute('aria-expanded', 'false');
    await user.click(keys);
    expect(keys).toHaveAttribute('aria-expanded', 'true');
    expect(within(document.getElementById('sync-keys')!).getByText('ssh-ed25519 DEPLOY')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Disable settings sync' }));
    expect(await screen.findByRole('button', { name: 'Save and check connection' })).toBeInTheDocument();
  });

  it('refuses a repository that already holds commits', async () => {
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint, identity: true, identityExported: true,
        deployKey: 'ssh-ed25519 DEPLOY', signingKey: 'ssh-ed25519 SIGNING',
        probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
      }),
    });
    renderPanel([...allCaps, 'backups.restore']);
    expect(await screen.findByRole('alert')).toHaveTextContent(/already holds commits.*restore this node from the repository/);
    expect(screen.queryByRole('button', { name: 'Enable settings sync' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Fetch' })).toBeInTheDocument();
  });

  it('restores the node from a repository that already holds commits', async () => {
    const user = userEvent.setup();
    const { polled } = fakePolls();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    const occupied = {
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
      deployKey: 'ssh-ed25519 DEPLOY', signingKey: 'ssh-ed25519 SIGNING',
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
    };
    let st: SyncStatus = syncStatus(occupied);
    let statusReads = 0;
    const calls: Array<[string, unknown]> = [];
    const preview = {
      state: 'restore-preview', manifest: { savedVersion: '412' }, expectedSavedVersion: '3', expectedIdentityRevision: 2,
      configurationChanges: { created: 4, updated: 1, deleted: 0 }, secretChanges: { created: 2, updated: 0, deleted: 0 },
      userChanges: { created: 1, updated: 0, deleted: 1 }, credentialChanges: { created: 1, updated: 0, deleted: 1 },
      unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
      // What the engine verified itself, which outbound's claim in status.fetch need not match.
      head, principal: 'admin:ops', date: '2026-11-30T08:00:00Z', fetch: 'f1',
    };
    fetchRoutes({
      '/api/v1/sync': () => {
        // The fetch's answer comes on the second read after asking: the panel polls while it is pending.
        if (st.fetch?.pending && ++statusReads > 1) {
          st = { ...st, fetch: { id: 'f1', pending: false, join: false, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z' } };
        }
        return jsonResponse(200, st);
      },
      'POST /api/v1/sync/restore/fetch': (init) => {
        calls.push(['fetch', JSON.parse(String(init?.body))]);
        st = { ...st, fetch: { id: 'f1', pending: true, join: false, at: '2026-12-03T10:00:30Z' } };
        return jsonResponse(202, { id: 'f1' });
      },
      'POST /api/v1/sync/restore/preview': (init) => {
        calls.push(['preview', JSON.parse(String(init?.body))]);
        return jsonResponse(200, preview);
      },
      'POST /api/v1/sync/restore': (init) => {
        calls.push(['restore', JSON.parse(String(init?.body))]);
        st = { ...st, enabled: true, head: '0123456789abcdef0123456789abcdef01234567', savedVersion: '3', fetch: undefined, identity: true, identityExported: true };
        return jsonResponse(200, { state: 'saved', savedVersion: '3', identityRevision: 3, unresolvedSecrets: [], replayed: false });
      },
    });
    const onRestored = vi.fn();
    renderPanel([...allCaps, 'backups.restore'], onRestored);
    await user.type(await screen.findByLabelText(/^Allowed signers/), 'node:gw1 ssh-ed25519 AAAAKEY lost node{enter}{enter}admin:ops ssh-ed25519 AAAAOPS');
    await user.click(screen.getByRole('button', { name: 'Fetch' }));
    expect(calls).toContainEqual(['fetch', { allowedSigners: ['node:gw1 ssh-ed25519 AAAAKEY lost node', 'admin:ops ssh-ed25519 AAAAOPS'], join: false }]);
    expect(await polled(2_000, () => screen.getByText(/Latest commit fedcba987654, signed by node:gw1/))).toBeInTheDocument();

    const identity = new File([new Uint8Array([0x61, 0x67, 0x65, 0xff])], 'andaru-sync-identity.age');
    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, identity);
    await user.type(screen.getByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    expect(await screen.findByRole('table', { name: 'Restore change summary' })).toHaveTextContent('4');
    expect(calls).toContainEqual(['preview', { identity: 'YWdl/w==', passphrase: 'correct horse', fetch: 'f1' }]);
    expect(screen.getByText(/This node checked commit fedcba987654: signed by admin:ops on .*2026/)).toBeInTheDocument();

    // An unsaved node name would restore the saved one: preview and restore wait until the draft matches again.
    const nodeName = screen.getByLabelText(/^Node name/);
    await user.type(nodeName, 'x');
    expect(screen.getByRole('button', { name: 'Restore and enable sync' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Preview restore' })).toBeDisabled();
    await user.type(nodeName, '{backspace}');
    await user.click(screen.getByRole('button', { name: 'Restore and enable sync' }));
    expect(screen.getByText('Enter your current account password.')).toBeInTheDocument();
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    // Restoring replaces the settings, secrets and users: it is confirmed first, and Cancel restores nothing.
    await user.click(screen.getByRole('button', { name: 'Restore and enable sync' }));
    let dialog = await screen.findByRole('dialog', { name: 'Restore from the repository?' });
    expect(dialog).toHaveTextContent(/replaces this node's settings, secrets and users with those of node gw1/);
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(calls.some(([kind]) => kind === 'restore')).toBe(false);
    await user.click(screen.getByRole('button', { name: 'Restore and enable sync' }));
    dialog = await screen.findByRole('dialog', { name: 'Restore from the repository?' });
    await user.click(within(dialog).getByRole('button', { name: 'Restore and enable sync' }));
    expect(await screen.findByText(/settings sync is enabled/)).toBeInTheDocument();
    expect(screen.getByText(/That saved version is not applied yet: download the images of any add-ons it enables/)).toHaveTextContent(/Someone who can apply and confirm the configuration does so on Review and apply/);
    expect(onRestored).toHaveBeenCalledTimes(1);
    const restore = calls.find(([kind]) => kind === 'restore')?.[1] as Record<string, unknown>;
    expect(restore).toMatchObject({ identity: 'YWdl/w==', passphrase: 'correct horse', password: 'hunter22', expectedSavedVersion: '3', expectedIdentityRevision: 2, expectedHead: head, fetch: 'f1' });
    expect(typeof restore.operationId).toBe('string');
    expect(await screen.findByRole('button', { name: 'Disable settings sync' })).toBeInTheDocument();
  });

  it('joins the node to a repository that already holds commits, mapping its management segment', async () => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    let st: SyncStatus = syncStatus({
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw2', hostKey, hostKeyFingerprint: fingerprint,
      deployKey: 'ssh-ed25519 DEPLOY', signingKey: 'ssh-ed25519 SIGNING',
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
      fetch: { id: 'f1', pending: false, join: true, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', subject: 'Save settings version 7', version: '7', at: '2026-12-03T10:01:00Z' },
    });
    const calls: Array<[string, Record<string, unknown>]> = [];
    const plan = {
      segments: [{ id: 'r1', name: 'lan' }, { id: 'r2', name: 'wan' }],
      mapping: [{ segment: 's9', name: 'mgmt', recovery: false, target: '' }, { segment: 's8', name: 'oob', recovery: true, target: '' }],
      kept: [],
    };
    const preview = {
      state: 'restore-preview', manifest: { savedVersion: '7' }, expectedSavedVersion: '2', expectedIdentityRevision: 1,
      configurationChanges: { created: 4, updated: 1, deleted: 0 }, secretChanges: { created: 2, updated: 0, deleted: 0 },
      userChanges: { created: 1, updated: 0, deleted: 1 }, credentialChanges: { created: 1, updated: 0, deleted: 1 },
      unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false,
      recoveryAdministrators: [{ id: 'u1', login: 'ops-admin' }], hardwareFindings: [],
      head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', historyCount: 0, history: [], fetch: 'f1',
      join: { ...plan, mapping: [{ ...plan.mapping[0], target: 'r1' }, { ...plan.mapping[1], target: 'r2' }] },
    };
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/restore/preview': (init) => {
        const b = JSON.parse(String(init?.body)) as Record<string, unknown>;
        calls.push(['preview', b]);
        if (!b.mapping || !(b.mapping as Record<string, string>).s9 || !(b.mapping as Record<string, string>).s8) {
          return jsonResponse(200, { state: 'join-mapping', head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', fetch: 'f1', join: plan });
        }
        return jsonResponse(200, preview);
      },
      'POST /api/v1/sync/restore': (init) => {
        calls.push(['restore', JSON.parse(String(init?.body)) as Record<string, unknown>]);
        st = { ...st, enabled: true, head: '0123456789abcdef0123456789abcdef01234567', fetch: undefined, identity: true, identityExported: true };
        return jsonResponse(200, { state: 'saved', savedVersion: '3', identityRevision: 2, unresolvedSecrets: [], replayed: false });
      },
    });
    const onRestored = vi.fn();
    renderPanel([...allCaps, 'backups.restore', 'configuration.read', 'configuration.apply', 'configuration.confirm'], onRestored);
    // A head fetched to join shows only once the join is picked.
    await user.click(await screen.findByRole('radio', { name: 'Join as a new node' }));
    expect(screen.getByText('Message: Save settings version 7')).toBeInTheDocument();
    expect(screen.getByText('It holds saved version 7.')).toBeInTheDocument();

    const identity = new File([new Uint8Array([0x61, 0x67, 0x65, 0xff])], 'andaru-sync-identity.age');
    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, identity);
    await user.type(screen.getByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Preview join' }));
    // The management segment is not in the repository: the join waits until it is mapped.
    const segment = await screen.findByLabelText(/^Segment mgmt/);
    expect(screen.getByRole('button', { name: 'Preview join' })).toBeDisabled();
    await user.selectOptions(segment, 'r1');
    // A segment another binding took is not offered again.
    const recovery = screen.getByLabelText(/^Segment oob/);
    expect(within(recovery).queryByRole('option', { name: 'lan' })).not.toBeInTheDocument();
    await user.selectOptions(recovery, 'r2');
    await user.click(screen.getByRole('button', { name: 'Preview join' }));
    expect(await screen.findByRole('table', { name: 'Restore change summary' })).toHaveTextContent('4');
    expect(calls.at(-1)).toEqual(['preview', { identity: 'YWdl/w==', passphrase: 'correct horse', fetch: 'f1', mapping: { s9: 'r1', s8: 'r2' } }]);

    // Only the repository's accounts sign in afterwards: joining waits for the administrator to say they can.
    expect(screen.getByText('ops-admin')).toBeInTheDocument();
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    const joinButton = screen.getByRole('button', { name: 'Join and enable sync' });
    expect(joinButton).toBeDisabled();
    await user.click(screen.getByRole('checkbox', { name: 'I can sign in as one of these administrators' }));
    await user.click(joinButton);
    const dialog = await screen.findByRole('dialog', { name: 'Join the repository?' });
    expect(dialog).toHaveTextContent(/keeps its own settings for the repository's segments, tunnels and add-ons as node gw2/);
    await user.click(within(dialog).getByRole('button', { name: 'Join and enable sync' }));
    expect(await screen.findByText(/This node now holds the repository's shared settings/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open Review and apply' })).toHaveAttribute('href', '/changes');
    expect(onRestored).toHaveBeenCalledTimes(1);
    const restore = calls.find(([kind]) => kind === 'restore')?.[1];
    expect(restore).toMatchObject({ identity: 'YWdl/w==', passphrase: 'correct horse', password: 'hunter22', expectedHead: head, fetch: 'f1', mapping: { s9: 'r1', s8: 'r2' } });
  });

  it('drops a fetch once its allowed signers are edited, until the repository is fetched with them', async () => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    const newer = '0123456789ab0123456789ab0123456789ab0123';
    const fetches: Array<Record<string, unknown>> = [];
    fetchRoutes({
      // An accepted fetch replaces f1 with f2, of the head the new signers verified.
      '/api/v1/sync': () => jsonResponse(200, syncStatus({
        repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw2', hostKey, hostKeyFingerprint: fingerprint,
        probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
        fetch: fetches.length < 2
          ? { id: 'f1', pending: false, join: true, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z' }
          : { id: 'f2', pending: false, join: true, head: newer, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:02:00Z' },
      })),
      'POST /api/v1/sync/restore/fetch': (init) => {
        fetches.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        // The first is refused, as a malformed line is: the engine keeps f1, verified with the signers before.
        return fetches.length === 1 ? jsonResponse(422, { error: { code: 'INVALID', message: 'Not an allowed signer.' } }) : jsonResponse(202, { id: 'f2' });
      },
    });
    renderPanel([...allCaps, 'backups.restore']);
    await user.click(await screen.findByRole('radio', { name: 'Join as a new node' }));
    expect(await screen.findByRole('button', { name: 'Preview join' })).toBeInTheDocument();
    // The engine verifies with the fetch's signers: an edit since leaves nothing to preview until it is fetched again.
    await user.type(screen.getByLabelText(/^Allowed signers/), 'admin:ops ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample');
    expect(screen.queryByRole('button', { name: 'Preview join' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Fetch' }));
    expect(await screen.findByText('Not an allowed signer.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Preview join' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Fetch' }));
    await vi.waitFor(() => expect(fetches).toHaveLength(2));
    expect(fetches[1]).toEqual({ allowedSigners: ['admin:ops ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample'], join: true });
    expect(await screen.findByText(/^Latest commit 0123456789ab,/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Preview join' })).toBeInTheDocument();
  });

  it('offers no preview of an older fetch while the status has yet to show the one just made', async () => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    let gets = 0;
    fetchRoutes({
      // Still f1: the status read before the engine's new fetch shows.
      '/api/v1/sync': () => {
        gets++;
        return jsonResponse(200, syncStatus({
          repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw2', hostKey, hostKeyFingerprint: fingerprint,
          probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
          fetch: { id: 'f1', pending: false, join: true, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z' },
        }));
      },
      'POST /api/v1/sync/restore/fetch': jsonResponse(202, { id: 'f2' }),
    });
    renderPanel([...allCaps, 'backups.restore']);
    await user.click(await screen.findByRole('radio', { name: 'Join as a new node' }));
    expect(await screen.findByRole('button', { name: 'Preview join' })).toBeInTheDocument();
    await user.type(screen.getByLabelText(/^Allowed signers/), 'admin:ops ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample');
    const before = gets;
    await user.click(screen.getByRole('button', { name: 'Fetch' }));
    // The reload after the fetch has answered, still with f1.
    await vi.waitFor(() => expect(gets).toBeGreaterThan(before));
    await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Fetch' })).toBeEnabled());
    expect(screen.queryByRole('button', { name: 'Preview join' })).not.toBeInTheDocument();
  });

  it('forgets a join mapping once the repository is fetched again', async () => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    const status = (fetchId: string) => jsonResponse(200, syncStatus({
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw2', hostKey, hostKeyFingerprint: fingerprint,
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
      fetch: { id: fetchId, pending: false, join: true, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z' },
    }));
    const plan = { segments: [{ id: 'r1', name: 'lan' }], mapping: [{ segment: 's9', name: 'mgmt', recovery: false, target: '' }], kept: [] };
    const bodies: Array<Record<string, unknown>> = [];
    let refetched: Promise<void> | null = null;
    let release: () => void = () => {};
    fetchRoutes({
      '/api/v1/sync': () => (refetched ? refetched.then(() => status('f2')) : status('f1')),
      'POST /api/v1/sync/restore/preview': (init) => {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        bodies.push(body);
        if (!(body.mapping as Record<string, string> | undefined)?.s9) {
          return jsonResponse(200, { state: 'join-mapping', head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', fetch: body.fetch, join: plan });
        }
        // Another session fetches the same head again: the status read after this preview waits for the test.
        refetched = new Promise<void>((resolve) => { release = resolve; });
        return jsonResponse(200, { state: 'join-mapping', head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', fetch: 'f1', join: plan });
      },
    });
    renderPanel([...allCaps, 'backups.restore']);
    await user.click(await screen.findByRole('radio', { name: 'Join as a new node' }));
    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File([new Uint8Array([1])], 'andaru-sync-identity.age'));
    await user.type(screen.getByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Preview join' }));
    await user.selectOptions(await screen.findByLabelText(/^Segment mgmt/), 'r1');
    await user.click(screen.getByRole('button', { name: 'Preview join' }));
    const segment = await screen.findByLabelText(/^Segment mgmt/);
    await vi.waitFor(() => expect(bodies).toHaveLength(2));
    release();
    // The plan was f1's: with it goes the mapping, which the next preview, of f2, does not send.
    await waitForElementToBeRemoved(segment);
    await user.click(screen.getByRole('button', { name: 'Preview join' }));
    await vi.waitFor(() => expect(bodies).toHaveLength(3));
    expect(bodies[2]).toMatchObject({ fetch: 'f2', mapping: {} });
    expect(await screen.findByLabelText(/^Segment mgmt/)).toHaveValue('');
  });

  it('needs the restore and secret export permissions to restore from the repository', async () => {
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
        probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
      }),
    });
    const { unmount } = renderPanel(allCaps);
    expect(await screen.findByText('Restoring from the repository needs permission to restore backups.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Fetch' })).not.toBeInTheDocument();
    unmount();

    // Lacking both, it names both once: the identity's own note does not repeat the secret export.
    renderPanel(['backups.create']);
    expect(await screen.findByText(/needs permission to restore backups and permission to export secrets\.$/)).toBeInTheDocument();
    expect(screen.queryByText(/Generating the sync identity/)).not.toBeInTheDocument();
  });

  it('shows the last commit, the last push and their keyed errors', async () => {
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        enabled: true, repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
        deployKey: 'ssh-ed25519 DEPLOY', signingKey: 'ssh-ed25519 SIGNING',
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
    // Enabled, the pinned host key stays on show and the public keys are a click away.
    expect(screen.getByText(fingerprint)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Public keys' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('keeps the pinned host key on show while enabled, whatever a probe offered', async () => {
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        enabled: true, repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
        probe: { id: '2', pending: false, hostKey: 'ssh-ed25519 OTHER', fingerprint: 'SHA256:other', at: '2026-12-03T10:00:00Z' },
      }),
    });
    renderPanel();
    expect(await screen.findByText(fingerprint)).toBeInTheDocument();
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
    expect(await screen.findByText('Generating the sync identity and enabling settings sync need permission to export secrets.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Generate identity' })).not.toBeInTheDocument();
  });

  const otherKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOtherOth';
  const otherFingerprint = 'SHA256:OtherOtherOtherOtherOtherOtherOtherOtherOth';
  const pinned = (fields: Partial<SyncStatus> = {}) => syncStatus({
    repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint, identity: true, identityExported: true,
    deployKey: 'ssh-ed25519 DEPLOY', signingKey: 'ssh-ed25519 SIGNING', ...fields,
  });

  it('warns when the server offers a host key other than the pinned one', async () => {
    fetchRoutes({ '/api/v1/sync': pinned({ probe: { id: '1', pending: false, hostKey: otherKey, fingerprint: otherFingerprint, at: '2026-12-03T10:00:00Z' } }) });
    renderPanel();
    expect(await screen.findByText(/host key changed/)).toBeInTheDocument();
    expect(screen.getByText(fingerprint)).toBeInTheDocument();
    expect(screen.getByText(otherFingerprint)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Replace the pinned host key' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Confirm host key' })).not.toBeInTheDocument();
    expect(screen.queryByText(/Compare its fingerprint/)).not.toBeInTheDocument();
  });

  it('keeps enabling off while the host key the server offers is not the pinned one, history or none', async () => {
    fetchRoutes({ '/api/v1/sync': pinned({ head: '0123456789abcdef0123456789abcdef01234567',
      probe: { id: '1', pending: false, hostKey: otherKey, fingerprint: otherFingerprint, at: '2026-12-03T10:00:00Z' } }) });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Enable settings sync' })).toBeDisabled();
    expect(screen.getByText('Replace the pinned host key, once you have checked the new one.')).toBeInTheDocument();
  });

  it('keeps enabling off while a connection check runs, history or none', async () => {
    fetchRoutes({ '/api/v1/sync': pinned({ head: '0123456789abcdef0123456789abcdef01234567', probe: { id: '2', pending: true, at: '2026-12-03T10:00:00Z' } }) });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Enable settings sync' })).toBeDisabled();
  });

  it('keeps enabling off until a probe after the pin finds the repository empty', async () => {
    fetchRoutes({ '/api/v1/sync': pinned({ probe: { id: '1', pending: false, error: { message: 'x', key: 'outbound.sync.probeFailed', params: { detail: 'refused' } }, at: '2026-12-03T10:00:00Z' } }) });
    const { unmount } = renderPanel();
    expect(await screen.findByRole('button', { name: 'Enable settings sync' })).toBeDisabled();
    unmount();
    fetchRoutes({ '/api/v1/sync': pinned() });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Enable settings sync' })).toBeDisabled();
  });

  it('leaves Check connection usable while a probe is pending, and keeps polling one however old', async () => {
    const answered = () => act(async () => { await new Promise((resolve) => setTimeout(resolve)); });
    const { polled } = fakePolls(['Date'], new Date('2026-12-03T10:00:00Z'));
    let st = pinned({ probe: { id: '1', pending: true, at: '2026-12-03T10:00:00Z' } });
    const fetchMock = fetchRoutes({ '/api/v1/sync': () => jsonResponse(200, st) });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Check connection' })).toBeEnabled();
    await polled(2_000, () => expect(fetchMock).toHaveBeenCalledTimes(2));
    await answered();

    st = pinned({ probe: { id: '1', pending: true, at: '2026-12-03T09:58:00Z' } });
    act(() => { vi.advanceTimersByTime(2_000); });
    await answered();
    expect(fetchMock).toHaveBeenCalledTimes(3);
    act(() => { vi.advanceTimersByTime(2_000); });
    await answered();
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(screen.getByRole('button', { name: 'Check connection' })).toBeEnabled();
  });

  it('shows an error whose action a reload took off the page at the top', async () => {
    const user = userEvent.setup();
    let st = pinned({ enabled: true });
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/disable': () => {
        // Someone else disabled it meanwhile.
        st = pinned();
        return jsonResponse(409, { error: { code: 'CONFLICT', message: 'Sync is not enabled.' } });
      },
    });
    renderPanel();
    await user.click(await screen.findByRole('button', { name: 'Disable settings sync' }));
    expect(await screen.findByRole('button', { name: 'Save and check connection' })).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Sync is not enabled.');
  });

  it('clears the password when generating the identity fails', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/sync': pinned({ identity: false, identityExported: false }),
      'POST /api/v1/sync/identity': jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Wrong password.' } }),
    });
    renderPanel();
    await user.type(await screen.findByLabelText(/^Account password/), 'wrong');
    await user.click(screen.getByRole('button', { name: 'Generate identity' }));
    expect(await screen.findByText('Wrong password.')).toBeInTheDocument();
    // The engine's refusal shows beside the identity's actions, after them, and takes the focus.
    const alert = screen.getByRole('alert');
    expect(alert).toHaveFocus();
    expect(screen.getByRole('button', { name: 'Enable settings sync' }).compareDocumentPosition(alert) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByLabelText(/^Account password/)).toHaveValue('');
  });

  it('drops a preview once the repository is fetched again, by another session too, from the same head', async () => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    const status = (fetchId: string) => jsonResponse(200, syncStatus({
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
      fetch: { id: fetchId, pending: false, join: false, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z' },
    }));
    let refetched: Promise<void> | null = null;
    let release: () => void = () => {};
    fetchRoutes({
      '/api/v1/sync': () => (refetched ? refetched.then(() => status('f2')) : status('f1')),
      'POST /api/v1/sync/restore/preview': () => {
        // Another session fetches the same head again: the status read after the preview waits for the test.
        refetched = new Promise<void>((resolve) => { release = resolve; });
        return jsonResponse(200, {
          state: 'restore-preview', manifest: { savedVersion: '412' }, expectedSavedVersion: '3', expectedIdentityRevision: 2,
          configurationChanges: { created: 0, updated: 0, deleted: 0 }, secretChanges: { created: 0, updated: 0, deleted: 0 },
          userChanges: { created: 0, updated: 0, deleted: 0 }, credentialChanges: { created: 0, updated: 0, deleted: 0 },
          unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
          head, principal: 'admin:ops', date: '2026-11-30T08:00:00Z', historyCount: 0, history: [], fetch: 'f1',
        });
      },
    });
    renderPanel([...allCaps, 'backups.restore']);
    await screen.findByRole('button', { name: 'Preview restore' });
    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File([new Uint8Array([1])], 'andaru-sync-identity.age'));
    await user.type(screen.getByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    const table = await screen.findByRole('table', { name: 'Restore change summary' });
    // The fetch the preview was read from is gone, from the same head: nothing can be confirmed.
    release();
    await waitForElementToBeRemoved(table);
    expect(screen.queryByRole('button', { name: 'Restore and enable sync' })).not.toBeInTheDocument();
  });

  it('keeps the restore confirmation locked while the restore runs, and shows why it failed', async () => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    let answer: (response: Response) => void = () => {};
    fetchRoutes({
      '/api/v1/sync': syncStatus({
        // An earlier restore stopped after saving: a refusal of another kind leaves its alert on show.
        unfinished: { message: 'x', key: 'api.sync.restoreUnfinished', params: {} },
        repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
        probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
        fetch: { id: 'f1', pending: false, join: false, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z' },
      }),
      'POST /api/v1/sync/restore/preview': {
        state: 'restore-preview', manifest: { savedVersion: '412' }, expectedSavedVersion: '3', expectedIdentityRevision: 2,
        configurationChanges: { created: 0, updated: 0, deleted: 0 }, secretChanges: { created: 0, updated: 0, deleted: 0 },
        userChanges: { created: 0, updated: 0, deleted: 0 }, credentialChanges: { created: 0, updated: 0, deleted: 0 },
        unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
        head, principal: 'admin:ops', date: '2026-11-30T08:00:00Z', historyCount: 0, history: [], fetch: 'f1',
      },
      'POST /api/v1/sync/restore': () => new Promise<Response>((resolve) => { answer = resolve; }),
    });
    renderPanel([...allCaps, 'backups.restore']);
    await screen.findByRole('button', { name: 'Preview restore' });
    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File([new Uint8Array([0x61])], 'id.age'));
    await user.type(screen.getByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    await user.type(await screen.findByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Restore and enable sync' }));
    const dialog = await screen.findByRole('dialog', { name: 'Restore from the repository?' });
    await user.click(within(dialog).getByRole('button', { name: 'Restore and enable sync' }));
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
    await user.keyboard('{Escape}');
    expect(screen.getByRole('dialog', { name: 'Restore from the repository?' })).toBeInTheDocument();
    await act(async () => { answer(jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Wrong password.' } })); });
    expect(await screen.findByText('Wrong password.')).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    // The closed dialog does not take the focus back from the error.
    await vi.waitFor(() => expect(screen.getByText('Wrong password.').closest('[role="alert"]')).toHaveFocus());
    expect(screen.getByText('The restore or join from the repository is not finished')).toBeInTheDocument();
  });

  it.each([
    { who: 'an account that can apply and confirm', caps: ['configuration.read', 'configuration.apply', 'configuration.confirm'], text: /switch it to active, then apply and confirm that saved version\.$/ },
    { who: 'an account that cannot confirm', caps: ['configuration.read', 'configuration.apply'], text: /switch it to active; then someone who can apply and confirm the configuration applies and confirms/ },
  ])('tells a standby, which accepts no apply, to take over before it applies the restored version: $who', async ({ caps, text }) => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    const occupied = {
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint, role: 'standby' as const,
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
    };
    let st: SyncStatus = syncStatus({ ...occupied, fetch: { id: 'f1', pending: false, join: false, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z' } });
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/restore/preview': {
        state: 'restore-preview', manifest: { savedVersion: '412' }, expectedSavedVersion: '3', expectedIdentityRevision: 2,
        configurationChanges: { created: 0, updated: 0, deleted: 0 }, secretChanges: { created: 0, updated: 0, deleted: 0 },
        userChanges: { created: 0, updated: 0, deleted: 0 }, credentialChanges: { created: 0, updated: 0, deleted: 0 },
        unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
        head, principal: 'admin:ops', date: '2026-11-30T08:00:00Z', historyCount: 0, history: [], fetch: 'f1',
      },
      'POST /api/v1/sync/restore': () => {
        st = { ...syncStatus(occupied), enabled: true, head: '0123456789abcdef0123456789abcdef01234567', identity: true, identityExported: true };
        return jsonResponse(200, { state: 'saved', savedVersion: '3', identityRevision: 3, unresolvedSecrets: [], replayed: false });
      },
    });
    renderPanel([...allCaps, 'backups.restore', ...caps]);
    await screen.findByRole('button', { name: 'Preview restore' });
    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File([new Uint8Array([0x61])], 'id.age'));
    await user.type(screen.getByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    await user.type(await screen.findByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Restore and enable sync' }));
    const dialog = await screen.findByRole('dialog', { name: 'Restore from the repository?' });
    await user.click(within(dialog).getByRole('button', { name: 'Restore and enable sync' }));
    expect(await screen.findByText(/This node is a standby, which accepts no apply: to take over, switch it to active/)).toHaveTextContent(text);
    expect(screen.queryByText(/That saved version is not applied yet/)).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Open Review and apply' })).not.toBeInTheDocument();
  });

  it('refreshes the app when a restore stopped after saving, and says how to finish it until it is', async () => {
    const user = userEvent.setup();
    const head = 'fedcba9876543210fedcba9876543210fedcba98';
    const occupied = {
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
    };
    const finish = { message: 'English fallback', key: 'api.sync.restoreUnfinished', params: {} };
    let st: SyncStatus = syncStatus({ ...occupied, fetch: { id: 'f1', pending: false, join: false, head, principal: 'node:gw1', date: '2026-12-01T09:00:00Z', at: '2026-12-03T10:01:00Z',
      allowedSigners: [{ principal: 'admin:ops', key: 'ssh-ed25519 AAAAOPS', fingerprint: 'SHA256:ops' }] } });
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/restore/preview': {
        state: 'restore-preview', manifest: { savedVersion: '412' }, expectedSavedVersion: '3', expectedIdentityRevision: 2,
        configurationChanges: { created: 0, updated: 0, deleted: 0 }, secretChanges: { created: 0, updated: 0, deleted: 0 },
        userChanges: { created: 0, updated: 0, deleted: 0 }, credentialChanges: { created: 0, updated: 0, deleted: 0 },
        unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
        head, principal: 'admin:ops', date: '2026-11-30T08:00:00Z', historyCount: 0, history: [], fetch: 'f1',
      },
      'POST /api/v1/sync/restore': () => {
        st = { ...syncStatus(occupied), unfinished: finish };
        return jsonResponse(503, { error: { code: 'SYNC_UNAVAILABLE', ...finish } });
      },
    });
    const onRestored = vi.fn();
    renderPanel([...allCaps, 'backups.restore'], onRestored);
    // The fetch shown says which signers the restore keeps, whoever fetched.
    expect(await screen.findByText('admin:ops SHA256:ops')).toBeInTheDocument();
    await user.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File([new Uint8Array([0x61])], 'id.age'));
    await user.type(screen.getByLabelText(/^Identity file passphrase/), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Preview restore' }));
    await user.type(await screen.findByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Restore and enable sync' }));
    const dialog = await screen.findByRole('dialog', { name: 'Restore from the repository?' });
    await user.click(within(dialog).getByRole('button', { name: 'Restore and enable sync' }));
    const text = /restored from the repository, but settings sync could not be enabled\. Fetch the repository again/;
    expect(await screen.findByText(text)).toBeInTheDocument();
    // The settings and users changed: the app reads them again.
    expect(onRestored).toHaveBeenCalledTimes(1);
    // Said once, beside the restore; the status says it again for whoever comes next.
    expect(screen.getAllByText(text)).toHaveLength(1);
    expect(screen.queryByText('The restore or join from the repository is not finished')).not.toBeInTheDocument();
  });

  it('says a restore is not finished from the status', async () => {
    fetchRoutes({ '/api/v1/sync': syncStatus({ unfinished: { message: 'x', key: 'api.sync.restoreEnable', params: {} } }) });
    renderPanel();
    const alert = (await screen.findByText('The restore or join from the repository is not finished')).closest('[role="alert"]');
    expect(alert).toHaveTextContent(/To finish, enable settings sync signed in to an account that can create backups and export secrets/);
  });

  it('shows a fetch\'s failure only under the mode it was made for', async () => {
    const user = userEvent.setup();
    fetchRoutes({ '/api/v1/sync': syncStatus({
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
      fetch: { id: 'f1', pending: false, join: true, error: plain('the remote hung up'), at: '2026-12-03T10:01:00Z' },
    }) });
    renderPanel([...allCaps, 'backups.restore']);
    await screen.findByRole('radio', { name: 'Join as a new node' });
    expect(screen.queryByText('the remote hung up')).not.toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: 'Join as a new node' }));
    expect(screen.getByText('the remote hung up')).toBeInTheDocument();
  });

  it('asks for allowed signers on their field', async () => {
    const user = userEvent.setup();
    const fetchMock = fetchRoutes({ '/api/v1/sync': syncStatus({
      repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1', hostKey, hostKeyFingerprint: fingerprint,
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: false, at: '2026-12-03T10:00:00Z' },
    }) });
    renderPanel([...allCaps, 'backups.restore']);
    await user.click(await screen.findByRole('button', { name: 'Fetch' }));
    const signers = screen.getByLabelText(/^Allowed signers/);
    expect(signers).toHaveFocus();
    expect(signers).toHaveAccessibleDescription(/Enter at least one allowed signer\./);
    expect(screen.queryByText('Settings sync failed')).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
  });

  it('polls the status while sync is enabled', async () => {
    const { polled } = fakePolls();
    const fetchMock = fetchRoutes({ '/api/v1/sync': pinned({ enabled: true }) });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Disable settings sync' })).toBeInTheDocument();
    await polled(15_000, () => expect(fetchMock).toHaveBeenCalledTimes(2));
  });

  it('clears the password when enabling fails', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/sync': pinned({ probe: { id: '1', pending: false, hostKey, fingerprint, empty: true, at: '2026-12-03T10:00:00Z' } }),
      'POST /api/v1/sync/enable': jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Wrong password.' } }),
    });
    renderPanel();
    await user.type(await screen.findByLabelText(/^Account password/), 'wrong');
    await user.click(screen.getByRole('button', { name: 'Enable settings sync' }));
    expect(await screen.findByText('Wrong password.')).toBeInTheDocument();
    expect(screen.getByLabelText(/^Account password/)).toHaveValue('');
  });

  it('enables only the saved repository', async () => {
    const user = userEvent.setup();
    fetchRoutes({ '/api/v1/sync': pinned({ identity: true, identityExported: true,
      probe: { id: '1', pending: false, hostKey, fingerprint, empty: true, at: '2026-12-03T10:00:00Z' } }) });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Enable settings sync' })).toBeEnabled();
    await user.type(screen.getByLabelText(/^Repository URL/), 'x');
    expect(screen.getByRole('button', { name: 'Enable settings sync' })).toBeDisabled();
  });

  it('confirms a host key only for the saved repository', async () => {
    const user = userEvent.setup();
    fetchRoutes({ '/api/v1/sync': syncStatus({ repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw1',
      probe: { id: '1', pending: false, hostKey, fingerprint, at: '2026-12-03T10:00:00Z' } }) });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Confirm host key' })).toBeEnabled();
    await user.type(screen.getByLabelText(/^Repository URL/), 'x');
    expect(screen.getByRole('button', { name: 'Confirm host key' })).toBeDisabled();
  });

  it('switches the node to standby with the password, with sync disabled', async () => {
    const user = userEvent.setup();
    let st: SyncStatus = syncStatus();
    const calls: Array<Record<string, string>> = [];
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'PUT /api/v1/sync/role': (init) => {
        const b = body(init);
        calls.push(b);
        if (b.password !== 'hunter22') return jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Wrong password.' } });
        st = { ...st, role: b.role as SyncStatus['role'] };
        return jsonResponse(200, st);
      },
    });
    renderPanel(standbyCaps);
    expect(await screen.findByRole('radio', { name: 'Active' })).toBeChecked();
    expect(screen.queryByRole('button', { name: 'Switch to standby' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: 'Standby' }));
    // A missing password is refused on its field, without asking the engine.
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(screen.getByLabelText(/^Confirm with your account password/)).toHaveFocus();
    expect(calls).toEqual([]);
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'wrong');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(await screen.findByText('Wrong password.')).toBeInTheDocument();
    expect(screen.getByLabelText(/^Confirm with your account password/)).toHaveValue('');
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(await screen.findByRole('radio', { name: 'Standby' })).toBeChecked();
    expect(screen.queryByRole('button', { name: /^Switch to/ })).not.toBeInTheDocument();
    expect(calls).toEqual([{ role: 'standby', password: 'wrong' }, { role: 'standby', password: 'hunter22' }]);
  });
  it('says switching to standby applies the standby configuration, and leads to confirming the apply it answers', async () => {
    const user = userEvent.setup();
    let st: SyncStatus = syncStatus();
    const calls: Array<Record<string, string>> = [];
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      // A poll finds it still awaiting, however late the test runs.
      '/api/v1/applies': () => jsonResponse(200, { pointers: { ...pointers, pending: '7' }, unapplied: true, items: [] }),
      'PUT /api/v1/sync/role': (init) => {
        calls.push(body(init));
        st = { ...st, role: 'standby' };
        return jsonResponse(200, { ...st, apply: apply({ id: '7', state: 'awaiting_confirmation', deadline: '2026-12-08T10:02:00Z' }) });
      },
    });
    setTimeZone('UTC');
    renderPanel([...standbyCaps, 'configuration.read', 'configuration.confirm']);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    const explained = screen.getByText('Switching to standby applies the standby configuration').closest('[role="status"]');
    expect(explained).toHaveTextContent(/Management access then answers on the standby address only/);
    expect(explained).toHaveTextContent(/Confirm the apply before its deadline, or it rolls back to the previous configuration, and to the previous role unless that configuration is a standby one/);
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    const awaiting = (await screen.findByText('Confirm the standby configuration')).closest('[role="status"]') as HTMLElement;
    expect(awaiting).toHaveTextContent(/^Confirm the standby configurationApply 7 runs the standby configuration\. Confirm it by 10:02(:00)?, or it rolls back/);
    expect(within(awaiting).getByRole('link', { name: 'Review and confirm the apply' })).toHaveAttribute('href', '/changes');
    expect(calls).toEqual([{ role: 'standby', password: 'hunter22' }]);
    expect(screen.queryByText('Switching to standby applies the standby configuration')).not.toBeInTheDocument();
  });

  it('asks for someone who may confirm the standby configuration when the account cannot', async () => {
    const user = userEvent.setup();
    let st: SyncStatus = syncStatus();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      // A poll finds it still awaiting, however late the test runs.
      '/api/v1/applies': () => jsonResponse(200, { pointers: { ...pointers, pending: '7' }, unapplied: true, items: [] }),
      'PUT /api/v1/sync/role': () => {
        st = { ...st, role: 'standby' };
        return jsonResponse(200, { ...st, apply: apply({ id: '7', state: 'awaiting_confirmation', deadline: '2026-12-08T10:02:00Z' }) });
      },
    });
    // configuration.read without configuration.confirm: Review and apply shows no Confirm.
    renderPanel([...standbyCaps, 'configuration.read']);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    const awaiting = (await screen.findByText('Confirm the standby configuration')).closest('[role="status"]') as HTMLElement;
    expect(within(awaiting).queryByRole('link')).not.toBeInTheDocument();
    expect(awaiting).toHaveTextContent(/Ask someone who can confirm applies .* run this as root at the console:/);
    expect(within(awaiting).getByText('andaru ctl applies confirm 7').tagName).toBe('CODE');
  });

  it.each(['failed', 'rolled_back'] as const)('says why the standby configuration did not apply (%s)', async (state) => {
    const user = userEvent.setup();
    const st: SyncStatus = syncStatus();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      // A standby configuration that was not activated puts the role back.
      'PUT /api/v1/sync/role': () => jsonResponse(200, { ...st, apply: apply({ id: '7', state, reason: plain('nftables refused the rules') }) }),
    });
    renderPanel(standbyCaps);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    const failed = (await screen.findByText('The standby configuration was not applied')).closest('[role="alert"]');
    expect(failed).toHaveTextContent('nftables refused the rules');
    expect(screen.queryByText('Confirm the standby configuration')).not.toBeInTheDocument();
    expect(screen.getByRole('radio', { name: 'Active' })).toBeChecked();
  });

  it('applies the standby configuration again on a standby, and drops the notice once the apply no longer awaits confirmation', async () => {
    const { polled } = fakePolls();
    const user = userEvent.setup();
    const st: SyncStatus = syncStatus({ role: 'standby' });
    const calls: Array<Record<string, string>> = [];
    let pending: string | null = '8';
    let checks = 0;
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      '/api/v1/applies': () => { checks++; return jsonResponse(200, { pointers: { ...pointers, pending }, unapplied: true, items: [] }); },
      'PUT /api/v1/sync/role': (init) => {
        calls.push(body(init));
        return jsonResponse(200, { ...st, apply: apply({ id: '8', state: 'awaiting_confirmation', deadline: '2026-12-08T10:02:00Z' }) });
      },
    });
    renderPanel(standbyCaps);
    await user.click(await screen.findByRole('button', { name: 'Apply the standby configuration again' }));
    expect(screen.getByText('Switching to standby applies the standby configuration')).toBeInTheDocument();
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Apply the standby configuration again' }));
    expect(await screen.findByText('Confirm the standby configuration')).toBeInTheDocument();
    expect(calls).toEqual([{ role: 'standby', password: 'hunter22' }]);
    // Still awaiting at the next check, once the poll has read it: the notice stays.
    const listed = vi.spyOn(ApiClient.prototype, 'listApplies');
    await polled(5_000, () => expect(checks).toBe(1));
    await act(async () => { await listed.mock.results[0]?.value; });
    expect(screen.getByText('Confirm the standby configuration')).toBeInTheDocument();
    // Confirmed elsewhere, or rolled back at its deadline: it goes.
    pending = null;
    await polled(5_000, () => expect(screen.queryByText('Confirm the standby configuration')).not.toBeInTheDocument());
  });

  it('shows the role active again once the standby configuration rolled back at its deadline, with sync disabled', async () => {
    const { polled } = fakePolls();
    const user = userEvent.setup();
    let st: SyncStatus = syncStatus();
    let pending: string | null = '7';
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      '/api/v1/applies': () => jsonResponse(200, { pointers: { ...pointers, pending }, unapplied: true, items: [] }),
      'PUT /api/v1/sync/role': () => {
        st = { ...st, role: 'standby' };
        return jsonResponse(200, { ...st, apply: apply({ id: '7', state: 'awaiting_confirmation', deadline: '2026-12-08T10:02:00Z' }) });
      },
    });
    renderPanel(standbyCaps);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(await screen.findByText('Confirm the standby configuration')).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: 'Standby' })).toBeChecked();
    // Rolled back at its deadline: the engine made the node active again, and the role may change again.
    st = { ...st, role: 'active' };
    pending = null;
    await polled(5_000, () => expect(screen.getByRole('radio', { name: 'Active' })).toBeChecked());
    expect(screen.getByRole('radio', { name: 'Standby' })).toBeEnabled();
    expect(screen.queryByRole('button', { name: 'Apply the standby configuration again' })).not.toBeInTheDocument();
  });

  it('offers no switch of the role while the standby configuration awaits confirmation', async () => {
    const user = userEvent.setup();
    let st: SyncStatus = syncStatus();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      '/api/v1/applies': () => jsonResponse(200, { pointers: { ...pointers, pending: '7' }, unapplied: true, items: [] }),
      'PUT /api/v1/sync/role': () => {
        st = { ...st, role: 'standby' };
        return jsonResponse(200, { ...st, apply: apply({ id: '7', state: 'awaiting_confirmation', deadline: '2026-12-08T10:02:00Z' }) });
      },
    });
    renderPanel(standbyCaps);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(await screen.findByText('Confirm the standby configuration')).toBeInTheDocument();
    // The engine refuses either switch until the apply is confirmed or rolled back.
    expect(screen.getByRole('radio', { name: 'Active' })).toBeDisabled();
    expect(screen.getByRole('radio', { name: 'Standby' })).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Apply the standby configuration again' })).not.toBeInTheDocument();
  });

  it('keeps a later apply when an overlapping poll for an earlier one answers late', async () => {
    const { polled } = fakePolls();
    const user = userEvent.setup();
    const st: SyncStatus = syncStatus({ role: 'standby' });
    let id = 6;
    const held: Array<(pending: string | null) => void> = [];
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      '/api/v1/applies': () => new Promise<Response>((resolve) => {
        held.push((pending) => resolve(jsonResponse(200, { pointers: { ...pointers, pending }, unapplied: true, items: [] })));
      }),
      'PUT /api/v1/sync/role': () => {
        id++;
        return jsonResponse(200, { ...st, apply: apply({ id: String(id), state: 'awaiting_confirmation', deadline: '2026-12-08T10:02:00Z' }) });
      },
    });
    const listed = vi.spyOn(ApiClient.prototype, 'listApplies');
    renderPanel(standbyCaps);
    const again = async () => {
      await user.click(await screen.findByRole('button', { name: 'Apply the standby configuration again' }));
      await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
      await user.click(screen.getByRole('button', { name: 'Apply the standby configuration again' }));
    };
    await again();
    expect(await screen.findByText(/Apply 7 runs the standby configuration/)).toBeInTheDocument();
    // Two polls for apply 7 in flight; the second finds it done, and apply 8 follows before the first answers.
    await polled(5_000, () => expect(held).toHaveLength(1));
    await polled(5_000, () => expect(held).toHaveLength(2));
    held[1](null);
    await vi.waitFor(() => expect(screen.queryByText(/Apply 7 runs the standby configuration/)).not.toBeInTheDocument());
    await again();
    expect(await screen.findByText(/Apply 8 runs the standby configuration/)).toBeInTheDocument();
    await act(async () => { held[0]('8'); await listed.mock.results[0]?.value; });
    expect(screen.getByText(/Apply 8 runs the standby configuration/)).toBeInTheDocument();
  });

  it.each([
    ['the same as', '2026-12-08T10:00:00Z'], ['an hour ahead of', '2026-12-08T11:00:00Z'], ['an hour behind', '2026-12-08T09:00:00Z'],
  ])("follows the role through the status until the margin of the rollback timer has passed, when the applies cannot be read, with the browser's clock %s the firewall's", async (_, browser) => {
    const { polled } = fakePolls(['Date', 'performance'], new Date(browser));
    const user = userEvent.setup();
    let st: SyncStatus = syncStatus();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      // An account without configuration.read.
      '/api/v1/applies': () => jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Forbidden.' } }),
      'PUT /api/v1/sync/role': () => {
        st = { ...st, role: 'standby' };
        return jsonResponse(200, { ...st, apply: apply({ id: '7', state: 'awaiting_confirmation', deadline: '2026-12-08T10:00:05Z', remainingSeconds: 5 }) });
      },
    });
    renderPanel(standbyCaps);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(await screen.findByText('Confirm the standby configuration')).toBeInTheDocument();
    const listed = vi.spyOn(ApiClient.prototype, 'listApplies');
    const refused = (poll: number) => act(async () => { await expect(listed.mock.results[poll - 1]?.value).rejects.toThrow(); });
    await polled(5_000, () => expect(listed).toHaveBeenCalledTimes(1));
    await refused(1);
    expect(screen.getByRole('radio', { name: 'Standby' })).toBeChecked();
    // The window ends before the rollback timer fires: the status is followed until the timer's margin has passed, 70
    // seconds after the answer. Then the notice goes, whatever the role.
    for (let poll = 2; poll <= 14; poll++) {
      expect(screen.getByText('Confirm the standby configuration')).toBeInTheDocument();
      act(() => { vi.advanceTimersByTime(5_000); });
      await refused(poll);
    }
    expect(screen.queryByText('Confirm the standby configuration')).not.toBeInTheDocument();
  });

  it('drops the standby notice once the status reads the role active again, when the applies cannot be read', async () => {
    const { polled } = fakePolls(['Date'], new Date('2026-12-08T10:00:00Z'));
    const user = userEvent.setup();
    let st: SyncStatus = syncStatus();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      '/api/v1/applies': () => jsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Forbidden.' } }),
      'PUT /api/v1/sync/role': () => {
        st = { ...st, role: 'standby' };
        return jsonResponse(200, { ...st, apply: apply({ id: '7', state: 'awaiting_confirmation', deadline: '2026-12-08T10:02:00Z' }) });
      },
    });
    renderPanel(standbyCaps);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(await screen.findByText('Confirm the standby configuration')).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.getByRole('radio', { name: 'Standby' })).toBeChecked());
    // Rolled back before its deadline: the engine made the node active again.
    st = { ...st, role: 'active' };
    await polled(5_000, () => expect(screen.queryByText('Confirm the standby configuration')).not.toBeInTheDocument());
    expect(screen.getByRole('radio', { name: 'Standby' })).toBeEnabled();
  });

  it('offers the restore again, not a new history, for a restore stopped before its commit, with no probe since', async () => {
    fetchRoutes({ '/api/v1/sync': pinned({ identity: true, identityExported: true, unfinished: { message: 'x', key: 'api.sync.restoreUnfinished', params: {} } }) });
    renderPanel([...allCaps, 'backups.restore']);
    expect(await screen.findByRole('button', { name: 'Fetch' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Enable settings sync' })).not.toBeInTheDocument();
    expect(screen.queryByText('The repository is not empty')).not.toBeInTheDocument();
  });

  it('enables a node with a history of its own without a probe, as after a restore stopped once its commit existed', async () => {
    fetchRoutes({ '/api/v1/sync': pinned({ identity: true, identityExported: true, head: '0123456789abcdef0123456789abcdef01234567',
      unfinished: { message: 'x', key: 'api.sync.restoreEnable', params: {} } }) });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Enable settings sync' })).toBeEnabled();
    expect(screen.queryByText(/Check the connection/)).not.toBeInTheDocument();
  });

  it('offers the switch to standby and its apply again only with configuration.apply', async () => {
    fetchRoutes({ '/api/v1/sync': syncStatus({ role: 'standby' }) });
    renderPanel();
    expect(await screen.findByRole('radio', { name: 'Standby' })).toBeChecked();
    expect(screen.getByRole('radio', { name: 'Standby' })).toBeDisabled();
    expect(screen.getByRole('radio', { name: 'Active' })).toBeEnabled();
    expect(screen.queryByRole('button', { name: 'Apply the standby configuration again' })).not.toBeInTheDocument();
  });

  it('points to the management settings when the standby address and gateway are missing', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, syncStatus()),
      'PUT /api/v1/sync/role': () => jsonResponse(409, { error: { code: 'STANDBY_MISSING', message: 'English fallback', key: 'api.sync.standbyMissing' } }),
    });
    renderPanel(standbyCaps);
    await user.click(await screen.findByRole('radio', { name: 'Standby' }));
    await user.type(screen.getByLabelText(/^Confirm with your account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Switch to standby' }));
    expect(await screen.findByText('Set this node\'s standby address and gateway in the management access settings before switching it to standby: a standby runs on them alone.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open the management access settings' })).toHaveAttribute('href', '/network/interfaces');
    // The pick stays, to switch again once they are set.
    expect(screen.getByRole('radio', { name: 'Standby' })).toBeChecked();
  });
});
