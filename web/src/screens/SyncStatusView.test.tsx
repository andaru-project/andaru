import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session, syncStatus } from '../test/fixtures';
import { act, fireEvent, render, screen, within } from '../test/render';
import type { SyncImportPreview, SyncStatus } from '../types';
import { SyncPanel } from './SyncPanel';

const allCaps = ['backups.create', 'backups.exportSecrets', 'backups.restore'];
const head = 'aaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const accepted = 'cccccccccccc0000000000000000000000000000';

afterEach(() => {
  vi.restoreAllMocks();
});

function renderPanel(caps = allCaps, onRestored = vi.fn()) {
  return render(<SyncPanel api={new ApiClient('csrf-tok')} session={session(caps)} onRestored={onRestored} onSessionLost={vi.fn()} />);
}

const body = (init: RequestInit | undefined) => JSON.parse(String(init?.body)) as Record<string, unknown>;

const enabled = (fields: Partial<SyncStatus> = {}) => syncStatus({
  enabled: true, repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw2', hostKey: 'ssh-ed25519 KEY', hostKeyFingerprint: 'SHA256:x',
  head: '0123456789abcdef0123456789abcdef01234567', savedVersion: '7', accepted, ...fields,
});

const held = (fields: Partial<NonNullable<SyncStatus['held']>> = {}): SyncStatus['held'] => ({
  head, principal: 'node:gw1', date: '2026-12-08T09:00:00Z', at: '2026-12-08T09:01:00Z', kind: 'import', ...fields,
});

const counts = { created: 0, updated: 0, deleted: 0 };
const preview = (fields: Partial<SyncImportPreview> = {}): SyncImportPreview => ({
  state: 'restore-preview',
  manifest: { formatVersion: 1, backupId: '', createdAt: '2026-12-08T09:00:00Z', andaruVersion: '', savedVersion: '9', scopes: [], payloads: {},
    network: { live: null, pending: null, liveSavedVersion: '' }, savedButUnappliedAreas: [] },
  expectedSavedVersion: '7', expectedIdentityRevision: 3,
  configurationChanges: { ...counts, updated: 2 }, secretChanges: counts, userChanges: { ...counts, updated: 1 }, credentialChanges: { ...counts, updated: 1 },
  unresolvedSecrets: [], blockingSecrets: [], missingRoleIds: [], requiresRootAdministrator: false, recoveryAdministrators: [], hardwareFindings: [],
  changes: [
    { collection: 'rules', id: 'r1', name: 'allow-web', change: 'updated', fields: ['action'], secrets: [], onSave: false },
    { collection: 'ddns', id: 'd1', name: 'home', change: 'updated', fields: ['host'], secrets: ['ddns-token'], onSave: true },
    { collection: 'netplane.devices', id: 'sw', name: 'Switch', change: 'updated', fields: ['endpoint'], secrets: [], endpoint: '198.51.100.9', onSave: true },
  ],
  changeCount: 3,
  accounts: [
    { id: 'u1', login: 'alice', change: 'updated', fields: ['password', 'updatedAt'] },
    { id: 'u2', login: 'bob', change: 'updated', fields: ['displayName'] },
    { id: 'u3', login: 'carol', change: 'updated', fields: ['external'] },
  ],
  head, principal: 'node:gw1', date: '2026-12-08T09:00:00Z', kind: 'import',
  join: { dropped: [], moved: [], kept: [], upgraded: false },
  errors: [], signsOut: true,
  ...fields,
});

describe('SyncStatusView', () => {
  it('shows the accepted commit and the last pull, and pulls on Sync now', async () => {
    const user = userEvent.setup();
    let st = enabled({ pull: { id: 'p1', pending: false, at: '2026-12-08T09:00:00Z', head }, unpushed: 2, acceptedBy: 'node:gw1' });
    const pulls: string[] = [];
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/pull': () => {
        pulls.push('pull');
        st = { ...st, pull: { id: 'p2', pending: true, at: '2026-12-08T09:05:00Z' } };
        return jsonResponse(202, {});
      },
    });
    renderPanel();
    const table = await screen.findByRole('table', { name: 'Settings sync status' });
    expect(within(table).getByText('cccccccccccc')).toBeInTheDocument();
    expect(within(table).getByText(/2 commits not pushed/)).toBeInTheDocument();
    expect(within(table).getByText(/signed by node:gw1/)).toBeInTheDocument();
    expect(within(table).getByText('aaaaaaaaaaaa')).toBeInTheDocument();
    expect(within(table).getByText(/Pulled/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Sync now' }));
    expect(await within(table).findByText('Pulling…')).toBeInTheDocument();
    expect(pulls).toEqual(['pull']);
  });

  it('shows why the last pull failed', async () => {
    fetchRoutes({
      '/api/v1/sync': enabled({ pull: { id: 'p1', pending: false, at: '2026-12-08T09:00:00Z', error: { message: 'English fallback', key: 'outbound.sync.pushRejected', params: { detail: 'unreachable' } } } }),
    });
    renderPanel();
    expect(await screen.findByRole('alert', { name: 'The last pull failed' })).toHaveTextContent('The repository refused the push: unreachable');
  });

  it('reviews a pending import field by field and accepts it', async () => {
    const user = userEvent.setup();
    vi.spyOn(crypto, 'randomUUID').mockReturnValue('11111111-2222-4333-8444-555555555555');
    let st = enabled({ held: held() });
    const accepts: Array<Record<string, unknown>> = [];
    const onRestored = vi.fn();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      '/api/v1/sync/import/preview': preview(),
      'POST /api/v1/sync/import': (init) => {
        accepts.push(body(init));
        st = { ...st, held: undefined, accepted: head };
        return jsonResponse(200, { state: 'saved', savedVersion: '9', unresolvedSecrets: [], replayed: false });
      },
    });
    renderPanel(allCaps, onRestored);
    expect(await screen.findByRole('heading', { name: 'Settings from the repository are waiting' })).toBeInTheDocument();
    expect(screen.getByText(/Commit aaaaaaaaaaaa, signed by node:gw1/)).toBeInTheDocument();

    // Each object with its changed fields, a secret by name only, and when it takes effect.
    const changes = await screen.findByRole('table', { name: 'Objects the change saves' });
    const rule = within(changes).getByText('rules/allow-web').closest('tr')!;
    expect(rule).toHaveTextContent('action');
    expect(rule).toHaveTextContent('At the next apply');
    const ddns = within(changes).getByText('ddns/home').closest('tr')!;
    expect(ddns).toHaveTextContent('host, secret ddns-token');
    expect(ddns).toHaveTextContent('Once saved');
    expect(within(changes).getByText('netplane.devices/Switch').closest('tr')).toHaveTextContent('endpoint, new address 198.51.100.9');
    // Only accounts whose password, roles or way to sign in change are called out.
    const accounts = screen.getByRole('status', { name: 'Accounts whose password, roles or way to sign in change' });
    expect(accounts).toHaveTextContent('alice: password');
    expect(accounts).toHaveTextContent('carol: how it signs in');
    expect(accounts).not.toHaveTextContent('bob');
    expect(screen.getByRole('status', { name: 'Accepting signs everyone out' })).toBeInTheDocument();

    // Accept takes the password.
    await user.click(screen.getByRole('button', { name: 'Accept' }));
    expect(screen.getByLabelText(/^Account password/)).toHaveAccessibleDescription(/Enter your current account password\./);
    expect(accepts).toEqual([]);
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Accept' }));
    expect(await screen.findByText("The repository's settings were saved on this node.")).toBeInTheDocument();
    expect(accepts).toEqual([{ password: 'hunter22', operationId: '11111111-2222-4333-8444-555555555555', expectedSavedVersion: '7', expectedIdentityRevision: 3, expectedHead: head }]);
    expect(onRestored).toHaveBeenCalledOnce();
  });

  it('says a conflict is a change on both sides, and keeps this node settings with their refusal', async () => {
    const user = userEvent.setup();
    let st = enabled({ held: held({ kind: 'conflict' }) });
    const keeps: Array<Record<string, unknown>> = [];
    let refuse = true;
    const onRestored = vi.fn();
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      '/api/v1/sync/import/preview': preview({ kind: 'conflict', signsOut: false }),
      'POST /api/v1/sync/keep': (init) => {
        keeps.push(body(init));
        if (refuse) {
          refuse = false;
          return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'English fallback', key: 'config.sync.schemaNewer', params: { document: 'shared/rules.json', version: 9 } } });
        }
        st = { ...st, held: undefined };
        return jsonResponse(200, st);
      },
    });
    renderPanel(allCaps, onRestored);
    expect(await screen.findByRole('heading', { name: 'Both this node and the repository changed settings' })).toBeInTheDocument();
    expect(screen.getByText(/both sides changed/)).toBeInTheDocument();
    await screen.findByRole('table', { name: 'Objects the change saves' });
    // Nothing here signs anyone out.
    expect(screen.queryByRole('status', { name: 'Accepting signs everyone out' })).not.toBeInTheDocument();
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: "Keep this node's settings" }));
    expect(await screen.findByRole('alert', { name: 'Settings sync failed' })).toHaveTextContent("The repository's shared/rules.json is of schema version 9, newer than this node reads.");
    expect(keeps).toEqual([{ password: 'hunter22', expectedHead: head }]);
    // The password is asked for again.
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: "Keep this node's settings" }));
    expect(await screen.findByText("This node's settings were kept and are being pushed to the repository.")).toBeInTheDocument();
    expect(keeps).toHaveLength(2);
    expect(onRestored).not.toHaveBeenCalled();
  });

  it('refuses to accept an import the preview finds errors in, lists the join and offers Keep', async () => {
    fetchRoutes({
      '/api/v1/sync': enabled({ held: held() }),
      '/api/v1/sync/import/preview': preview({
        errors: [{ message: 'English fallback', key: 'config.sync.secretOnBothSides', params: { secret: 'pppoe', shared: 'shared/', own: 'nodes/gw2/' } }],
        changes: [], changeCount: 0, accounts: [], signsOut: false,
        join: { dropped: ['segments/lan2'], moved: ['dns/upstream'], kept: [], upgraded: true },
      }),
    });
    renderPanel();
    expect(await screen.findByRole('alert', { name: 'This change cannot be accepted' })).toHaveTextContent('The secret pppoe is named in both shared/ and nodes/gw2/.');
    const join = screen.getByRole('status', { name: "This node's own folder changes too" });
    expect(join).toHaveTextContent('segments/lan2');
    expect(join).toHaveTextContent('dns/upstream');
    expect(join).toHaveTextContent('of an older schema');
    expect(screen.getByRole('button', { name: 'Accept' })).toBeDisabled();
    expect(screen.getByRole('button', { name: "Keep this node's settings" })).toBeEnabled();
  });

  it('reviews only the head it shows: a preview of another reads the status again', async () => {
    const other = 'dddddddddddd0000000000000000000000000000';
    let statusReads = 0;
    fetchRoutes({
      '/api/v1/sync': () => { statusReads += 1; return jsonResponse(200, enabled({ held: held() })); },
      '/api/v1/sync/import/preview': preview({ head: other }),
    });
    renderPanel();
    expect(await screen.findByText(/Commit aaaaaaaaaaaa, signed by node:gw1/)).toBeInTheDocument();
    await vi.waitFor(() => expect(statusReads).toBeGreaterThan(1), { timeout: 5_000 });
    expect(screen.queryByRole('table', { name: 'Objects the change saves' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Accept' })).toBeDisabled();
  });

  it('reviews only the kind it shows: an import turned conflict reads the status again', async () => {
    let statusReads = 0;
    fetchRoutes({
      '/api/v1/sync': () => { statusReads += 1; return jsonResponse(200, enabled({ held: held() })); },
      '/api/v1/sync/import/preview': preview({ kind: 'conflict' }),
    });
    renderPanel();
    expect(await screen.findByRole('heading', { name: 'Settings from the repository are waiting' })).toBeInTheDocument();
    await vi.waitFor(() => expect(statusReads).toBeGreaterThan(1), { timeout: 5_000 });
    expect(screen.queryByRole('table', { name: 'Objects the change saves' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Accept' })).toBeDisabled();
  });

  it('offers Keep when the review cannot be read', async () => {
    const user = userEvent.setup();
    const keeps: Array<Record<string, unknown>> = [];
    fetchRoutes({
      '/api/v1/sync': enabled({ held: held({ kind: 'conflict' }) }),
      '/api/v1/sync/import/preview': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'English fallback' } }),
      'POST /api/v1/sync/keep': (init) => {
        keeps.push(body(init));
        return jsonResponse(200, enabled());
      },
    });
    renderPanel();
    expect(await screen.findByRole('button', { name: 'Load the change again' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Accept' })).toBeDisabled();
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: "Keep this node's settings" }));
    await vi.waitFor(() => expect(keeps).toEqual([{ password: 'hunter22', expectedHead: head }]));
  });

  it('gives the button that loads the change again the focus back, and the heading of the page once it is loaded', async () => {
    let previews = 0;
    let answer = () => jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Not now.' } });
    fetchRoutes({
      '/api/v1/sync': enabled({ held: held() }),
      '/api/v1/sync/import/preview': () => { previews += 1; return answer(); },
    });
    render(<main><h2>Backups</h2><SyncPanel api={new ApiClient('csrf-tok')} session={session(allCaps)} onRestored={vi.fn()} onSessionLost={vi.fn()} /></main>);
    const again = await screen.findByRole('button', { name: 'Load the change again' });
    // The button is there before its effects have run; nobody presses it that fast.
    await act(async () => {});
    // A browser takes the focus from a button that is disabled; jsdom does not.
    const press = async () => { const before = previews; act(() => again.focus()); fireEvent.click(again); act(() => again.blur()); await vi.waitFor(() => expect(previews).toBeGreaterThan(before)); };
    await press();
    await vi.waitFor(() => expect(again).toHaveFocus());
    answer = () => jsonResponse(200, preview());
    await press();
    await screen.findByRole('table', { name: 'Objects the change saves' });
    await vi.waitFor(() => expect(screen.getByRole('heading', { level: 2, name: 'Backups' })).toHaveFocus());
  });

  it('leaves the review of a held head to the time sync is enabled', async () => {
    let previews = 0;
    fetchRoutes({
      '/api/v1/sync': syncStatus({ repositoryUrl: 'git@example.com:settings.git', nodeName: 'gw2', head, accepted, held: held() }),
      '/api/v1/sync/import/preview': () => { previews += 1; return jsonResponse(200, preview()); },
    });
    renderPanel();
    expect(await screen.findByRole('table', { name: 'Settings sync status' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Settings from the repository are waiting' })).not.toBeInTheDocument();
    expect(previews).toBe(0);
  });

  it('says the choice made once the status catches up, however late it comes', async () => {
    const user = userEvent.setup();
    let st = enabled({ held: held() });
    let release: () => void = () => {};
    let gate: Promise<void> | null = null;
    fetchRoutes({
      '/api/v1/sync': () => (gate ? gate.then(() => jsonResponse(200, st)) : jsonResponse(200, st)),
      '/api/v1/sync/import/preview': preview({ signsOut: false }),
      'POST /api/v1/sync/keep': () => {
        // The status after the keep is held back until the page has rendered the old one again.
        gate = new Promise((resolve) => { release = resolve; });
        st = { ...st, held: undefined, accepted: head };
        return jsonResponse(200, st);
      },
      'POST /api/v1/sync/pull': () => jsonResponse(202, {}),
    });
    renderPanel();
    await screen.findByRole('table', { name: 'Objects the change saves' });
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: "Keep this node's settings" }));
    await vi.waitFor(() => expect(screen.getByRole('button', { name: "Keep this node's settings" })).toBeEnabled());
    release();
    const kept = "This node's settings were kept and are being pushed to the repository.";
    expect(await screen.findByText(kept)).toBeInTheDocument();

    // Another head held, then gone without a choice here: what was said of the first is not said again.
    gate = null;
    st = { ...st, held: held({ head: 'dddddddddddd0000000000000000000000000000' }) };
    await user.click(screen.getByRole('button', { name: 'Sync now' }));
    expect(await screen.findByText(/Commit dddddddddddd/)).toBeInTheDocument();
    st = { ...st, held: undefined };
    await user.click(screen.getByRole('button', { name: 'Sync now' }));
    await vi.waitFor(() => expect(screen.queryByText(/Commit dddddddddddd/)).not.toBeInTheDocument());
    expect(screen.queryByText(kept)).not.toBeInTheDocument();
  });

  it('refuses to accept an import whose secrets would not resolve', async () => {
    fetchRoutes({
      '/api/v1/sync': enabled({ held: held() }),
      '/api/v1/sync/import/preview': preview({ blockingSecrets: ['pppoe'] }),
    });
    renderPanel();
    await screen.findByRole('table', { name: 'Objects the change saves' });
    expect(screen.getByRole('button', { name: 'Accept' })).toBeDisabled();
  });

  it('says how many changes are listed when there are more', async () => {
    fetchRoutes({
      '/api/v1/sync': enabled({ held: held() }),
      '/api/v1/sync/import/preview': preview({ changeCount: 250 }),
    });
    renderPanel();
    expect(await screen.findByText('3 of 250 changes are listed.')).toBeInTheDocument();
  });

  it('resumes an accept a reload interrupted with its operation ID', async () => {
    const user = userEvent.setup();
    const accepts: Array<Record<string, unknown>> = [];
    fetchRoutes({
      '/api/v1/sync': enabled({ held: held({ reservation: { operationId: 'op-1', expectedSavedVersion: '6', expectedIdentityRevision: 2, identity: true } }) }),
      '/api/v1/sync/import/preview': preview({ operationId: 'op-1' }),
      'POST /api/v1/sync/import': (init) => {
        accepts.push(body(init));
        return jsonResponse(200, { state: 'saved', unresolvedSecrets: [], replayed: true });
      },
    });
    renderPanel();
    expect(await screen.findByText(/Accept resumes it/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: "Keep this node's settings" })).toBeDisabled();
    await user.type(screen.getByLabelText(/^Account password/), 'hunter22');
    await user.click(screen.getByRole('button', { name: 'Resume accepting' }));
    await vi.waitFor(() => expect(accepts).toEqual([{ password: 'hunter22', operationId: 'op-1', expectedSavedVersion: '6', expectedIdentityRevision: 2, expectedHead: head }]));
  });

  it('leaves the import to accounts that may restore and export secrets', async () => {
    fetchRoutes({ '/api/v1/sync': enabled({ held: held() }) });
    for (const caps of [['backups.create', 'backups.exportSecrets'], ['backups.create', 'backups.restore']]) {
      const { unmount } = renderPanel(caps);
      expect(await screen.findByText(/needs permission to restore backups and permission to export secrets/)).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Accept' })).not.toBeInTheDocument();
      unmount();
    }
  });

  it('accepts a rewritten history behind a confirmation', async () => {
    const user = userEvent.setup();
    const confirms: Array<Record<string, unknown>> = [];
    fetchRoutes({
      '/api/v1/sync': enabled({ refused: { head, at: '2026-12-08T09:00:00Z', reason: { message: 'English fallback', key: 'gitsync.diverged', params: { commit: 'aaaaaaaaaaaa', accepted: 'cccccccccccc' } } } }),
      'POST /api/v1/sync/history': (init) => {
        confirms.push(body(init));
        return jsonResponse(202, {});
      },
    });
    renderPanel();
    const refused = await screen.findByRole('status', { name: "The repository's head aaaaaaaaaaaa was refused" });
    expect(refused).toHaveTextContent('does not descend from commit cccccccccccc');
    await user.click(within(refused).getByRole('button', { name: 'Accept this history' }));
    const dialog = await screen.findByRole('dialog', { name: "Accept the repository's rewritten history?" });
    await user.click(within(dialog).getByRole('button', { name: 'Accept this history' }));
    expect(within(dialog).getByLabelText(/^Account password/)).toHaveAccessibleDescription(/Enter your current account password\./);
    await user.type(within(dialog).getByLabelText(/^Account password/), 'hunter22');
    await user.click(within(dialog).getByRole('button', { name: 'Accept this history' }));
    await vi.waitFor(() => expect(confirms).toEqual([{ head, password: 'hunter22' }]));
  });

  it('closes the confirmation when the refused head changes, and forgets the password', async () => {
    const user = userEvent.setup();
    const other = 'dddddddddddd0000000000000000000000000000';
    const reason = (commit: string) => ({ message: 'English fallback', key: 'gitsync.diverged', params: { commit, accepted: 'cccccccccccc' } });
    let st = enabled({ refused: { head, at: '2026-12-08T09:00:00Z', reason: reason('aaaaaaaaaaaa') } });
    const confirms: Array<Record<string, unknown>> = [];
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/history': (init) => {
        confirms.push(body(init));
        st = { ...st, refused: { head: other, at: '2026-12-08T09:10:00Z', reason: reason('dddddddddddd') } };
        return jsonResponse(409, { error: { code: 'SYNC_NOT_READY', message: 'English fallback' } });
      },
    });
    renderPanel();
    const refused = await screen.findByRole('status', { name: "The repository's head aaaaaaaaaaaa was refused" });
    await user.click(within(refused).getByRole('button', { name: 'Accept this history' }));
    const dialog = await screen.findByRole('dialog', { name: "Accept the repository's rewritten history?" });
    await user.type(within(dialog).getByLabelText(/^Account password/), 'hunter22');
    await user.click(within(dialog).getByRole('button', { name: 'Accept this history' }));
    expect(await screen.findByRole('status', { name: "The repository's head dddddddddddd was refused" })).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(confirms).toEqual([{ head, password: 'hunter22' }]);
    await user.click(screen.getByRole('button', { name: 'Accept this history' }));
    expect(within(await screen.findByRole('dialog')).getByLabelText(/^Account password/)).toHaveValue('');
  });

  it('leaves a rewritten history to accounts that may create backups and export secrets', async () => {
    fetchRoutes({
      '/api/v1/sync': enabled({ refused: { head, at: '2026-12-08T09:00:00Z', reason: { message: 'English fallback', key: 'gitsync.diverged', params: { commit: 'aaaaaaaaaaaa', accepted: 'cccccccccccc' } } } }),
    });
    renderPanel(['backups.create', 'backups.restore']);
    expect(await screen.findByRole('status', { name: "The repository's head aaaaaaaaaaaa was refused" })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Accept this history' })).not.toBeInTheDocument();
  });

  it('offers no history to accept while sync is disabled', async () => {
    fetchRoutes({
      '/api/v1/sync': enabled({ enabled: false, refused: { head, at: '2026-12-08T09:00:00Z', reason: { message: 'English fallback', key: 'gitsync.diverged', params: { commit: 'aaaaaaaaaaaa', accepted: 'cccccccccccc' } } } }),
    });
    renderPanel();
    expect(await screen.findByRole('status', { name: "The repository's head aaaaaaaaaaaa was refused" })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Accept this history' })).not.toBeInTheDocument();
  });

  it('offers no history to accept for a head refused for another reason', async () => {
    fetchRoutes({
      '/api/v1/sync': enabled({ refused: { head, at: '2026-12-08T09:00:00Z', reason: { message: 'English fallback', key: 'gitsync.unrelated', params: { commit: 'aaaaaaaaaaaa' } } } }),
    });
    renderPanel();
    expect(await screen.findByRole('status', { name: "The repository's head aaaaaaaaaaaa was refused" })).toHaveTextContent('belongs to another history');
    expect(screen.queryByRole('button', { name: 'Accept this history' })).not.toBeInTheDocument();
  });

  it('starts a new history behind a confirmation, only while sync is disabled', async () => {
    const user = userEvent.setup();
    let st = enabled({ enabled: false, identity: true, identityExported: true });
    const resets: Array<Record<string, unknown>> = [];
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/reset': (init) => {
        resets.push(body(init));
        st = { ...st, head: '', accepted: '', identity: false, identityExported: false };
        return jsonResponse(200, st);
      },
    });
    renderPanel();
    expect(await screen.findByLabelText(/^Repository URL/)).toHaveAccessibleDescription(/Changing it keeps this node's history and identity; a new identity takes Start a new history\./);
    await user.click(screen.getByRole('button', { name: 'Start a new history' }));
    const dialog = await screen.findByRole('dialog', { name: 'Start a new history?' });
    await user.type(within(dialog).getByLabelText(/^Account password/), 'hunter22');
    await user.click(within(dialog).getByRole('button', { name: 'Start a new history' }));
    await vi.waitFor(() => expect(resets).toEqual([{ password: 'hunter22' }]));
    await vi.waitFor(() => expect(screen.queryByRole('button', { name: 'Start a new history' })).not.toBeInTheDocument());
  });

  it('drops the new-history confirmation when another session enables sync', async () => {
    const user = userEvent.setup();
    let st = enabled({ enabled: false, identity: true, identityExported: true });
    fetchRoutes({
      '/api/v1/sync': () => jsonResponse(200, st),
      'POST /api/v1/sync/reset': () => {
        st = { ...st, enabled: true };
        return jsonResponse(409, { error: { code: 'conflict', message: 'enabled' } });
      },
      'POST /api/v1/sync/disable': () => {
        st = { ...st, enabled: false };
        return jsonResponse(200, st);
      },
    });
    renderPanel();
    await user.click(await screen.findByRole('button', { name: 'Start a new history' }));
    const dialog = await screen.findByRole('dialog', { name: 'Start a new history?' });
    await user.type(within(dialog).getByLabelText(/^Account password/), 'hunter22');
    await user.click(within(dialog).getByRole('button', { name: 'Start a new history' }));
    await user.click(await screen.findByRole('button', { name: 'Disable settings sync' }));
    await screen.findByRole('button', { name: 'Start a new history' });
    expect(screen.queryByRole('dialog', { name: 'Start a new history?' })).not.toBeInTheDocument();
  });

  it('offers no new history while sync is enabled', async () => {
    fetchRoutes({ '/api/v1/sync': enabled({ identity: true }) });
    renderPanel();
    await screen.findByRole('button', { name: 'Sync now' });
    expect(screen.queryByRole('button', { name: 'Start a new history' })).not.toBeInTheDocument();
  });
});
