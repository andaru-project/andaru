import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
import type { ChangeState } from '../changes';
import type { PfbStatus } from '../pfblockerng';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render } from '../test/render';
import { setTimeZone } from '../timezone';
import { PfbGeneralScreen } from './PfbGeneralScreen';
import { PfbUpdateScreen } from './PfbUpdateScreen';

const allCaps = ['configuration.read', 'configuration.write', 'status.read'];

const status: PfbStatus = {
  enabled: true, core: true, outpost: false, updating: false,
  update: { trigger: 'manual', startedAt: '2026-12-21T08:00:00Z', finishedAt: '2026-12-21T08:01:00Z', result: 'success' },
  waiting: true, applyPending: false, nextUpdate: '2026-12-21T08:15:00Z', nextScheduled: '2026-12-22T00:00:00Z', lists: [], feeds: [],
  failures: [
    { kind: 'feed', id: 'id-drop', name: 'drop', family: 'ipv4', since: '2026-12-21T07:00:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.hostUnknown' } },
    { kind: 'shared', id: '', name: '', family: '', since: null, reason: null },
  ],
};

// off is what the engine says without a list that is on, whether pfBlockerNG runs or not.
const off: PfbStatus = { ...status, enabled: false, core: false, update: null, waiting: false, nextUpdate: null, nextScheduled: null, failures: [] };

const changeState = (head: string, unapplied = false, pointers = {}) => ({ head, applies: { pointers, items: [], unapplied } }) as unknown as ChangeState;

function renderUpdate(caps = allCaps, changes = changeState('8')) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  // The same one on every render, as a new one makes the page read everything again.
  const onSessionLost = vi.fn();
  const page = (next?: ChangeState) => <MemoryRouter><PfbUpdateScreen api={api} session={session(caps)} changes={next} onSessionLost={onSessionLost} /></MemoryRouter>;
  const view = render(page(changes));
  return { ...view, change: (next?: ChangeState) => view.rerender(page(next)) };
}

const updates = (answer = () => jsonResponse(202, { ok: true })) => {
  const bodies: unknown[] = [];
  return { bodies, 'POST /api/v1/pfblockerng/update': (init: RequestInit) => { bodies.push(init.body === undefined ? undefined : JSON.parse(String(init.body))); return answer(); } };
};

describe('PfbUpdateScreen', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.unstubAllGlobals());

  it('shows the last Update, why a change waits, the schedule and the failures', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    renderUpdate();
    expect(await screen.findByText('Last Update: requested, started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    // A failure open since before this Update still stands after it.
    expect(screen.getByText('Ended, with failures')).toBeInTheDocument();
    // Only the part that is down is named, with what it does.
    expect(screen.getByText('Outpost is not running.')).toBeInTheDocument();
    expect(screen.getByText(/Outpost puts the lists into the firewall's sets/)).toBeInTheDocument();
    expect(screen.queryByText(/Core is/)).toBeNull();
    expect(screen.queryByText('An Update is running.')).toBeNull();
    expect(screen.getByText('The lists do not use the applied settings yet. The next Update starts at 2026-12-21 08:15:00 +00:00.')).toBeInTheDocument();
    expect(screen.getByText(/The next check for feeds that are due is at 2026-12-22 00:00:00 \+00:00\./)).toBeInTheDocument();
    expect(screen.getByText(/Scheduled Updates are on, counted from Sunday at 00:00\./)).toBeInTheDocument();
    const rows = within(screen.getByRole('table', { name: 'Failures' })).getAllByRole('row').slice(1);
    expect(rows[0].textContent).toContain('Feed drop (IPv4)');
    expect(rows[0].textContent).toContain('The name of the server did not resolve.');
    expect(rows[1].textContent).toContain('Data that all lists use');
    expect(rows[1].textContent).toContain('No reason is known.');
    // Only a feed is checked.
    expect(within(rows[1]).getAllByRole('cell')[2].textContent).toBe('—');
  });

  it.each([
    ['The last Update succeeded.', { waiting: false, failures: [] }],
    ['An Update is running.', { waiting: false, updating: true, update: { ...status.update!, finishedAt: null, result: undefined } }],
    ['A change waits for the next Update.', {}],
    ['The last Update ended with failures.', { waiting: false }],
    ['The last Update failed.', { waiting: false, update: { ...status.update!, result: 'failed' as const } }],
    ['The last Update was put off.', { waiting: false, update: { ...status.update!, result: 'skipped' as const } }],
    ['No Update has run yet.', { waiting: false, update: null, failures: [] }],
  ])('opens with the state in one sentence: %s', async (sentence, more: Partial<PfbStatus>) => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, ...more } });
    renderUpdate();
    expect(await screen.findByRole('heading', { level: 3, name: sentence })).toBeInTheDocument();
  });

  it('says how many feeds failed beside the button, with the last successful check of each', async () => {
    const feed = status.failures[0];
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, feeds: [{ id: 'id-drop', checkedAt: '2026-12-20T06:00:00Z' }, { id: 'id-new', checkedAt: null }], failures: [feed, { ...feed, id: 'id-new', name: 'new' }] } });
    const { unmount } = renderUpdate();
    expect(await screen.findByRole('link', { name: '2 feeds failed' })).toHaveAttribute('href', '#pfb-failures');
    const rows = within(screen.getByRole('table', { name: 'Failures' })).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent('2026-12-20 06:00:00 +00:00');
    expect(rows[1]).toHaveTextContent('No successful check known');
    unmount();
    // A failure of something else is no feed.
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    renderUpdate();
    expect(await screen.findByRole('link', { name: '2 failures' })).toBeInTheDocument();
  });

  it('counts a feed once, whatever failed of it', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [status.failures[0], { ...status.failures[0], since: '2026-12-21T07:30:00Z' }] } });
    renderUpdate();
    expect(await screen.findByRole('link', { name: '1 feed failed' })).toBeInTheDocument();
  });

  it('calls the schedule a saved one, beside the next check, until it is known to be in effect', async () => {
    const off = { '/api/v1/config/pfblockerng/ipSettings': { value: { scheduledUpdates: false, updateAt: { weekday: 0, hour: 0, minute: 0 } }, version: '3' } };
    const saved = /In the saved settings, scheduled Updates are off\. The next check for feeds that are due is at/;
    fetchRoutes({ '/api/v1/pfblockerng/status': status, ...off });
    const view = renderUpdate();
    view.change(undefined);
    expect(await screen.findByText(saved)).toBeInTheDocument();
    // An apply that waits to be confirmed leaves nothing unapplied, and the status may be older than it.
    view.change(changeState('8', false, { live: '8', pending: '8' }));
    expect(screen.getByText(saved)).toBeInTheDocument();
    view.change(changeState('8'));
    expect(screen.queryByText(saved)).toBeNull();
  });

  it('starts a plain Update with Update now, and each other kind from More options', async () => {
    const post = updates();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true }, ...post });
    renderUpdate();
    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));
    expect(await screen.findByText('Update requested')).toBeInTheDocument();
    expect(screen.queryByRole('radio')).toBeNull();
    const more = screen.getByRole('button', { name: 'More options' });
    expect(more).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(more);
    expect(more).toHaveAttribute('aria-expanded', 'true');
    expect(await screen.findByRole('radio', { name: /^Scheduled feeds/ })).toBeChecked();
    for (const name of [/^Scheduled feeds/, /^All feeds$/, /^All feeds and country data/, /^Process again/]) {
      fireEvent.click(await screen.findByRole('radio', { name }));
      const start = screen.getByRole('button', { name: 'Start Update' });
      await waitFor(() => expect(start).toBeEnabled());
      const sent = post.bodies.length;
      fireEvent.click(start);
      await waitFor(() => expect(post.bodies).toHaveLength(sent + 1));
      await waitFor(() => expect(start).not.toHaveAttribute('data-loading'));
    }
    expect(post.bodies).toEqual([undefined, { forceDownload: 'scheduled' }, { forceDownload: 'feeds' }, { forceDownload: 'all' }, { forceParse: true }]);
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
  });

  it.each([
    ['on the way to the browser', () => new TypeError('connection reset'), 'check below whether an Update started before you try again'],
    ['behind the web server', () => jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.', details: [] } }), 'check below whether an Update started before you try again'],
    ['on the way to the engine', () => jsonResponse(503, { error: { code: 'UPDATE_UNCERTAIN', key: 'api.pfblockerng.updateUncertain', message: 'Not known.', details: [] } }), 'pfBlockerNG did not confirm the request in time.'],
  ])('does not say whether an Update started when its answer is lost %s, and reads the state again', async (_, noAnswer, text) => {
    let answer: () => Response | Error = noAnswer;
    let updating = false;
    let read = Promise.resolve();
    let release = () => {};
    fetchRoutes({
      '/api/v1/pfblockerng/status': async () => { await read; return jsonResponse(200, { ...status, outpost: true, updating }); },
      'POST /api/v1/pfblockerng/update': () => { updating = true; return answer(); },
    });
    renderUpdate();
    const button = await screen.findByRole('button', { name: 'Update now' });
    read = new Promise((resolve) => { release = resolve; });
    fireEvent.click(button);
    const lost = await screen.findByRole('alert');
    expect(lost).toHaveTextContent('The Update may have started');
    expect(lost).toHaveTextContent(text);
    expect(screen.queryByText('The Update was not started')).toBeNull();
    // Nobody can ask again on the state from before the click.
    expect(button).toBeDisabled();
    release();
    expect(await screen.findByText('An Update is running.')).toBeInTheDocument();

    // An answer that refuses the next one is known again.
    updating = false;
    answer = () => jsonResponse(503, { error: { code: 'PFBLOCKERNG_UNAVAILABLE', message: 'Not now.', details: [] } });
    fireEvent(document, new Event('visibilitychange'));
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    expect(await screen.findByText('The Update was not started')).toBeInTheDocument();
    expect(screen.queryByText('The Update may have started')).toBeNull();

    answer = noAnswer;
    updating = false;
    fireEvent(document, new Event('visibilitychange'));
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    // The theme names the button that closes a notice.
    fireEvent.click(within((await screen.findByText('The Update may have started')).closest<HTMLElement>('[role=alert]')!).getByRole('button'));
    expect(screen.queryByText('The Update may have started')).toBeNull();
  });

  it('says that an Update uses the running settings only while saved changes wait', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    const { change } = renderUpdate(allCaps, changeState('8', true));
    expect(await screen.findByText('An Update uses the settings in effect, not the changes that wait to be applied.')).toBeInTheDocument();
    // The schedule that the page read is the saved one, and the next check follows the running one.
    expect(await screen.findByText(/In the saved settings, scheduled Updates are on, counted from Sunday at 00:00\./)).toBeInTheDocument();
    change(changeState('8'));
    expect(screen.queryByText(/not the changes that wait/)).toBeNull();
    expect(screen.queryByText(/In the saved settings/)).toBeNull();
  });

  it('says when the next check is while the saved schedule is off but not applied yet', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status, '/api/v1/config/pfblockerng/ipSettings': { state: 'saved', savedVersion: '8', version: '1', value: { scheduledUpdates: false, updateAt: { weekday: 1, hour: 3, minute: 15 } } } });
    renderUpdate(allCaps, changeState('8', true));
    expect(await screen.findByText(/In the saved settings, scheduled Updates are off\./)).toBeInTheDocument();
    expect(await screen.findByText(/The next check for feeds that are due is at 2026-12-22 00:00:00 \+00:00\./)).toBeInTheDocument();
  });

  it('says how the last Update ended once: in the heading, or beside it when the heading says something else', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, waiting: false, failures: [] } });
    const { unmount } = renderUpdate();
    expect(await screen.findByText('The last Update succeeded.')).toBeInTheDocument();
    expect(screen.queryByText('Succeeded')).toBeNull();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, failures: [] } });
    renderUpdate();
    expect(await screen.findByText('Succeeded')).toBeInTheDocument();
  });

  it('reads the schedule again when the configuration changes, without a Refresh button', async () => {
    let scheduledUpdates = true;
    fetchRoutes({ '/api/v1/pfblockerng/status': status, '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, { state: 'saved', savedVersion: '8', version: '1', value: { scheduledUpdates, updateAt: { weekday: 1, hour: 3, minute: 15 } } }) });
    const { change } = renderUpdate();
    expect(await screen.findByText(/Scheduled Updates are on, counted from Monday at 03:15\./)).toBeInTheDocument();
    scheduledUpdates = false;
    change(changeState('9'));
    expect(await screen.findByText(/Scheduled Updates are off\./)).toBeInTheDocument();
    expect(screen.queryByText(/The next check for feeds that are due/)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
  });

  it('leads from a feed that failed to that feed, for whom may read it', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    const { unmount } = renderUpdate();
    expect(await screen.findByRole('link', { name: 'Feed drop (IPv4)' })).toHaveAttribute('href', '/pfblockerng/feeds?family=ipv4#feed-id-drop');
    unmount();
    renderUpdate(['status.read']);
    expect(await screen.findByText('Feed drop (IPv4)')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Feed drop (IPv4)' })).toBeNull();
  });

  it('names the countries and AS numbers that failed', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [{ ...status.failures[0], kind: 'country', id: '', name: '', refs: ['DE', 'BR'] }, { ...status.failures[0], kind: 'asn', id: '', name: '', family: 'ipv6', refs: ['AS64496'] }] } });
    renderUpdate();
    expect(await screen.findByText('Brazil and Germany (IPv4)')).toBeInTheDocument();
    expect(screen.getByText('AS64496 (IPv6)')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Brazil|AS64496/ })).toBeNull();
  });

  it('says an Update ended with failures, one put off is tried again, and promises nothing while none is set', async () => {
    const failed = { ...status.failures[0], since: '2026-12-21T08:00:30Z' };
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, failures: [failed] } });
    let view = renderUpdate();
    expect(await screen.findByText('Ended, with failures')).toBeInTheDocument();
    expect(screen.queryByText('Succeeded')).toBeNull();
    view.unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, failures: [] } });
    view = renderUpdate();
    expect(await screen.findByText('Succeeded')).toBeInTheDocument();
    view.unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, nextUpdate: null, update: { ...status.update!, result: 'skipped' } } });
    renderUpdate();
    expect(await screen.findByText('Put off')).toBeInTheDocument();
    expect(screen.getByText(/It is tried again/)).toBeInTheDocument();
    expect(screen.queryByText(/shortly|as soon as/)).toBeNull();
    expect(screen.getByText(/The next Update starts on the quarter hour\./)).toBeInTheDocument();
  });

  it('says that the last Update succeeded only while Core answers', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, waiting: false, core: false } });
    const { unmount } = renderUpdate();
    expect(await screen.findByText('Core is not answering.')).toBeInTheDocument();
    expect(screen.queryByText('The last Update succeeded.')).toBeNull();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, waiting: false, failures: [] } });
    renderUpdate();
    expect(await screen.findByText('The last Update succeeded.')).toBeInTheDocument();
  });

  it('says no failure only while Core answers', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, core: false, failures: [] } });
    const { unmount } = renderUpdate();
    expect(await screen.findByText('Core is not answering.')).toBeInTheDocument();
    // Core may only not have told its schedule, and still take an Update.
    expect(screen.getByRole('button', { name: 'Update now' })).toBeEnabled();
    expect(screen.queryByText('No list or feed failed in the last Update that tried it.')).toBeNull();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [] } });
    renderUpdate();
    expect(await screen.findByText('No list or feed failed in the last Update that tried it.')).toBeInTheDocument();
  });

  it('names the combined list of a failure by its class', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [{ ...status.failures[0], kind: 'combined', id: '', name: 'deny' }] } });
    renderUpdate();
    const rows = within(await screen.findByRole('table', { name: 'Failures' })).getAllByRole('row').slice(1);
    expect(rows[0].textContent).toContain('All pfBlockerNG deny lists (IPv4)');
  });

  it('offers Update now only to whom may change, and not while an Update runs', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    const { unmount } = renderUpdate(['configuration.read', 'status.read']);
    expect(await screen.findByText('Last Update: requested, started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update now' })).toBeNull();
    // What failed is for everybody who may read the status.
    expect(screen.getByRole('link', { name: '2 failures' })).toBeInTheDocument();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, updating: true, update: { ...status.update!, finishedAt: null, result: undefined } } });
    renderUpdate();
    expect(await screen.findByRole('button', { name: 'Update now' })).toBeDisabled();
    expect(screen.getByText('Not while an Update runs.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'More options' }));
    expect(await screen.findByRole('button', { name: 'Start Update' })).toBeDisabled();
  });

  it('tells somebody who may not read the state why there is none', async () => {
    fetchRoutes({});
    renderUpdate(['configuration.read']);
    expect(await screen.findByText(/You may not see the state of pfBlockerNG/)).toBeInTheDocument();
  });

  it('says when the next check is to somebody who may read only the status', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    renderUpdate(['status.read']);
    expect(await screen.findByText('The next check for feeds that are due is at 2026-12-22 00:00:00 +00:00.')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Change the schedule' })).toBeNull();
  });

  it('names both parts when both are down', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, core: false, outpost: false } });
    renderUpdate();
    expect(await screen.findByText('Core is not answering.')).toBeInTheDocument();
    expect(screen.getByText('Outpost is not running.')).toBeInTheDocument();
  });

  it('reads the schedule again after a failed read', async () => {
    let reads = 0;
    fetchRoutes({
      '/api/v1/pfblockerng/status': status,
      '/api/v1/config/pfblockerng/ipSettings': () => (++reads === 1 ? jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'not now' } }) : jsonResponse(200, { value: null, version: '0' })),
    });
    renderUpdate();
    expect(await screen.findByText('not now')).toBeInTheDocument();
    // What the poll does on its timer, it does when the tab is shown again too.
    fireEvent(document, new Event('visibilitychange'));
    expect(await screen.findByRole('link', { name: 'Change the schedule' })).toBeInTheDocument();
    expect(screen.queryByText('not now')).toBeNull();
  });

  it('shows odd status to somebody who may read it without breaking', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, lists: null, failures: null, update: { trigger: 'odd', startedAt: '2026-12-21T08:00:00Z', finishedAt: null, result: 'odd' } } });
    renderUpdate();
    expect(await screen.findByText('Last Update: other, started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    expect(screen.getByText('Result unknown')).toBeInTheDocument();
    expect(screen.getByText('No list or feed failed in the last Update that tried it.')).toBeInTheDocument();
  });

  it('keeps Update now busy until the state is read again', async () => {
    let release = () => {};
    let reads = 0;
    fetchRoutes({
      '/api/v1/pfblockerng/status': () => (++reads === 1 ? jsonResponse(200, status) : new Promise<Response>((resolve) => { release = () => resolve(jsonResponse(200, status)); })),
      'POST /api/v1/pfblockerng/update': jsonResponse(200, { ok: true }),
    });
    renderUpdate();
    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));
    expect(await screen.findByText('Update requested')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Update now' })).toHaveAttribute('data-loading', 'true');
    release();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Update now' })).not.toHaveAttribute('data-loading'));
  });

  it.each([
    ['UPDATE_RUNS', 'api.pfblockerng.runs', 'An Update is running already.'],
    ['APPLY_PENDING', 'api.pfblockerng.pending', /^An apply is in progress or waiting for confirmation\./],
    ['PFBLOCKERNG_OFF', 'api.pfblockerng.off', 'No list is in effect. Add or enable a list and apply it first.'],
  ])('explains a refused Update: %s', async (code, key, text) => {
    fetchRoutes({
      '/api/v1/pfblockerng/status': status,
      'POST /api/v1/pfblockerng/update': () => jsonResponse(409, { error: { code, message: 'fallback', key } }),
    });
    renderUpdate();
    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));
    expect(await screen.findByText(text)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss error' }));
    expect(screen.queryByText(text)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'More options' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Start Update' }));
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it('holds Update now while an apply awaits its confirmation, and says why', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, applyPending: true, nextUpdate: null } });
    renderUpdate();
    expect(await screen.findByRole('button', { name: 'Update now' })).toBeDisabled();
    expect(screen.getByText('You can start an Update after the apply is confirmed or rolled back.')).toBeInTheDocument();
    expect(screen.getByText('An apply waits for its confirmation. If it changes lists, they are updated after that.')).toBeInTheDocument();
  });

  it('says no list is in effect, and shows a reader of the status no button', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': off });
    renderUpdate(['status.read']);
    expect(await screen.findByText('No list is in effect')).toBeInTheDocument();
    expect(screen.getByText('Updates run only while a list is on in the running configuration.')).toBeInTheDocument();
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Update now' })).toBeNull();
    expect(screen.queryByText(/scheduled Updates/i)).toBeNull();
  });

  it('links to the lists while none is in effect, and offers no Update', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': off });
    renderUpdate();
    expect(await screen.findByRole('link', { name: 'Open the IP lists.' })).toHaveAttribute('href', '/pfblockerng/ip');
    expect(screen.queryByRole('button', { name: 'Update now' })).toBeNull();
  });
});

describe('PfbGeneralScreen', () => {
  afterEach(() => vi.unstubAllGlobals());

  const password = { secret: 'pfb_proxy_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' };
  const general = { place: 'ownFirst', combined: ['deny'], scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true,
    allowedHosts: ['192.0.2.9'], proxy: { url: 'http://proxy:3128', password } };
  const renderGeneral = (caps: string[], onSaved = vi.fn()) => {
    const api = new ApiClient('');
    api.setCSRFToken('csrf');
    render(<MemoryRouter><PfbGeneralScreen api={api} session={session(caps)} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
    return onSaved;
  };

  it('saves the schedule and downloads over the saved settings, keeping the rest', async () => {
    let body: unknown;
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: general, version: '3' }); },
    });
    const onSaved = renderGeneral(allCaps);
    fireEvent.change(await screen.findByRole('combobox', { name: 'Hour' }), { target: { value: '5' } });
    fireEvent.change(screen.getByRole('combobox', { name: /Failed downloads per day/ }), { target: { value: '3' } });
    fireEvent.change(screen.getByRole('textbox', { name: /Allowed private hosts/ }), { target: { value: '192.0.2.9\n10.0.0.0/8' } });
    fireEvent.click(screen.getByRole('switch', { name: /Check each download/ }));
    // A secret is sent as typed, spaces included.
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: ' pass ' } });
    fireEvent.change(screen.getByRole('textbox', { name: /^User name/ }), { target: { value: ' u ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual({
      place: 'ownFirst', combined: ['deny'], scheduledUpdates: true, updateAt: { weekday: 7, hour: 5, minute: 0 }, maxFailures: 3,
      checkText: true, blockPrivateHosts: true, allowedHosts: ['192.0.2.9', '10.0.0.0/8'],
      proxy: { url: 'http://proxy:3128', username: ' u ', password: { secret: 'pfb_proxy_1', set: ' pass ', expectedVersion: '1' } },
    });
  });

  it('keeps the allowed servers while blocking is off, and removes a stored proxy password', async () => {
    let body: Record<string, unknown> = {};
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: general, version: '3' }); },
    });
    const onSaved = renderGeneral(allCaps);
    fireEvent.click(await screen.findByRole('switch', { name: /Block downloads from private addresses/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toMatchObject({ blockPrivateHosts: false, allowedHosts: ['192.0.2.9'], proxy: { url: 'http://proxy:3128' } });
    expect(body.proxy).not.toHaveProperty('password');
  });

  it('focuses the field the engine refused, and the alert only when no field is refused', async () => {
    let refusal = { path: '/pfblockerng/ipSettings/proxy/url', message: 'The proxy needs an address.' };
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [refusal] } }),
    });
    renderGeneral(allCaps);
    fireEvent.change(await screen.findByRole('textbox', { name: /^Proxy address/ }), { target: { value: 'http://other:3128' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('The proxy needs an address.')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('textbox', { name: /^Proxy address/ })).toHaveFocus());
    refusal = { path: '/pfblockerng/other', message: 'Something else.' };
    const save = screen.getByRole('button', { name: 'Save' });
    save.focus();
    fireEvent.click(save);
    expect(await screen.findByText(/Something else/)).toBeInTheDocument();
    expect(save).toHaveFocus();
  });

  it('brings a failed save that names no field into view: a conflict, and a refusal of something not on the form', async () => {
    const scrolled = vi.spyOn(Element.prototype, 'scrollIntoView').mockImplementation(() => {});
    onTestFinished(() => scrolled.mockRestore());
    let answer = () => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } });
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => answer(),
    });
    renderGeneral(allCaps);
    fireEvent.change(await screen.findByRole('textbox', { name: /^Proxy address/ }), { target: { value: 'http://other:3128' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(scrolled.mock.contexts.some((e) => (e as Element).getAttribute('role') === 'alert')).toBe(true));
    scrolled.mockClear();
    answer = () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/other', message: 'Something else.' }] } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(scrolled.mock.contexts.some((e) => (e as Element).getAttribute('role') === 'alert')).toBe(true));
  });

  it('says a refusal of a setting that IP › General shows in the alert, with its text', async () => {
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipSettings/combined', message: 'Combined lists need a list.' }] } }),
    });
    renderGeneral(allCaps);
    fireEvent.change(await screen.findByRole('textbox', { name: /^Proxy address/ }), { target: { value: 'http://other:3128' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Combined lists need a list.');
  });

  it('focuses a refused password', async () => {
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipSettings/proxy/password', message: 'Too long.' }] } }),
    });
    renderGeneral(allCaps);
    fireEvent.change(await screen.findByLabelText('Password'), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Too long.')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Password')).toHaveFocus());
  });

  it('shows the allowed servers while blocking is off when the engine refuses them', async () => {
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path: '/pfblockerng/ipSettings/allowedHosts/0', message: 'Not an address.' }] } }),
    });
    renderGeneral(allCaps);
    fireEvent.click(await screen.findByRole('switch', { name: /Block downloads from private addresses/ }));
    expect(screen.queryByRole('textbox', { name: /^Allowed/ })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Not an address.')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('textbox', { name: /^Allowed/ })).toHaveFocus());
  });

  it('refuses a proxy without an address, at its field', async () => {
    const put = vi.fn();
    fetchRoutes({ '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' }, 'PUT /api/v1/config/pfblockerng/ipSettings': put });
    renderGeneral(allCaps);
    fireEvent.change(await screen.findByRole('textbox', { name: /Proxy address/ }), { target: { value: ' ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Enter the address of the proxy.')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('textbox', { name: /Proxy address/ })).toHaveFocus());
    expect(put).not.toHaveBeenCalled();
  });

  it('keeps the edits when somebody else saved first, and Reset loads theirs', async () => {
    let version = '2';
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, { value: version === '2' ? general : { ...general, maxFailures: 4 }, version }),
      'PUT /api/v1/config/pfblockerng/ipSettings': () => {
        version = '3';
        return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The settings changed.' } });
      },
    });
    renderGeneral(allCaps);
    fireEvent.change(await screen.findByRole('combobox', { name: 'Hour' }), { target: { value: '5' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Changed elsewhere')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Hour' })).toHaveValue('5');
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    expect(screen.getByRole('combobox', { name: 'Hour' })).toHaveValue('0');
    expect(screen.getByRole('combobox', { name: /Failed downloads per day/ })).toHaveValue('4');
    expect(screen.queryByText('Changed elsewhere')).toBeNull();
  });

  it('says that the proxy password was changed elsewhere', async () => {
    const saved = (version: string) => ({ ...general, proxy: { url: 'http://proxy:3128', username: 'me', password: { secret: 'pfb_proxy_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version } } });
    let version = '2';
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, { value: saved(version), version }),
      'PUT /api/v1/config/pfblockerng/ipSettings': () => {
        version = '3';
        return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The settings changed.' } });
      },
    });
    renderGeneral(allCaps);
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Changed elsewhere')).toBeInTheDocument();
  });

  it('shows what a save answered, and says so, also after the page reads again', async () => {
    let version = '2';
    const after = { ...general, maxFailures: 5 };
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': () => jsonResponse(200, { value: version === '2' ? general : after, version }),
      'PUT /api/v1/config/pfblockerng/ipSettings': () => { version = '3'; return jsonResponse(200, { value: after, version: '3' }); },
    });
    const onSaved = renderGeneral(allCaps);
    fireEvent.change(await screen.findByRole('combobox', { name: /Failed downloads per day/ }), { target: { value: '5' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(await screen.findByText('Saved')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: /Failed downloads per day/ })).toHaveValue('5');
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(screen.queryByText('Changed elsewhere')).toBeNull();
  });

  it('shows a viewer the settings as words, without a save', async () => {
    fetchRoutes({});
    renderGeneral(['configuration.read']);
    expect(await screen.findByText('You can see these settings but not change them.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
    expect(screen.getByText('Scheduled Updates: on')).toBeInTheDocument();
    expect(screen.queryByRole('switch')).toBeNull();
  });
});
