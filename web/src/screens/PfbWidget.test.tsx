import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { PfbStatus, PfbUnlocks } from '../pfblockerng';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { act, cleanup, render, screen, waitFor } from '../test/render';
import { setTimeZone } from '../timezone';
import { PfbWidget } from './PfbWidget';

const status: PfbStatus = {
  enabled: true, core: true, outpost: true, updating: false,
  update: { trigger: 'scheduled', startedAt: '2026-12-21T08:00:00Z', finishedAt: '2026-12-21T08:01:00Z', result: 'success' },
  waiting: false, applyPending: false, nextUpdate: null, nextScheduled: '2026-12-22T00:00:00Z', lists: [], feeds: [], failures: [],
};
const failure = (id: string) => ({ kind: 'feed', id, name: id, family: 'ipv4', since: '2026-12-21T07:00:00Z', reason: null }) as const;
const unlock = (address: string, remainingSeconds: number) => ({ address, expiresAt: '', remainingSeconds, lists: [] });

function mount(s: Partial<PfbStatus> | (() => Response), unlocks: Partial<PfbUnlocks> | (() => Response) = {}, capabilities = ['status.read', 'configuration.read'], onSessionLost = vi.fn()) {
  const mock = fetchRoutes({
    '/api/v1/pfblockerng/status': typeof s === 'function' ? s : () => jsonResponse(200, { ...status, ...s }),
    '/api/v1/pfblockerng/unlocks': typeof unlocks === 'function' ? unlocks : () => jsonResponse(200, { enabled: true, queued: false, unlocks: [], ...unlocks }),
  });
  render(<MemoryRouter><PfbWidget api={new ApiClient('csrf')} session={session(capabilities)} onSessionLost={onSessionLost} /></MemoryRouter>);
  return mock;
}

// The page's clock stands still but for what a test moves, while the test library's own waits go on.
const fakeClock = () => vi.useFakeTimers({ toFake: ['performance', 'setInterval', 'clearInterval'] });

describe('PfbWidget', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.useRealTimers());

  it('says how the last Update ended, and nothing of failures or unlocks while there are none', async () => {
    mount({});
    expect(await screen.findByText('The last Update succeeded.')).toBeInTheDocument();
    expect(screen.getByText('Started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByLabelText(/^Loading/)).toBeNull());
    expect(screen.queryByText(/unlock/i)).toBeNull();
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('leads to the feeds that failed', async () => {
    mount({ failures: [failure('a'), failure('b')] });
    expect(await screen.findByRole('link', { name: '2 feeds failed' })).toHaveAttribute('href', '/pfblockerng/update#pfb-failures');
    expect(screen.getByText('The last Update ended with failures.')).toBeInTheDocument();
  });

  it('says only that pfBlockerNG is not running while it is off', async () => {
    mount({ enabled: false, core: false, outpost: false }, { enabled: false });
    expect(await screen.findByText('pfBlockerNG is not running.')).toBeInTheDocument();
    expect(screen.queryByText(/Core|Outpost|Update|Started/)).toBeNull();
  });

  it('names the part that does not answer, beside how the last Update ended', async () => {
    mount({ core: false }, () => jsonResponse(503, { error: { code: 'CORE_UNAVAILABLE', message: 'Core does not answer.', details: [] } }));
    expect(await screen.findByText('Core is not answering.')).toBeInTheDocument();
    expect(screen.getByText('Last Update: scheduled, started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    expect(screen.getByText('Succeeded')).toBeInTheDocument();
    // Whether an address is unlocked is not known, and the widget must not look as if none were.
    expect(await screen.findByRole('alert')).toHaveTextContent('Core does not answer.');
  });

  it('says what waits, beside how the last Update ended, and follows it', async () => {
    fakeClock();
    let now: Partial<PfbStatus> = { waiting: true };
    mount(() => jsonResponse(200, { ...status, ...now }));
    expect(await screen.findByText('A change waits for the next Update.')).toBeInTheDocument();
    expect(screen.getByText('Succeeded')).toBeInTheDocument();
    now = { waiting: true, updating: true };
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(await screen.findByText('An Update is running.')).toBeInTheDocument();
    expect(screen.getByText('Started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    expect(screen.queryByText('Succeeded')).toBeNull();
  });

  it('says how long each unlock lasts, in one unit, and drops one that ended', async () => {
    fakeClock();
    let open = [59, 60, 299, 3599, 3600, 86399].map((left, i) => unlock(`198.51.100.${i}`, left));
    mount({}, () => jsonResponse(200, { enabled: true, queued: false, unlocks: open }));
    expect(await screen.findByRole('link', { name: '6 addresses are unlocked' })).toHaveAttribute('href', '/pfblockerng/ip?tab=general#pfb-unlocks');
    const left = () => screen.getAllByRole('listitem').map((e) => e.textContent?.replace(/^198\.51\.100\../, ''));
    expect(left()).toEqual(['59 seconds left', '1 minute left', '4 minutes left', '59 minutes left', '1 hour left', '23 hours left']);
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    expect(left()).toEqual(['58 seconds left', '59 seconds left', '4 minutes left', '59 minutes left', '59 minutes left', '23 hours left']);
    // Ending one stays on the page of the unlocks.
    expect(screen.queryByRole('button')).toBeNull();
    open = open.slice(5);
    await act(async () => { await vi.advanceTimersByTimeAsync(9_000); });
    expect(await screen.findByRole('link', { name: '1 address is unlocked' })).toBeInTheDocument();
    expect(screen.queryByText('198.51.100.0')).toBeNull();
  });

  it.each([['none is left', []], ['the address may still be blocked', [unlock('198.51.100.1', 60)]]])('says that the last change of the unlocks is not finished: %s', async (_, unlocks) => {
    mount({}, { queued: true, unlocks });
    expect(await screen.findByRole('link', { name: 'Temporary unlocks' })).toBeInTheDocument();
    expect(screen.getByText('The last change is not finished')).toBeInTheDocument();
    expect(screen.queryAllByRole('listitem')).toHaveLength(unlocks.length);
    expect(screen.queryByText(/(is|are) unlocked/)).toBeNull();
  });

  it.each(['status', 'unlocks'])('reports a session that ended, from the read of the %s', async (read) => {
    const ended = () => jsonResponse(401, { error: { code: 'SESSION_EXPIRED', message: 'Sign in.', details: [] } });
    const lost = vi.fn();
    mount(read === 'status' ? ended : {}, read === 'unlocks' ? ended : {}, undefined, lost);
    await waitFor(() => expect(lost).toHaveBeenCalledOnce());
  });

  it('neither reads nor mentions the unlocks without the right to read the configuration', async () => {
    const mock = mount({}, { unlocks: [unlock('198.51.100.1', 60)] }, ['status.read']);
    expect(await screen.findByText('The last Update succeeded.')).toBeInTheDocument();
    expect(mock.mock.calls.some(([url]) => String(url).includes('unlocks'))).toBe(false);
    expect(screen.queryByText(/unlock/i)).toBeNull();
  });

  it('shows the unlocks alone without the right to read the status', async () => {
    const mock = mount({}, { unlocks: [unlock('198.51.100.1', 60)] }, ['configuration.read']);
    expect(await screen.findByRole('link', { name: '1 address is unlocked' })).toBeInTheDocument();
    expect(mock.mock.calls.some(([url]) => String(url).includes('status'))).toBe(false);
    cleanup();
    mount({}, {}, ['configuration.read']);
    expect(await screen.findByText('No address is unlocked.')).toBeInTheDocument();
  });
});
