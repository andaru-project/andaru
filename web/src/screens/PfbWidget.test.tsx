import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { PfbStatus, PfbUnlocks } from '../pfblockerng';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { act, render, screen } from '../test/render';
import { setTimeZone } from '../timezone';
import { PfbWidget } from './PfbWidget';

const status: PfbStatus = {
  enabled: true, core: true, outpost: true, updating: false,
  update: { trigger: 'scheduled', startedAt: '2026-12-21T08:00:00Z', finishedAt: '2026-12-21T08:01:00Z', result: 'success' },
  waiting: false, applyPending: false, nextUpdate: null, nextScheduled: '2026-12-22T00:00:00Z', lists: [], feeds: [], failures: [],
};
const failure = (id: string) => ({ kind: 'feed', id, name: id, family: 'ipv4', since: '2026-12-21T07:00:00Z', reason: null }) as const;
const unlock = (address: string, remainingSeconds: number) => ({ address, expiresAt: '', remainingSeconds, lists: [] });

function mount(s: Partial<PfbStatus> | (() => Response), unlocks: Partial<PfbUnlocks> | (() => Response) = {}, capabilities = ['status.read', 'configuration.read']) {
  const mock = fetchRoutes({
    '/api/v1/pfblockerng/status': typeof s === 'function' ? s : () => jsonResponse(200, { ...status, ...s }),
    '/api/v1/pfblockerng/unlocks': typeof unlocks === 'function' ? unlocks : () => jsonResponse(200, { enabled: true, queued: false, unlocks: [], ...unlocks }),
  });
  render(<MemoryRouter><PfbWidget api={new ApiClient('csrf')} session={session(capabilities)} onSessionLost={vi.fn()} /></MemoryRouter>);
  return mock;
}

describe('PfbWidget', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.useRealTimers());

  it('says how the last Update ended, and nothing of failures or unlocks while there are none', async () => {
    mount({});
    expect(await screen.findByText('The last Update succeeded.')).toBeInTheDocument();
    expect(screen.getByText('Started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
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

  it('says how long each unlock lasts, and drops one that ended', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let open = [unlock('198.51.100.1', 65), unlock('198.51.100.2', 299), unlock('2001:db8::1', 86399)];
    mount({}, () => jsonResponse(200, { enabled: true, queued: false, unlocks: open }));
    expect(await screen.findByRole('link', { name: '3 addresses are unlocked' })).toHaveAttribute('href', '/pfblockerng/ip?tab=general#pfb-unlocks');
    expect(screen.getAllByRole('listitem').map((e) => e.textContent)).toEqual(['198.51.100.11 minute left', '198.51.100.24 minutes left', '2001:db8::123 hours left']);
    await act(async () => { await vi.advanceTimersByTimeAsync(8_000); });
    expect(screen.getAllByRole('listitem')[0]).toHaveTextContent(/5\d seconds left$/);
    // Ending one stays on the page of the unlocks.
    expect(screen.queryByRole('button')).toBeNull();
    open = open.slice(2);
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(await screen.findByRole('link', { name: '1 address is unlocked' })).toBeInTheDocument();
    expect(screen.queryByText('198.51.100.1')).toBeNull();
  });

  it('says that the last change of the unlocks is not finished, also when none is left', async () => {
    mount({}, { queued: true });
    expect(await screen.findByRole('link', { name: 'Temporary unlocks' })).toBeInTheDocument();
    expect(screen.getByText('The last change is not finished')).toBeInTheDocument();
  });

  it('neither reads nor mentions the unlocks without the right to read the configuration', async () => {
    const mock = mount({}, { unlocks: [unlock('198.51.100.1', 60)] }, ['status.read']);
    expect(await screen.findByText('The last Update succeeded.')).toBeInTheDocument();
    expect(mock.mock.calls.some(([url]) => String(url).includes('unlocks'))).toBe(false);
    expect(screen.queryByText(/unlock/i)).toBeNull();
  });
});
