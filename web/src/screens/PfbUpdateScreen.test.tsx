import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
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
  waiting: true, applyPending: false, nextUpdate: '2026-12-21T08:15:00Z', nextScheduled: '2026-12-22T00:00:00Z', lists: [],
  failures: [
    { id: 'ipl_1', name: 'Drop', family: 'ipv4', feed: 'drop', since: '2026-12-21T07:00:00Z', reason: { message: 'fallback', key: 'pfblockerng.failed.hostUnknown' }, oldSource: false },
    { id: '', name: '', family: '', feed: '', since: null, reason: null, oldSource: false },
  ],
};

function renderUpdate(caps = allCaps) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<MemoryRouter><PfbUpdateScreen api={api} session={session(caps)} onSessionLost={vi.fn()} /></MemoryRouter>);
}

describe('PfbUpdateScreen', () => {
  beforeEach(() => setTimeZone('UTC'));
  afterEach(() => vi.unstubAllGlobals());

  it('shows the last Update, why a change waits, the schedule and the failures', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    renderUpdate();
    expect(await screen.findByText('Last Update: requested, started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    expect(screen.getByText('Succeeded')).toBeInTheDocument();
    expect(screen.getByText('Outpost is not running')).toBeInTheDocument();
    expect(screen.getByText(/The next Update to change that is at 2026-12-21 08:15/)).toBeInTheDocument();
    expect(screen.getByText('Scheduled Updates are on, counted from Sunday at 00:00.')).toBeInTheDocument();
    const rows = within(screen.getByRole('table', { name: 'Failures' })).getAllByRole('row').slice(1);
    expect(rows[0].textContent).toContain('Drop (IPv4)');
    expect(rows[0].textContent).toContain('The name of the server did not resolve.');
    expect(rows[1].textContent).toContain('Data that all lists use');
    expect(rows[1].textContent).toContain('No reason is known.');
  });

  it('explains a refused Update now', async () => {
    fetchRoutes({
      '/api/v1/pfblockerng/status': status,
      'POST /api/v1/pfblockerng/update': jsonResponse(409, { error: { code: 'UPDATE_RUNS', message: 'fallback', key: 'api.pfblockerng.runs' } }),
    });
    renderUpdate();
    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));
    expect(await screen.findByText('An Update is running already.')).toBeInTheDocument();
  });

  it('holds Update now while an apply awaits its confirmation, and says why', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, applyPending: true, nextUpdate: null } });
    renderUpdate();
    expect(await screen.findByRole('button', { name: 'Update now' })).toBeDisabled();
    expect(screen.getByText(/Not while an apply waits for its confirmation/)).toBeInTheDocument();
    expect(screen.getByText('An apply waits for its confirmation. The lists are updated once it is confirmed.')).toBeInTheDocument();
  });

  it('says pfBlockerNG is off, and shows a reader of the status no button', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, enabled: false, update: null, failures: [] } });
    renderUpdate(['status.read']);
    expect(await screen.findByText('pfBlockerNG is not running')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update now' })).toBeNull();
    expect(screen.queryByText('Schedule')).toBeNull();
  });
});

describe('PfbGeneralScreen', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('saves the schedule over the saved settings, keeping the rest', async () => {
    const saved = { place: 'ownFirst', combined: ['deny'], scheduledUpdates: true, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true,
      proxy: { url: 'http://proxy:3128', password: { secret: 'pfb_proxy_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' } } };
    let body: unknown;
    fetchRoutes({
      '/api/v1/config/pfblockerng/ipSettings': { value: saved, version: '2' },
      'PUT /api/v1/config/pfblockerng/ipSettings': (init: RequestInit) => { body = JSON.parse(String(init.body)); return jsonResponse(200, { value: saved, version: '3' }); },
    });
    const api = new ApiClient('');
    api.setCSRFToken('csrf');
    const onSaved = vi.fn();
    render(<MemoryRouter><PfbGeneralScreen api={api} session={session(allCaps)} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
    fireEvent.change(await screen.findByRole('combobox', { name: 'Hour' }), { target: { value: '5' } });
    fireEvent.click(screen.getByRole('switch', { name: /Apply window/ }));
    fireEvent.change(screen.getByRole('combobox', { name: /Failed downloads per day/ }), { target: { value: '3' } });
    fireEvent.change(screen.getByRole('textbox', { name: /Allowed private servers/ }), { target: { value: '192.0.2.9\n10.0.0.0/8' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual({
      place: 'ownFirst', combined: ['deny'], scheduledUpdates: true, updateAt: { weekday: 7, hour: 5, minute: 0 }, applyWindow: '00:00-06:00', maxFailures: 3,
      checkText: false, blockPrivateHosts: true, allowedHosts: ['192.0.2.9', '10.0.0.0/8'], proxy: { url: 'http://proxy:3128', password: {} },
    });
  });

  it('shows a viewer the settings without a save', async () => {
    fetchRoutes({});
    const api = new ApiClient('');
    render(<MemoryRouter><PfbGeneralScreen api={api} session={session(['configuration.read'])} onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
    expect(await screen.findByText('You can see these settings but not change them.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
    expect(screen.getByRole('switch', { name: /Scheduled Updates/ })).toBeChecked();
  });
});
