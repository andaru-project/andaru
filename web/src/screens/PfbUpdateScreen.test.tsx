import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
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
    // A failure open since before this Update still stands after it.
    expect(screen.getByText('Ended, with failures')).toBeInTheDocument();
    // Only the part that is down is named, with what it does.
    expect(screen.getByText('Outpost is not running')).toBeInTheDocument();
    expect(screen.getByText(/Outpost puts the lists into the firewall's sets/)).toBeInTheDocument();
    expect(screen.queryByText(/Core is/)).toBeNull();
    expect(screen.queryByText('Running')).toBeNull();
    expect(screen.getByText(/The engine asks for the Update that changes that at 2026-12-21 08:15/)).toBeInTheDocument();
    expect(screen.getByText('Scheduled Updates next look for lists that are due at 2026-12-22 00:00:00 +00:00.')).toBeInTheDocument();
    expect(screen.getByText('Scheduled Updates are on, counted from Sunday at 00:00.')).toBeInTheDocument();
    expect(screen.getByText(/As saved: a change to it takes effect once applied/)).toBeInTheDocument();
    const rows = within(screen.getByRole('table', { name: 'Failures' })).getAllByRole('row').slice(1);
    expect(rows[0].textContent).toContain('Drop (IPv4)');
    expect(rows[0].textContent).toContain('The name of the server did not resolve.');
    expect(rows[1].textContent).toContain('Data that all lists use');
    expect(rows[1].textContent).toContain('No reason is known.');
  });

  it('names the countries of a list that failed', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [{ ...status.failures[0], feed: '', countries: ['DE', 'BR'] }] } });
    renderUpdate();
    expect(await screen.findByText('Brazil and Germany')).toBeInTheDocument();
  });

  it('shows a dash for the feed of a failure that belongs to no list', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [{ ...status.failures[0], id: '', name: '', family: '', feed: '' }] } });
    renderUpdate();
    const row = (await screen.findByText('Data that all lists use')).closest('tr')!;
    expect(row.querySelector('[data-label="Feed or countries"]')!.textContent).toBe('—');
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
    const { unmount } = view;
    expect(screen.getByText('Running')).toBeInTheDocument();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, outpost: true, nextUpdate: null, update: { ...status.update!, result: 'skipped' } } });
    renderUpdate();
    expect(await screen.findByText('Put off')).toBeInTheDocument();
    expect(screen.getByText(/It is tried again/)).toBeInTheDocument();
    expect(screen.queryByText(/shortly|as soon as/)).toBeNull();
    expect(screen.getByText(/The engine asks for the Update at a quarter hour;/)).toBeInTheDocument();
  });

  it('does not say the lists are made from the settings in effect while one keeps its old source', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, waiting: false, failures: [{ ...status.failures[0], oldSource: true }] } });
    const { unmount } = renderUpdate();
    expect(await screen.findByRole('table', { name: 'Failures' })).toBeInTheDocument();
    expect(screen.queryByText('The lists are made from the settings in effect.')).toBeNull();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, waiting: false } });
    renderUpdate();
    expect(await screen.findByText('The lists are made from the settings in effect.')).toBeInTheDocument();
  });

  it('says no failure only while Core answers', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, core: false, failures: [] } });
    const { unmount } = renderUpdate();
    expect(await screen.findByText('Core is not running')).toBeInTheDocument();
    expect(screen.queryByText('No list or feed failed in the last Update that tried it.')).toBeNull();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [] } });
    renderUpdate();
    expect(await screen.findByText('No list or feed failed in the last Update that tried it.')).toBeInTheDocument();
  });

  it('names the combined list of a failure by its class', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, failures: [{ ...status.failures[0], id: '', name: 'deny', feed: '' }] } });
    renderUpdate();
    const rows = within(await screen.findByRole('table', { name: 'Failures' })).getAllByRole('row').slice(1);
    expect(rows[0].textContent).toContain('All pfBlockerNG deny lists (IPv4)');
  });

  it('offers Update now only to whom may change, and not while an Update runs', async () => {
    fetchRoutes({ '/api/v1/pfblockerng/status': status });
    const { unmount } = renderUpdate(['configuration.read', 'status.read']);
    expect(await screen.findByText('Last Update: requested, started 2026-12-21 08:00:00 +00:00')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update now' })).toBeNull();
    unmount();
    fetchRoutes({ '/api/v1/pfblockerng/status': { ...status, updating: true, update: { ...status.update!, finishedAt: null, result: undefined } } });
    renderUpdate();
    expect(await screen.findByRole('button', { name: 'Update now' })).toBeDisabled();
    expect(screen.getByText('Not while an Update runs.')).toBeInTheDocument();
  });

  it('tells somebody who may not read the state why there is none', async () => {
    fetchRoutes({});
    renderUpdate(['configuration.read']);
    expect(await screen.findByText(/You may not see the state of pfBlockerNG/)).toBeInTheDocument();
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
    fireEvent.click(screen.getByRole('switch', { name: /Apply window/ }));
    fireEvent.change(screen.getByRole('combobox', { name: /Failed downloads per day/ }), { target: { value: '3' } });
    fireEvent.change(screen.getByRole('textbox', { name: /Allowed private hosts/ }), { target: { value: '192.0.2.9\n10.0.0.0/8' } });
    fireEvent.click(screen.getByRole('switch', { name: /Check each download/ }));
    // A secret is sent as typed, spaces included.
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: ' pass ' } });
    fireEvent.change(screen.getByRole('textbox', { name: /^User name/ }), { target: { value: ' u ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(body).toEqual({
      place: 'ownFirst', combined: ['deny'], scheduledUpdates: true, updateAt: { weekday: 7, hour: 5, minute: 0 }, applyWindow: '00:00-06:00', maxFailures: 3,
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

  it('refuses an apply window shorter than a quarter hour, also over midnight, at its field', async () => {
    const put = vi.fn();
    fetchRoutes({ '/api/v1/config/pfblockerng/ipSettings': { value: general, version: '2' }, 'PUT /api/v1/config/pfblockerng/ipSettings': put });
    renderGeneral(allCaps);
    fireEvent.click(await screen.findByRole('switch', { name: /Apply window/ }));
    for (const [from, until] of [['00:00', '00:00'], ['23:55', '00:05']]) {
      fireEvent.change(screen.getByLabelText('From'), { target: { value: from } });
      fireEvent.change(screen.getByLabelText('Until'), { target: { value: until } });
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      expect(await screen.findByText(/The window needs at least 15 minutes/)).toBeInTheDocument();
      await waitFor(() => expect(screen.getByLabelText('From')).toHaveFocus());
    }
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
