import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { PfbUnlock, PfbUnlocks } from '../pfblockerng';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render } from '../test/render';
import { UnlocksSection } from './PfbUnlocks';

const path = '/api/v1/pfblockerng/unlocks';
const list = (n: number) => ({ id: `ipl_${n}`, name: `List${n}` });
const one: PfbUnlock = { address: '192.0.2.1', expiresAt: '2026-12-20T10:10:00Z', remainingSeconds: 299, lists: [list(1), list(2)] };
const view = (unlocks: PfbUnlock[], more: Partial<PfbUnlocks> = {}): PfbUnlocks => ({ enabled: true, queued: false, unlocks, ...more });
const failure = (status: number, code: string, message: string) => () => jsonResponse(status, { error: { code, message } });

function show(canChange = true, onSessionLost = vi.fn()) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  return render(<UnlocksSection shown api={api} canChange={canChange} onSessionLost={onSessionLost} />);
}

const sent = (fetch: ReturnType<typeof fetchRoutes>, method: string) => fetch.mock.calls.filter(([, init]) => init?.method === method).map(([url, init]) => `${String(url)} ${String(init?.body ?? '')}`);

describe('UnlocksSection', () => {
  beforeEach(() => { vi.useFakeTimers({ shouldAdvanceTime: false, toFake: ['setInterval', 'clearInterval', 'performance'] }); });
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

  it('unlocks the address for the time chosen, five minutes at first, and shows it with its lists and time left', async () => {
    let held = view([]);
    const fetch = fetchRoutes({
      [path]: () => jsonResponse(200, held),
      [`POST ${path}`]: () => { held = view([one]); return jsonResponse(200, { queued: false }); },
    });
    show();
    expect(await screen.findByText('No address is unlocked.')).toBeInTheDocument();
    expect(screen.getByText(/create or edit a group with the action Exempt/)).toBeInTheDocument();
    expect(screen.getByLabelText('For')).toHaveDisplayValue('5 minutes');
    fireEvent.change(screen.getByLabelText('Blocked address'), { target: { value: ' 192.0.2.1 ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Unlock now' }));
    const row = (await screen.findByText('192.0.2.1')).closest('tr')!;
    expect(sent(fetch, 'POST')).toEqual([`${path} {"address":"192.0.2.1","duration":"5m"}`]);
    expect(within(row).getByText('List1 and List2')).toBeInTheDocument();
    expect(within(row).getByText('4:59')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Blocked address')).toHaveValue(''));
    await act(() => vi.advanceTimersByTimeAsync(2000));
    expect(within(row).getByText('4:57')).toBeInTheDocument();
  });

  it('counts hours too, cuts long names short, and says when no group is known', async () => {
    fetchRoutes({ [path]: view([{ ...one, remainingSeconds: 86399, lists: [1, 2, 3, 4, 5, 6, 7].map(list) }, { address: '2001:db8::1', lists: null } as unknown as PfbUnlock]) });
    show();
    expect(await screen.findByText('23:59:59')).toBeInTheDocument();
    expect(screen.getByText('List1, List2, List3, List4, List5 and 2 more')).toBeInTheDocument();
    expect(within(screen.getByText('2001:db8::1').closest('tr')!).getByText('A group that is off, gone or now Exempt')).toBeInTheDocument();
    expect(screen.getByText('0:00')).toBeInTheDocument();
  });

  it('shows a refusal of the address at its field, keeps what was typed, and any other failure above the table', async () => {
    let answer = failure(409, 'CUSTOM_SOURCE', 'It is in a Custom List of: List2.');
    const fetch = fetchRoutes({ [path]: view([]), [`POST ${path}`]: () => answer() });
    show();
    const field = await screen.findByLabelText('Blocked address');
    fireEvent.click(screen.getByRole('button', { name: 'Unlock now' }));
    expect(await screen.findByText('Enter the address to unlock.')).toBeInTheDocument();
    expect(field).toHaveFocus();
    expect(sent(fetch, 'POST')).toEqual([]);
    fireEvent.change(field, { target: { value: '192.0.2.9' } });
    fireEvent.change(screen.getByLabelText('For'), { target: { value: '24h' } });
    expect(screen.queryByText('Enter the address to unlock.')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Unlock now' }));
    expect(await screen.findByText('It is in a Custom List of: List2.')).toBeInTheDocument();
    expect(field).toHaveAccessibleDescription('It is in a Custom List of: List2.');
    expect(field).toHaveValue('192.0.2.9');
    expect(screen.getByLabelText('For')).toHaveDisplayValue('24 hours');
    expect(screen.getByRole('alert')).toHaveTextContent(/^It is in a Custom List of: List2\.$/);
    answer = failure(503, 'PFBLOCKERNG_UNAVAILABLE', 'pfBlockerNG did not answer.');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock now' })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Unlock now' }));
    expect(await screen.findByText('pfBlockerNG did not answer.')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('The change may not have happenedpfBlockerNG did not answer.');
    expect(field).toHaveValue('192.0.2.9');
    answer = () => jsonResponse(200, { queued: false });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock now' })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Unlock now' }));
    await waitFor(() => expect(field).toHaveValue(''));
    expect(screen.getByLabelText('For')).toHaveDisplayValue('5 minutes');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('blocks an address again, also one whose unlock has just ended', async () => {
    let held = view([one, { ...one, address: '2001:db8::1' }]);
    let answer = () => { held = view([one]); return jsonResponse(200, { queued: false }); };
    const fetch = fetchRoutes({ [path]: () => jsonResponse(200, held), [`DELETE ${path}`]: () => answer() });
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Block again: 2001:db8::1' }));
    await waitFor(() => expect(screen.queryByText('2001:db8::1')).toBeNull());
    expect(sent(fetch, 'DELETE')).toEqual([`${path}/2001%3Adb8%3A%3A1 `]);
    answer = () => { held = view([]); return failure(404, 'NOT_UNLOCKED', '192.0.2.1 is no longer unlocked.')(); };
    await waitFor(() => expect(screen.getByRole('button', { name: 'Block again: 192.0.2.1' })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Block again: 192.0.2.1' }));
    expect(await screen.findByText('No address is unlocked.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('says that the last change is not finished, and reads again by itself until it does not', async () => {
    let held = view([one], { queued: true });
    fetchRoutes({ [path]: () => jsonResponse(200, held) });
    show();
    expect(await screen.findByText('The last change is not finished')).toBeInTheDocument();
    held = view([one]);
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    await waitFor(() => expect(screen.queryByText('The last change is not finished')).toBeNull());
  });

  it('offers nothing while no group is on, and to a viewer only the table', async () => {
    fetchRoutes({ [path]: view([], { enabled: false }) });
    const { unmount } = show();
    expect(await screen.findByText(/No IP group is on in the running configuration/)).toBeInTheDocument();
    expect(screen.queryByRole('button')).toBeNull();
    unmount();
    fetchRoutes({ [path]: view([one]) });
    show(false);
    expect(await screen.findByText('192.0.2.1')).toBeInTheDocument();
    expect(screen.queryByRole('button')).toBeNull();
    expect(screen.queryByText(/the action Exempt/)).toBeNull();
    expect(screen.queryByLabelText('Blocked address')).toBeNull();
  });

  it('cuts a long table short and says why nothing can be shown', async () => {
    fetchRoutes({ [path]: view(Array.from({ length: 23 }, (_, i) => ({ ...one, address: `192.0.2.${i}` }))) });
    const { unmount } = show();
    await screen.findByText('192.0.2.0');
    expect(screen.getAllByRole('row')).toHaveLength(21);
    fireEvent.click(screen.getByRole('button', { name: 'Show all 23' }));
    expect(screen.getAllByRole('row')).toHaveLength(24);
    unmount();
    fetchRoutes({ [path]: failure(503, 'PFBLOCKERNG_UNAVAILABLE', 'pfBlockerNG did not answer.') });
    show();
    expect(await screen.findByRole('alert')).toHaveTextContent('pfBlockerNG did not answer.');
    expect(screen.queryByText('No address is unlocked.')).toBeNull();
  });

  const reads = (fetch: ReturnType<typeof fetchRoutes>) => fetch.mock.calls.filter(([, init]) => !init?.method || init.method === 'GET').length;

  it('says one failure once: it reads again after a refusal, not when pfBlockerNG or the engine does not answer', async () => {
    let answer: () => Response | Error = failure(503, 'PFBLOCKERNG_UNAVAILABLE', 'pfBlockerNG did not answer.');
    const fetch = fetchRoutes({ [path]: view([]), [`POST ${path}`]: () => answer() });
    show();
    const field = await screen.findByLabelText('Blocked address');
    const send = async () => { fireEvent.click(screen.getByRole('button', { name: 'Unlock now' })); await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock now' })).toBeEnabled()); };
    fireEvent.change(field, { target: { value: '192.0.2.9' } });
    await send();
    expect(field).toHaveFocus();
    answer = () => new TypeError('network');
    await send();
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(reads(fetch)).toBe(1);
    answer = failure(409, 'LISTS_CHANGE', 'pfBlockerNG is changing its lists.');
    await send();
    expect(screen.getByRole('alert')).toHaveTextContent('pfBlockerNG is changing its lists.');
    expect(field).not.toHaveAccessibleDescription();
    expect(reads(fetch)).toBe(2);
  });

  it('leaves everything to the sign-in when the session has ended', async () => {
    const lost = vi.fn();
    const fetch = fetchRoutes({ [path]: view([one]), [`DELETE ${path}`]: failure(401, 'UNAUTHENTICATED', 'Sign in.') });
    show(true, lost);
    fireEvent.click(await screen.findByRole('button', { name: 'Block again: 192.0.2.1' }));
    await waitFor(() => expect(lost).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock now' })).toBeEnabled());
    expect(reads(fetch)).toBe(1);
    expect(screen.getByLabelText('Blocked address')).not.toHaveFocus();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it.each(['INVALID_ADDRESS', 'NOT_BLOCKED'])('shows %s at the field', async (code) => {
    fetchRoutes({ [path]: view([]), [`POST ${path}`]: failure(409, code, 'Not this one.') });
    show();
    const field = await screen.findByLabelText('Blocked address');
    fireEvent.change(field, { target: { value: '192.0.2.9' } });
    fireEvent.click(screen.getByRole('button', { name: 'Unlock now' }));
    await waitFor(() => expect(field).toHaveAccessibleDescription('Not this one.'));
  });

  it('sends once, and holds the address and the time until the answer', async () => {
    let done: (response: Response) => void = () => {};
    const fetch = fetchRoutes({ [path]: view([]), [`POST ${path}`]: () => new Promise<Response>((resolve) => { done = resolve; }) });
    show();
    const field = await screen.findByLabelText('Blocked address');
    fireEvent.change(field, { target: { value: '192.0.2.1' } });
    fireEvent.change(screen.getByLabelText('For'), { target: { value: '1h' } });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.type(field, '{Enter}');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock now' })).toBeDisabled());
    await user.type(field, '{Enter}');
    expect(field).toHaveAttribute('readonly');
    expect(screen.getByLabelText('For')).toBeDisabled();
    done(jsonResponse(200, { queued: false }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock now' })).toBeEnabled());
    expect(sent(fetch, 'POST')).toHaveLength(1);
    await waitFor(() => expect(field).toHaveValue(''));
    expect(field).not.toHaveAttribute('readonly');
    expect(screen.getByLabelText('For')).toBeEnabled();
  });

  it('shows a refused end of an unlock above the table, not at the field', async () => {
    fetchRoutes({ [path]: view([one]), [`DELETE ${path}/192.0.2.1`]: failure(409, 'LISTS_CHANGE', 'Not finished.') });
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Block again: 192.0.2.1' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Not finished.');
    expect(screen.getByLabelText('Blocked address')).not.toHaveAttribute('aria-invalid', 'true');
  });

  it('sends no unlock while another change is sent', async () => {
    let done: (response: Response) => void = () => {};
    const fetch = fetchRoutes({ [path]: view([one]), [`DELETE ${path}/192.0.2.1`]: () => new Promise<Response>((resolve) => { done = resolve; }) });
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Block again: 192.0.2.1' }));
    await waitFor(() => expect(sent(fetch, 'DELETE')).toHaveLength(1));
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    expect(screen.getByRole('button', { name: 'Block again: 192.0.2.1' })).toBeDisabled();
    await user.type(screen.getByLabelText('Blocked address'), '192.0.2.2{Enter}');
    act(() => screen.getByLabelText('For').focus());
    done(jsonResponse(200, { queued: false }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock now' })).toBeEnabled());
    expect(sent(fetch, 'POST')).toHaveLength(0);
    expect(screen.getByLabelText('For')).toHaveFocus();
  });

  it('takes odd answers, and does not say that nothing is unlocked while the read fails', async () => {
    let answer: () => Response = () => jsonResponse(200, { enabled: true, queued: false, unlocks: null });
    fetchRoutes({ [path]: () => answer() });
    const { unmount } = show();
    expect(await screen.findByText('No address is unlocked.')).toBeInTheDocument();
    answer = failure(503, 'PFBLOCKERNG_UNAVAILABLE', 'pfBlockerNG did not answer.');
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(await screen.findByRole('alert')).toHaveTextContent('pfBlockerNG did not answer.');
    expect(screen.queryByText('No address is unlocked.')).toBeNull();
    unmount();
    answer = () => jsonResponse(200, { enabled: true, queued: false, unlocks: [null, { expiresAt: '' }, { ...one, lists: [{ id: 'ipl_1' }, null] }] });
    show();
    expect(await screen.findByText('A group that is off, gone or now Exempt')).toBeInTheDocument();
    expect(screen.getAllByRole('row')).toHaveLength(2);
  });

  it('reads again when it is shown again, also while a read from before is still out', async () => {
    const fetch = fetchRoutes({ [path]: () => new Promise<Response>(() => {}) });
    const [api, onSessionLost] = [new ApiClient(''), vi.fn()];
    const section = (shown: boolean) => <UnlocksSection shown={shown} api={api} canChange onSessionLost={onSessionLost} />;
    const { rerender } = render(section(true));
    rerender(section(false));
    expect(fetch).toHaveBeenCalledTimes(1);
    rerender(section(true));
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});
