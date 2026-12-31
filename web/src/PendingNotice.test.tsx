import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import { ApiClient } from './api';
import { clock, loadChangeState, type ChangeState } from './changes';
import { PendingNotice } from './PendingNotice';
import { fetchRoutes, jsonResponse } from './test/fetch';
import { apply, pointers, session } from './test/fixtures';
import { act, render, screen } from './test/render';
import type { Session } from './types';

const admin = session(['configuration.read', 'configuration.apply', 'configuration.confirm']);

function notice(state: ChangeState, who: Session = admin, onChanged = vi.fn()) {
  return <MemoryRouter><PendingNotice api={new ApiClient('csrf')} session={who} state={state} onChanged={onChanged} onSessionLost={vi.fn()} /></MemoryRouter>;
}

const awaiting = (deadline: string, id = '2'): ChangeState => ({ applies: { pointers: { ...pointers, live: id, pending: id }, unapplied: false, items: [apply({ id, state: 'awaiting_confirmation', deadline })] }, head: '3' });

afterEach(() => vi.useRealTimers());

it('says saved changes are not applied when the engine reports unapplied changes', () => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: true, items: [apply({})] }, head: '4' }));
  expect(screen.getByRole('status', { name: 'Saved changes are not applied yet' })).toHaveTextContent('Saved changes are not applied yet');
  // Drawn as a button, which styles.css makes 44 px high on a phone.
  const review = screen.getByRole('link', { name: 'Review and apply' });
  expect(review).toHaveAttribute('href', '/changes');
  expect(review).toHaveClass('mantine-Button-root');
});

// The page is open to every account that may read the configuration; it holds back Apply by itself.
it('shows the way to the changes to an account that may not apply', () => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: true, items: [apply({})] }, head: '4' }, session(['configuration.read', 'configuration.confirm'])));
  expect(screen.getByRole('status')).toHaveTextContent('Saved changes are not applied yet');
  expect(screen.getByRole('link', { name: 'Review changes' })).toHaveAttribute('href', '/changes');
});

it('trusts applies.unapplied even when head is not newer than the newest apply (e.g. boot fallback)', () => {
  // Apply 2 of version 5 is confirmed, but a boot fell back to apply 1 of version 3.
  render(notice({ applies: { pointers: { ...pointers, confirmed: '2', live: '1' }, unapplied: true, items: [apply({ id: '2', savedVersion: '5' }), apply({})] }, head: '5' }));
  expect(screen.getByRole('status')).toHaveTextContent('Saved changes are not applied yet');
});

it('says nothing when a newer saved version takes effect without an apply', () => {
  // Saving a notification channel advances the saved head without leaving anything unapplied.
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: false, items: [apply({})] }, head: '4' }));
  expect(screen.queryByRole('status')).not.toBeInTheDocument();
});

it('says nothing when the live generation runs the saved head', () => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: false, items: [apply({})] }, head: '3' }));
  expect(screen.queryByRole('status')).not.toBeInTheDocument();
});

it('says an apply is activating, with nothing to act on', () => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: true, items: [apply({ id: '2', savedVersion: '4', state: 'activating' }), apply({})] }, head: '4' }));
  expect(screen.getByRole('status')).toHaveTextContent('Applying saved version 4…');
  expect(screen.queryByRole('link')).not.toBeInTheDocument();
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});

// The browser's clocks, the wall clock and performance.now(), and the countdown's interval, from a fixed instant.
const faked = { now: new Date('2026-11-21T10:00:00Z'), toFake: ['Date', 'performance', 'setInterval', 'clearInterval'] as Array<'Date' | 'performance' | 'setInterval' | 'clearInterval'> };
// The firewall's time of day when its window has 90 seconds left.
const deadline = '2026-11-21T10:01:30Z';

// answered is the change state as the shell holds it once the engine answered that an apply has remainingSeconds left,
// flight milliseconds after it was asked.
function answered(remainingSeconds: number, flight = 0) {
  fetchRoutes({
    '/api/v1/applies': () => {
      if (flight) vi.advanceTimersByTime(flight);
      return jsonResponse(200, { ...awaiting(deadline).applies, items: [apply({ id: '2', state: 'awaiting_confirmation', deadline, remainingSeconds })] });
    },
    '/api/v1/versions': { items: [{ id: '3' }] },
  });
  return loadChangeState(new ApiClient('csrf'));
}

it.each([
  ['the same as', '2026-11-21T10:00:00Z'], ['an hour ahead of', '2026-11-21T11:00:00Z'], ['an hour behind', '2026-11-21T09:00:00Z'],
])("counts down from the engine's time left with the browser's clock %s the firewall's", async (_, browser) => {
  vi.useFakeTimers({ ...faked, now: new Date(browser) });
  render(notice(await answered(90)));

  expect(screen.getByRole('status')).toHaveTextContent(`Applied, awaiting confirmation: rolls back at ${clock(deadline)}`);
  expect(screen.getByText('1:30 left')).toBeInTheDocument();
  act(() => { vi.advanceTimersByTime(1000); });
  expect(screen.getByText('1:29 left')).toBeInTheDocument();
  // The browser's clock is corrected meanwhile.
  vi.setSystemTime(new Date('2026-11-21T10:30:00Z'));
  act(() => { vi.advanceTimersByTime(1000); });
  expect(screen.getByText('1:28 left')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled();
  act(() => { vi.advanceTimersByTime(90_000); });
  expect(screen.getByText('0:00 left')).toBeInTheDocument();
  // The engine confirms nothing after the window.
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeEnabled();
});

it('counts down again from each fresh answer, also one that says the same time left', async () => {
  vi.useFakeTimers(faked);
  const { rerender } = render(notice(await answered(90)));
  act(() => { vi.advanceTimersByTime(5000); });
  expect(screen.getByText('1:25 left')).toBeInTheDocument();
  rerender(notice(await answered(90)));
  expect(screen.getByText('1:30 left')).toBeInTheDocument();
  act(() => { vi.advanceTimersByTime(1000); });
  expect(screen.getByText('1:29 left')).toBeInTheDocument();
});

it('counts from when the applies were asked for, so a slow answer never shows time that is not left', async () => {
  vi.useFakeTimers(faked);
  render(notice(await answered(90, 2000)));
  expect(screen.getByText('1:28 left')).toBeInTheDocument();
});

it('counts from when the applies were read, not from when it is shown, and rounds the time left down', async () => {
  vi.useFakeTimers(faked);
  const consoleError = vi.spyOn(console, 'error');
  const state = await answered(90);
  vi.advanceTimersByTime(30_001);
  render(notice(state));
  expect(screen.getByText('0:59 left')).toBeInTheDocument();
  expect(consoleError).not.toHaveBeenCalled();
});

it('offers Confirm and Roll back while an apply awaits confirmation', async () => {
  const fetchMock = fetchRoutes({ 'POST /api/v1/applies/2/confirmation': apply({ id: '2', state: 'confirmed' }) });
  const onChanged = vi.fn();
  render(notice(awaiting(deadline), admin, onChanged));

  expect(screen.getByRole('button', { name: 'Roll back' })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Review and apply' })).toHaveAttribute('href', '/changes');
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(fetchMock).toHaveBeenCalledWith('/api/v1/applies/2/confirmation', expect.objectContaining({ method: 'POST' }));
  expect(onChanged).toHaveBeenCalled();
});

it('disables Confirm and Roll back while a request runs', async () => {
  let answer: (response: Response) => void = () => {};
  fetchRoutes({ 'POST /api/v1/applies/2/rollback': () => new Promise<Response>((resolve) => { answer = resolve; }) });
  render(notice(awaiting('2026-11-21T12:00:00Z')));

  await userEvent.click(screen.getByRole('button', { name: 'Roll back' }));
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeDisabled();
  await act(async () => { answer(jsonResponse(200, apply({ id: '2', state: 'rolled_back' }))); });
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled();
});

it('offers Confirm for the next apply while a request for the one before it hangs', async () => {
  let fail: (error: Error) => void = () => {};
  fetchRoutes({
    'POST /api/v1/applies/2/rollback': () => new Promise<Response>((_, reject) => { fail = reject; }),
    'POST /api/v1/applies/3/confirmation': () => jsonResponse(409, { error: { code: 'APPLY_NOT_AWAITING', message: 'English.', key: 'api.apply.windowEnded', params: { id: 3 } } }),
  });
  const { rerender } = render(notice(awaiting('2026-11-21T12:00:00Z')));
  await userEvent.click(screen.getByRole('button', { name: 'Roll back' }));
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled();
  rerender(notice(awaiting('2026-11-21T12:10:00Z', '3')));
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('The time to confirm apply 3 has ended; it is being rolled back.')).toBeInTheDocument();
  // What becomes of the first request does not take that away.
  await act(async () => { fail(new TypeError('Failed to fetch')); });
  expect(screen.getByText('The time to confirm apply 3 has ended; it is being rolled back.')).toBeInTheDocument();
});

it('drops an error once the notice shows another apply', async () => {
  fetchRoutes({ 'POST /api/v1/applies/2/confirmation': () => jsonResponse(409, { error: { code: 'APPLY_NOT_AWAITING', message: 'English.', key: 'api.apply.windowEnded', params: { id: 2 } } }) });
  const { rerender } = render(notice(awaiting('2026-11-21T12:00:00Z')));

  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('The time to confirm apply 2 has ended; it is being rolled back.')).toBeInTheDocument();
  rerender(notice(awaiting('2026-11-21T12:10:00Z', '3')));
  expect(screen.queryByText('The time to confirm apply 2 has ended; it is being rolled back.')).not.toBeInTheDocument();
});

it('hides Confirm without configuration.confirm', () => {
  render(notice(awaiting('2026-11-21T12:00:00Z'), session(['configuration.read', 'configuration.apply'])));
  expect(screen.queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeInTheDocument();
});

it('hides Roll back without configuration.apply', () => {
  render(notice(awaiting('2026-11-21T12:00:00Z'), session(['configuration.read', 'configuration.confirm'])));
  expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Roll back' })).not.toBeInTheDocument();
});

it('shows a reader when an awaited confirmation ends, without Confirm and Roll back', () => {
  render(notice(awaiting('2026-11-21T12:00:00Z'), session(['configuration.read'])));
  expect(screen.getByRole('status')).toHaveTextContent(`Applied, awaiting confirmation: rolls back at ${clock('2026-11-21T12:00:00Z')}`);
  expect(screen.getByRole('link', { name: 'Review changes' })).toHaveAttribute('href', '/changes');
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});

it.each([
  ['failed', 'The last apply failed'],
  ['rolled_back', 'The last apply was rolled back'],
] as const)('reports a %s apply while nothing newer is saved', (state, title) => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: true, items: [apply({ id: '2', savedVersion: '4', state }), apply({})] }, head: '4' }));
  expect(screen.getByRole('status')).toHaveTextContent(title);
  expect(screen.getByRole('link', { name: 'See its details' })).toHaveAttribute('href', '/changes');
});

it.each([[undefined, 'red'], [{ message: 'fallback', key: 'generation.requested' }, 'blue']] as const)('shows a rollback for the reason %o in %s', (reason, color) => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: true, items: [apply({ id: '2', savedVersion: '4', state: 'rolled_back', reason }), apply({})] }, head: '4' }));
  expect(screen.getByRole('status').getAttribute('style')).toContain(`--mantine-color-${color}-light`);
});

it('moves on from a failed apply to unapplied changes once something newer needing apply is saved', () => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: true, items: [apply({ id: '2', savedVersion: '4', state: 'failed' }), apply({})] }, head: '5' }));
  expect(screen.getByRole('status')).toHaveTextContent('Saved changes are not applied yet');
});

it('clears a failed apply notice without showing unapplied changes when a newer save leaves nothing unapplied', () => {
  render(notice({ applies: { pointers: { ...pointers, live: '1' }, unapplied: false, items: [apply({ id: '2', savedVersion: '4', state: 'failed' }), apply({})] }, head: '5' }));
  expect(screen.queryByRole('status')).not.toBeInTheDocument();
});
