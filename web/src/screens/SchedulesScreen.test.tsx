import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { act, render, screen, waitFor, within } from '../test/render';
import type { Session } from '../types';
import * as timezone from '../timezone';
import { SchedulesScreen } from './SchedulesScreen';

// Friday 22:30 in Amsterdam.
beforeEach(() => { vi.useFakeTimers({ now: new Date('2026-12-18T21:30:00Z'), toFake: ['Date'] }); });
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

const admin: Session = { account: { id: 'usr_1', login: 'admin', displayName: 'Administrator' }, capabilities: ['configuration.read', 'configuration.write'], csrfToken: 'csrf', expiresAt: '2026-12-29T00:00:00Z', idleTimeoutSeconds: 900 };
const night = { id: 'sch_night', name: 'School nights', description: 'No games', ranges: [{ weekdays: [5, 7], start: '22:00', end: '06:00' }] };
const work = { id: 'sch_work', name: 'Work', ranges: [{ weekdays: [1, 2, 3, 4, 5], start: '09:00', end: '17:00' }, { weekdays: [6], start: '00:00', end: '00:00' }] };
const list = (...items: object[]) => ({ state: 'saved', savedVersion: '5', items: items.map((value) => ({ value, version: '5' })) });
const config = (rules: object[] = [], policies: object[] = []) => ({ state: 'saved', savedVersion: '5', value: { links: [], segments: [], zones: [], rules, pfblockerng: { policies } } });
const clock = { value: { timeZone: 'Europe/Amsterdam' }, version: '4' };

function show(routes: Parameters<typeof fetchRoutes>[0] = {}, session = admin) {
  const fetch = fetchRoutes({ '/api/v1/config/schedules': list(work, night), '/api/v1/config/clock': clock, '/api/v1/config': config([{ id: 'rul_a', name: 'Games off', schedule: 'sch_night' }]), ...routes });
  const onSaved = vi.fn();
  render(<MemoryRouter><SchedulesScreen api={new ApiClient()} session={session} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
  return { fetch, onSaved };
}
const row = async (name: string) => (await screen.findByText(name)).closest('tr')!;
const sent = (fetch: ReturnType<typeof fetchRoutes>, method: string) => fetch.mock.calls.filter(([, init]) => init?.method === method).map(([path, init]) => ({ path, match: new Headers(init?.headers).get('If-Match'), body: init?.body ? JSON.parse(String(init.body)) as unknown : undefined }));

it('shows each Schedule with its times, whether it is active in the time zone, and the rules that use it', async () => {
  show();
  const first = await row('School nights');
  expect(first).toHaveTextContent('Fri, Sun 22:00–06:00 the next day');
  expect(within(first).getByText('Active')).toBeInTheDocument();
  expect(within(first).getByRole('link', { name: 'Rule Games off' })).toHaveAttribute('href', '/firewall/rules');
  const second = await row('Work');
  expect(second).toHaveTextContent('Mon–Fri 09:00–17:00');
  expect(second).toHaveTextContent('Sat, all day');
  expect(within(second).getByText('Not active')).toBeInTheDocument();
  expect(within(second).getByText('nothing')).toBeInTheDocument();
  expect(screen.getByText('Schedules follow Europe/Amsterdam, where it is now Friday 22:30.')).toBeInTheDocument();
});

it('looks again at the full minute', async () => {
  vi.useFakeTimers({ now: new Date('2026-12-19T04:59:30Z'), toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  show();
  const state = (text: string) => within(screen.getByText('School nights').closest('tr')!).getByText(text);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(state('Active')).toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(state('Not active')).toBeInTheDocument();
});

it('adds a Schedule past midnight, after it asked for what is missing', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ 'POST /api/v1/config/schedules': () => jsonResponse(201, { value: night, version: '6' }) });
  await user.click(await screen.findByRole('button', { name: 'Add schedule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add schedule' });
  await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
  expect(within(panel).getByText('Enter a name.')).toBeInTheDocument();
  expect(within(panel).getByText('Choose at least one day.')).toBeInTheDocument();
  expect(within(panel).getAllByText('Enter a time.')).toHaveLength(2);
  expect(sent(fetch, 'POST')).toEqual([]);
  expect(within(panel).getByText('The times are in the time zone Europe/Amsterdam.')).toBeInTheDocument();
  // The first field to correct takes the focus, which also scrolls to it.
  expect(within(panel).getByRole('textbox', { name: /Name/ })).toHaveFocus();
  await user.type(within(panel).getByRole('textbox', { name: /Name/ }), 'N');
  await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
  expect(within(panel).getByRole('checkbox', { name: 'Monday' })).toHaveFocus();
  expect(within(panel).getByRole('group', { name: 'Days on which it starts' })).toHaveAccessibleDescription('Choose at least one day.');

  await user.type(within(panel).getByRole('textbox', { name: /Name/ }), 'ights');
  await user.click(within(panel).getByRole('checkbox', { name: 'Sunday' }));
  await user.click(within(panel).getByRole('checkbox', { name: 'Monday' }));
  await user.type(within(panel).getByLabelText(/Start/), '21:00');
  await user.type(within(panel).getByLabelText(/End/), '07:00');
  expect(within(panel).getByText('Sun, Mon 21:00–07:00 the next day')).toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Add more times' }));
  const second = within(panel).getByRole('group', { name: 'Times 2' });
  expect(within(second).getByRole('group', { name: 'Days on which it starts' })).toBeInTheDocument();
  expect(within(second).getByText('Days on which it starts')).toBeInTheDocument();
  await user.click(within(second).getByRole('checkbox', { name: 'Saturday' }));
  await user.click(within(second).getByRole('switch', { name: 'All day' }));
  await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'POST')).toEqual([expect.objectContaining({ path: '/api/v1/config/schedules', body: { name: 'Nights', ranges: [{ weekdays: [1, 7], start: '21:00', end: '07:00' }, { weekdays: [6], start: '00:00', end: '00:00' }] } })]);
  expect(await screen.findByRole('status')).toHaveTextContent('The schedule Nights is saved.');
});

it('edits a Schedule against its version and shows a refusal beside its field', async () => {
  const user = userEvent.setup();
  const answers = [
    jsonResponse(400, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/name', message: 'Name already exists.' }] } }),
    jsonResponse(200, { value: night, version: '6' }),
  ];
  const { fetch, onSaved } = show({ 'PUT /api/v1/config/schedules/sch_night': () => answers.shift()! });
  await user.click(await screen.findByRole('button', { name: 'Edit the schedule School nights' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit School nights' });
  await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
  expect(await within(panel).findByText('Name already exists.')).toBeInTheDocument();
  expect(onSaved).not.toHaveBeenCalled();
  await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'PUT')[1]).toEqual({ path: '/api/v1/config/schedules/sch_night', match: '"sch_night.5"', body: { ...night, id: undefined } });
});

it('deletes a Schedule that no rule uses, and only such a one', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ 'DELETE /api/v1/config/schedules/sch_work': { savedVersion: '6' } });
  await user.click(await screen.findByRole('button', { name: 'Delete the schedule School nights' }));
  const used = await screen.findByRole('dialog', { name: 'Delete School nights?' });
  expect(used).toHaveTextContent('The firewall rule Games off uses this schedule.');
  expect(within(used).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
  await user.click(within(used).getAllByRole('button', { name: 'Close' }).at(-1)!);
  await user.click(await screen.findByRole('button', { name: 'Delete the schedule Work' }));
  await user.click(within(await screen.findByRole('dialog', { name: 'Delete Work?' })).getByRole('button', { name: 'Delete' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'DELETE')).toEqual([{ path: '/api/v1/config/schedules/sch_work', match: '"sch_work.5"', body: undefined }]);
});

it('asks for the time zone of a box that has none, and offers the browser\'s first', async () => {
  vi.spyOn(timezone, 'browserTimeZone').mockReturnValue('Europe/Lisbon');
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ '/api/v1/config/clock': { value: null, version: '0' }, 'PUT /api/v1/config/clock': { value: { timeZone: 'America/New_York' }, version: '6' } });
  expect(await screen.findByText('Schedules follow UTC, where it is now Friday 21:30.')).toBeInTheDocument();
  expect(screen.getByText('Set the time zone first. Until then, the times of every schedule are in UTC.')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Set time zone' }));
  const panel = await screen.findByRole('dialog', { name: 'Time zone' });
  const input = within(panel).getByRole('combobox', { name: 'Time zone' });
  expect(input).toHaveValue('Europe/Lisbon');
  await user.clear(input);
  await user.type(input, 'New_York');
  await user.click(await screen.findByRole('option', { name: 'America/New_York' }));
  await user.click(within(panel).getByRole('button', { name: 'Use this browser\'s: Europe/Lisbon' }));
  expect(input).toHaveValue('Europe/Lisbon');
  await user.clear(input);
  await user.type(input, 'New_York');
  await user.click(await screen.findByRole('option', { name: 'America/New_York' }));
  await user.click(within(panel).getByRole('button', { name: 'Save time zone' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(sent(fetch, 'PUT')).toEqual([{ path: '/api/v1/config/clock', match: '"clock.0"', body: { timeZone: 'America/New_York' } }]);
});

it('offers a reader no change', async () => {
  show({}, { ...admin, capabilities: ['configuration.read'] });
  await row('Work');
  expect(screen.queryAllByRole('button')).toEqual([]);
});

it('keeps the fields while a time passes midnight, and the times while All day is on', async () => {
  const user = userEvent.setup();
  show();
  await user.click(await screen.findByRole('button', { name: 'Add schedule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add schedule' });
  await user.type(within(panel).getByLabelText(/Start/), '00:00');
  await user.type(within(panel).getByLabelText(/End/), '00:00');
  expect(within(panel).getByRole('switch', { name: 'All day' })).not.toBeChecked();
  await user.clear(within(panel).getByLabelText(/End/));
  await user.type(within(panel).getByLabelText(/End/), '00:30');
  await user.click(within(panel).getByRole('switch', { name: 'All day' }));
  expect(within(panel).queryByLabelText(/Start/)).not.toBeInTheDocument();
  await user.click(within(panel).getByRole('switch', { name: 'All day' }));
  expect(within(panel).getByLabelText(/Start/)).toHaveValue('00:00');
  expect(within(panel).getByLabelText(/End/)).toHaveValue('00:30');
});

it('takes the errors of times away with them', async () => {
  const user = userEvent.setup();
  show();
  await user.click(await screen.findByRole('button', { name: 'Edit the schedule Work' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit Work' });
  await user.clear(within(panel).getByRole('textbox', { name: /Name/ }));
  await user.click(within(within(panel).getByRole('group', { name: 'Times 2' })).getByRole('checkbox', { name: 'Saturday' }));
  for (const day of ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']) await user.click(within(within(panel).getByRole('group', { name: 'Times 1' })).getByRole('checkbox', { name: day }));
  await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
  expect(within(panel).getAllByText('Choose at least one day.')).toHaveLength(2);
  await user.click(within(panel).getByRole('button', { name: 'Remove times 1' }));
  // The errors of the other fields stay, those of the second times with them.
  expect(within(panel).getByText('Choose at least one day.')).toBeInTheDocument();
  expect(within(panel).getByText('Enter a name.')).toBeInTheDocument();
  expect(within(panel).getByRole('switch', { name: 'All day' })).toBeChecked();
  expect(within(panel).queryByRole('button', { name: /^Remove times/ })).not.toBeInTheDocument();
});

it('leaves the next panel open when a save of a closed one is answered, and reports its refusal', async () => {
  const user = userEvent.setup();
  const answers: Array<(response: Response) => void> = [];
  const { onSaved } = show({ 'PUT /api/v1/config/schedules/sch_night': () => new Promise<Response>((resolve) => { answers.push(resolve); }) });
  const saveAndLeave = async () => {
    await user.click(await screen.findByRole('button', { name: 'Edit the schedule School nights' }));
    const panel = await screen.findByRole('dialog', { name: 'Edit School nights' });
    await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
    await user.click(within(panel).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit School nights' })).not.toBeInTheDocument());
  };
  await saveAndLeave();
  await user.click(await screen.findByRole('button', { name: 'Edit the schedule Work' }));
  const next = await screen.findByRole('dialog', { name: 'Edit Work' });
  await act(async () => { answers[0]!(jsonResponse(200, { value: night, version: '6' })); });
  await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
  expect(next).toBeInTheDocument();
  await user.click(within(next).getByRole('button', { name: 'Cancel' }));
  await saveAndLeave();
  await act(async () => { answers[1]!(jsonResponse(400, { error: { code: 'VALIDATION_FAILED', message: 'Name already exists.', details: [] } })); });
  expect(await screen.findByRole('alert')).toHaveTextContent('Name already exists.');
  expect(screen.queryByRole('status')).not.toBeInTheDocument();
  await saveAndLeave();
  await act(async () => { answers[2]!(jsonResponse(200, { value: night, version: '6' })); });
  expect(await screen.findByRole('status')).toHaveTextContent('is saved.');
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it('reads the Schedules again after a refusal, so the panel opens on what is saved', async () => {
  const user = userEvent.setup();
  let saved = list(work, night);
  show({ '/api/v1/config/schedules': () => jsonResponse(200, saved), 'PUT /api/v1/config/schedules/sch_night': () => jsonResponse(412, { error: { code: 'VERSION_CONFLICT', message: 'Changed.' } }) });
  await user.click(await screen.findByRole('button', { name: 'Edit the schedule School nights' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit School nights' });
  saved = list(work, { ...night, name: 'Bedtime' });
  await user.click(within(panel).getByRole('button', { name: 'Save schedule' }));
  expect(await within(panel).findByRole('alert')).toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Cancel' }));
  expect(await screen.findByRole('button', { name: 'Edit the schedule Bedtime' })).toBeInTheDocument();
});

it('works with a time zone that the browser does not know', async () => {
  show({ '/api/v1/config/clock': { value: { timeZone: 'Europe/Nowhere' }, version: '4' } });
  expect(within(await row('Work')).getByText('Unknown')).toBeInTheDocument();
  expect(screen.getByText('Schedules follow Europe/Nowhere. This browser does not know that time zone, so this page cannot tell which schedules are active now.')).toBeInTheDocument();
});

it('names the rule that began to use a schedule while its delete was asked', async () => {
  const user = userEvent.setup();
  let rules: object[] = [];
  show({ '/api/v1/config': () => jsonResponse(200, config(rules)), 'DELETE /api/v1/config/schedules/sch_work': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/rules/0/schedule', message: 'Expected an existing schedule.' }] } }) });
  await user.click(await screen.findByRole('button', { name: 'Delete the schedule Work' }));
  const dialog = await screen.findByRole('dialog', { name: 'Delete Work?' });
  rules = [{ id: 'rul_b', name: 'Office hours', schedule: 'sch_work' }];
  await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
  await waitFor(() => expect(dialog).toHaveTextContent('The firewall rule Office hours uses this schedule.'));
  expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
  expect(within(dialog).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
});

it('names the policies of pfBlockerNG that use a Schedule, and keeps it', async () => {
  const user = userEvent.setup();
  show({ '/api/v1/config': config([], [{ id: 'pol_a', name: 'Homework', schedule: 'sch_night' }, { id: 'pol_b', name: 'Guests' }]) });
  expect(await screen.findByRole('link', { name: 'Policy Homework' })).toHaveAttribute('href', '/pfblockerng/policies');
  await user.click(screen.getByRole('button', { name: 'Delete the schedule School nights' }));
  const used = await screen.findByRole('dialog', { name: 'Delete School nights?' });
  expect(used).toHaveTextContent('The policy Homework uses this schedule.');
  expect(within(used).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
});

it('refuses a time zone again that somebody else changed while the panel is open', async () => {
  const user = userEvent.setup();
  let saved = clock;
  const { fetch } = show({ '/api/v1/config/clock': () => jsonResponse(200, saved), 'PUT /api/v1/config/clock': () => jsonResponse(412, { error: { code: 'VERSION_CONFLICT', message: 'Changed.' } }) });
  await user.click(await screen.findByRole('button', { name: 'Change time zone' }));
  const panel = await screen.findByRole('dialog', { name: 'Time zone' });
  saved = { value: { timeZone: 'Asia/Tokyo' }, version: '5' };
  await user.click(within(panel).getByRole('button', { name: 'Save time zone' }));
  expect(await screen.findByText(/^Schedules follow Asia\/Tokyo/)).toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Save time zone' }));
  await waitFor(() => expect(sent(fetch, 'PUT')).toHaveLength(2));
  expect(sent(fetch, 'PUT').map(({ match }) => match)).toEqual(['"clock.4"', '"clock.4"']);
});
