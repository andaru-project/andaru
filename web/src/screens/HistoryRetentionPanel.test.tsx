import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { act, fireEvent, render, screen } from '../test/render';
import { HistoryRetentionPanel } from './HistoryRetentionPanel';

function show(canWrite = true, onSessionLost = vi.fn()) {
  const onSaved = vi.fn();
  render(<HistoryRetentionPanel api={new ApiClient('csrf')} canWrite={canWrite} onSaved={onSaved} onSessionLost={onSessionLost} />);
  return onSaved;
}

it('says how many saved versions a lower value removes, and saves it', async () => {
  const fetchMock = fetchRoutes({
    '/api/v1/config/system': { value: { history: { keepSavedVersions: 50 } }, version: '7' },
    '/api/v1/versions/retention?keepSavedVersions=20': { removes: 1 },
    '/api/v1/versions/retention?keepSavedVersions=12': { removes: 9 },
    'PUT /api/v1/config/system': { value: { history: { keepSavedVersions: 12 } }, version: '8' },
  });
  const onSaved = show();
  const input = await screen.findByLabelText('Saved versions to keep');
  expect(input).toHaveValue('50');
  await userEvent.clear(input);
  await userEvent.type(input, '20');
  expect(await screen.findByText('Saving removes 1 older saved version and the applies made from it.')).toBeInTheDocument();
  await userEvent.clear(input);
  await userEvent.type(input, '12');
  expect(await screen.findByText('Saving removes 9 older saved versions and the applies made from them.')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Save' }));
  const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
  expect(JSON.parse(String(put?.[1]?.body))).toEqual({ history: { keepSavedVersions: 12 } });
  expect(new Headers(put?.[1]?.headers).get('If-Match')).toBe('"system.7"');
  expect(onSaved).toHaveBeenCalled();
  expect(await screen.findByText('Saved. The history keeps this many saved versions from now on.')).toBeInTheDocument();
  await userEvent.type(input, '0');
  expect(screen.queryByText('Saved. The history keeps this many saved versions from now on.')).not.toBeInTheDocument();
});

it('judges an emptied input when it is saved, not as it is cleared', async () => {
  const fetchMock = fetchRoutes({ '/api/v1/config/system': { value: { history: { keepSavedVersions: 50 } }, version: '7' } });
  show();
  const input = await screen.findByLabelText('Saved versions to keep');
  await userEvent.clear(input);
  expect(input).toHaveValue('');
  expect(screen.queryByText('Enter a whole number from 10 to 100000.')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Save' }));
  expect(screen.getByText('Enter a whole number from 10 to 100000.')).toBeInTheDocument();
  expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
  await userEvent.type(input, '2');
  expect(screen.getByText('Enter a whole number from 10 to 100000.')).toBeInTheDocument();
});

it('keeps 100 while unset and refuses fewer than 10', async () => {
  const fetchMock = fetchRoutes({});
  show();
  const input = await screen.findByLabelText('Saved versions to keep');
  expect(input).toHaveValue('100');
  // Testing Library's waits, user-event's among them, run on setTimeout: the clock is faked once they are done.
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  fireEvent.change(input, { target: { value: '9' } });
  expect(screen.getByText('Enter a whole number from 10 to 100000.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  // Any count the panel had asked for would be sent now.
  act(() => { vi.runAllTimers(); });
  expect(fetchMock.mock.calls.some(([url]) => String(url).includes('retention'))).toBe(false);
});

it('reads the setting again when it changed elsewhere, keeping the draft', async () => {
  let version = '7';
  const fetchMock = fetchRoutes({
    '/api/v1/config/system': () => jsonResponse(200, { value: { history: { keepSavedVersions: 50 } }, version }),
    '/api/v1/versions/retention': { removes: 0 },
    'PUT /api/v1/config/system': () => { version = '8'; return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'changed', details: [] } }); },
  });
  show();
  const input = await screen.findByLabelText('Saved versions to keep');
  await userEvent.clear(input);
  await userEvent.type(input, '60');
  // Save waits for the count.
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
  await userEvent.click(screen.getByRole('button', { name: 'Save' }));
  const notice = await screen.findByRole('alert');
  expect(notice).toHaveTextContent('changed by someone else');
  // It is a page: there is no panel to close.
  expect(notice).toHaveTextContent('Reload this page in the browser to see what is saved');
  expect(notice).not.toHaveTextContent('panel');
  await vi.waitFor(() => expect(fetchMock.mock.calls.filter(([url, init]) => String(url) === '/api/v1/config/system' && !init?.method).length).toBe(2));
  expect(input).toHaveValue('60');
});

it('shows the setting read-only without configuration.write', async () => {
  fetchRoutes({});
  show(false);
  expect(await screen.findByLabelText('Saved versions to keep')).toBeDisabled();
  expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
});

it('says so when the count fails, and still saves', async () => {
  fetchRoutes({
    '/api/v1/config/system': { value: { history: { keepSavedVersions: 50 } }, version: '7' },
    '/api/v1/versions/retention': () => jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'down', details: [] } }),
  });
  show();
  const input = await screen.findByLabelText('Saved versions to keep');
  await userEvent.clear(input);
  await userEvent.type(input, '20');
  expect(await screen.findByText('Andaru could not count how many saved versions this removes.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
});

it('signs out when the count finds the session lost', async () => {
  fetchRoutes({
    '/api/v1/config/system': { value: { history: { keepSavedVersions: 50 } }, version: '7' },
    '/api/v1/versions/retention': () => jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'signed out', details: [] } }),
  });
  const onSessionLost = vi.fn();
  show(true, onSessionLost);
  const input = await screen.findByLabelText('Saved versions to keep');
  await userEvent.clear(input);
  await userEvent.type(input, '20');
  await vi.waitFor(() => expect(onSessionLost).toHaveBeenCalled());
  expect(screen.queryByText('Andaru could not count how many saved versions this removes.')).not.toBeInTheDocument();
});

it('shows the saved value with the notice when the reload after the save fails', async () => {
  let put = false;
  fetchRoutes({
    '/api/v1/config/system': () => (put ? jsonResponse(500, { error: { code: 'INTERNAL', message: 'Broken.' } })
      : jsonResponse(200, { value: { history: { keepSavedVersions: 50 } }, version: '7' })),
    '/api/v1/versions/retention?keepSavedVersions=20': { removes: 1 },
    'PUT /api/v1/config/system': () => { put = true; return jsonResponse(200, { value: { history: { keepSavedVersions: 20 } }, version: '8' }); },
  });
  show();
  const input = await screen.findByLabelText('Saved versions to keep');
  await userEvent.clear(input);
  await userEvent.type(input, '20');
  await screen.findByText('Saving removes 1 older saved version and the applies made from it.');
  await userEvent.click(screen.getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved. The history keeps this many saved versions from now on.')).toBeInTheDocument();
  expect(input).toHaveValue('20');
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
});
