import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes } from '../test/fetch';
import { render, screen } from '../test/render';
import { HistoryRetentionPanel } from './HistoryRetentionPanel';

function show(canWrite = true) {
  const onSaved = vi.fn();
  render(<HistoryRetentionPanel api={new ApiClient('csrf')} canWrite={canWrite} onSaved={onSaved} onSessionLost={vi.fn()} />);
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
});

it('keeps 100 while unset, refuses fewer than 10 and asks nothing for a higher value', async () => {
  const fetchMock = fetchRoutes({});
  show();
  const input = await screen.findByLabelText('Saved versions to keep');
  expect(input).toHaveValue('100');
  await userEvent.clear(input);
  await userEvent.type(input, '9');
  expect(await screen.findByText('Enter a whole number from 10 to 100000.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  await userEvent.clear(input);
  await userEvent.type(input, '200');
  await new Promise((resolve) => setTimeout(resolve, 400));
  expect(fetchMock.mock.calls.some(([url]) => String(url).includes('retention'))).toBe(false);
});

it('shows the setting read-only without configuration.write', async () => {
  fetchRoutes({});
  show(false);
  expect(await screen.findByLabelText('Saved versions to keep')).toBeDisabled();
  expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
});
