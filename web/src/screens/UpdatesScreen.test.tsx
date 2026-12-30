import { useCallback, useMemo } from 'react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, it } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { act, render, screen, waitFor, within } from '../test/render';
import type { FailedUpdate, UpdateStatus } from '../types';
import { useResource } from '../useResource';
import { UpdatesScreen } from './UpdatesScreen';

const availableStatus: UpdateStatus = {
  supported: true,
  state: 'available',
  booted: {
    image: 'ghcr.io/andaru-project/andaru:stable',
    version: '0.5.0-a.4',
    digest: 'sha256:11111111111111111111111111111111',
    timestamp: '2026-11-23T10:00:00Z',
    signature: 'containerPolicy',
  },
  available: {
    image: 'ghcr.io/andaru-project/andaru:stable',
    version: '0.5.0-a.5',
    digest: 'sha256:22222222222222222222222222222222',
    timestamp: '2026-11-24T10:00:00Z',
    signature: 'containerPolicy',
  },
  rollback: {
    image: 'ghcr.io/andaru-project/andaru:0.5.0-a.3',
    version: '0.5.0-a.3',
    digest: 'sha256:00000000000000000000000000000000',
    signature: 'containerPolicy',
  },
  checkedAt: '2026-11-24T11:00:00Z',
  rebootNeeded: false,
};

const stagedStatus: UpdateStatus = {
  ...availableStatus,
  state: 'staged',
  available: undefined,
  staged: availableStatus.available,
  rebootNeeded: true,
};

const noopSessionLost = () => {};

function Harness({ api, capabilities }: { api: ApiClient; capabilities: string[] }) {
  const load = useCallback(() => api.updateStatus(), [api]);
  const update = useResource(load, noopSessionLost);
  const sess = useMemo(() => session(capabilities), [capabilities]);
  return (
    <MemoryRouter>
      <UpdatesScreen api={api} session={sess} update={update} onSessionLost={noopSessionLost} />
    </MemoryRouter>
  );
}

it('shows available update, stages it, and confirms reboot with CSRF header', async () => {
  let current: UpdateStatus = availableStatus;
  const fetchMock = fetchRoutes({
    '/api/v1/system/update': () => new Response(JSON.stringify(current), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    'POST /api/v1/system/update/check': () => new Response(JSON.stringify(current), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    'POST /api/v1/system/update/stage': () => {
      current = stagedStatus;
      return new Response(JSON.stringify(current), { status: 200, headers: { 'Content-Type': 'application/json' } });
    },
    'POST /api/v1/system/update/reboot': { rebooting: true },
  });

  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);

  expect(await screen.findByText('0.5.0-a.4')).toBeInTheDocument();
  expect(screen.getByText('0.5.0-a.5')).toBeInTheDocument();
  // The previous image starts collapsed: its title and state show, its details and action do not.
  const previous = screen.getByRole('button', { name: 'Previous image (rollback)' });
  expect(previous).toHaveAttribute('aria-expanded', 'false');
  expect(document.getElementById(previous.getAttribute('aria-controls') ?? '')).not.toBeNull();
  expect(screen.getByText('Retained')).toBeVisible();
  expect(screen.queryByRole('button', { name: 'Roll back to previous version' })).not.toBeInTheDocument();
  await userEvent.click(previous);
  expect(previous).toHaveAttribute('aria-expanded', 'true');
  await waitFor(() => expect(screen.getByText('0.5.0-a.3')).toBeVisible());
  expect(screen.getByRole('button', { name: 'Roll back to previous version' })).toBeVisible();
  expect(screen.getAllByText('Verified')).toHaveLength(3);
  await userEvent.click(previous);
  expect(previous).toHaveAttribute('aria-expanded', 'false');
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Roll back to previous version' })).not.toBeInTheDocument());
  expect(screen.queryByText(/cosign/i)).not.toBeInTheDocument();

  const runningSection = screen.getByRole('region', { name: 'Running image' });
  expect(within(runningSection).getByText('Active')).toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: 'Download and stage update' }));
  expect(await screen.findByRole('button', { name: 'Reboot to apply' })).toBeInTheDocument();
  expect(within(runningSection).getByText('Active')).toBeInTheDocument();
  expect(within(runningSection).queryByText(/staged/i)).not.toBeInTheDocument();
  expect(within(screen.getByRole('region', { name: 'Staged for next boot' })).getByText('Reboot required')).toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: 'Reboot to apply' }));
  expect(await screen.findByText('Reboot the firewall now?')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Reboot now' }));
  expect(await screen.findByText('Rebooting the firewall')).toBeInTheDocument();

  const rebootCall = fetchMock.mock.calls.find(([url, init]) => url === '/api/v1/system/update/reboot' && init?.method === 'POST');
  expect(rebootCall).toBeDefined();
  expect(new Headers(rebootCall?.[1]?.headers).get('X-Andaru-CSRF')).toBe('csrf-tok');
});

it('queues rollback after confirmation and offers Reboot to apply even when staged is absent', async () => {
  let current: UpdateStatus = availableStatus;
  const fetchMock = fetchRoutes({
    '/api/v1/system/update': () => new Response(JSON.stringify(current), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    'POST /api/v1/system/update/rollback': () => {
      current = { ...availableStatus, state: 'staged', available: undefined, staged: undefined, rollbackQueued: true, rebootNeeded: true };
      return new Response(JSON.stringify(current), { status: 200, headers: { 'Content-Type': 'application/json' } });
    },
  });

  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Previous image (rollback)' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Roll back to previous version' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Queue rollback' }));

  expect(fetchMock.mock.calls.some(([url, init]) => url === '/api/v1/system/update/rollback' && init?.method === 'POST')).toBe(true);
  expect(await screen.findByRole('button', { name: 'Reboot to apply' })).toBeInTheDocument();
  expect(screen.getByText('Rollback queued for next boot')).toBeInTheDocument();
});

it('keeps the rollback confirmation open and locked until the engine answers', async () => {
  let answer: (response: Response) => void = () => {};
  fetchRoutes({
    '/api/v1/system/update': availableStatus,
    'POST /api/v1/system/update/rollback': () => new Promise<Response>((resolve) => { answer = resolve; }),
  });

  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Previous image (rollback)' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Roll back to previous version' }));
  const dialog = await screen.findByRole('dialog');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Queue rollback' }));
  expect(dialog).toBeInTheDocument();
  expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
  expect(within(dialog).getByRole('button', { name: 'Close' })).toBeDisabled();
  await userEvent.keyboard('{Escape}');
  expect(screen.getByRole('dialog')).toBeInTheDocument();
  await act(async () => { answer(jsonResponse(200, { ...availableStatus, rollbackQueued: true })); });
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});

it('hides update controls for read-only accounts', async () => {
  fetchRoutes({ '/api/v1/system/update': availableStatus });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read']} />);

  expect(await screen.findByText('Read-only access')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Check for updates' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Download and stage update' })).not.toBeInTheDocument();
});

it('explains when the host is not running a bootc appliance image', async () => {
  fetchRoutes({ '/api/v1/system/update': { supported: false, state: 'unsupported', rebootNeeded: false } });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);

  expect(await screen.findByText(/not booted from a bootc-managed Andaru image/i)).toBeInTheDocument();
});

it('clears the rebooting banner and re-enables controls once the appliance returns on the new image', async () => {
  fetchRoutes({
    'POST /api/v1/system/update/reboot': () => new Response(JSON.stringify({ rebooting: true }), { status: 202, headers: { 'Content-Type': 'application/json' } }),
  });
  const api = new ApiClient('csrf-tok');
  const mgr = session(['status.read', 'configuration.apply']);
  const staged: UpdateStatus = {
    ...availableStatus,
    state: 'staged',
    available: undefined,
    staged: availableStatus.available,
    rebootNeeded: true,
  };
  const makeResource = (data: UpdateStatus) => ({
    data,
    loading: false,
    error: '',
    refresh: () => Promise.resolve(),
    reload: () => Promise.resolve(),
  });

  const { rerender } = render(<UpdatesScreen api={api} session={mgr} update={makeResource(staged)} onSessionLost={noopSessionLost} />);
  await userEvent.click(screen.getByRole('button', { name: 'Reboot to apply' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Reboot now' }));

  expect(await screen.findByText('Rebooting the firewall')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Check for updates' })).toBeDisabled();

  // Stale poll, same booted image with rebootNeeded=false, or unchecked status with missing booted keep rebooting active.
  rerender(<UpdatesScreen api={api} session={mgr} update={makeResource({ ...staged })} onSessionLost={noopSessionLost} />);
  expect(screen.getByText('Rebooting the firewall')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Check for updates' })).toBeDisabled();

  rerender(<UpdatesScreen api={api} session={mgr} update={makeResource({ ...staged, rebootNeeded: false })} onSessionLost={noopSessionLost} />);
  expect(screen.getByText('Rebooting the firewall')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Check for updates' })).toBeDisabled();

  rerender(<UpdatesScreen api={api} session={mgr} update={makeResource({ supported: true, state: 'unchecked', rebootNeeded: false })} onSessionLost={noopSessionLost} />);
  expect(screen.getByText('Rebooting the firewall')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Check for updates' })).toBeDisabled();

  // Post-reboot status with the new booted deployment clears rebooting and re-enables controls.
  const bootedNew: UpdateStatus = {
    supported: true,
    state: 'up_to_date',
    booted: availableStatus.available,
    rollback: availableStatus.booted,
    rebootNeeded: false,
  };
  rerender(<UpdatesScreen api={api} session={mgr} update={makeResource(bootedNew)} onSessionLost={noopSessionLost} />);
  expect(screen.queryByText('Rebooting the firewall')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Check for updates' })).toBeEnabled();

  // Once cleared, a later poll without booted info does not falsely re-enter the rebooting state.
  rerender(<UpdatesScreen api={api} session={mgr} update={makeResource({ supported: true, state: 'unchecked', rebootNeeded: false })} onSessionLost={noopSessionLost} />);
  expect(screen.queryByText('Rebooting the firewall')).not.toBeInTheDocument();
});

it('shows Active on Running image with Queueing rollback on rollback card, and falls back when secondary cards are absent', () => {
  const api = new ApiClient('csrf-tok');
  const mgr = session(['status.read', 'configuration.apply']);
  const makeResource = (data: UpdateStatus) => ({
    data,
    loading: false,
    error: '',
    refresh: () => Promise.resolve(),
    reload: () => Promise.resolve(),
  });

  const rollingBack: UpdateStatus = {
    ...availableStatus,
    state: 'rolling_back',
    available: undefined,
    rebootNeeded: false,
  };
  const { rerender } = render(<UpdatesScreen api={api} session={mgr} update={makeResource(rollingBack)} onSessionLost={noopSessionLost} />);
  expect(within(screen.getByRole('region', { name: 'Running image' })).getByText('Active')).toBeInTheDocument();
  expect(within(screen.getByRole('region', { name: 'Previous image (rollback)' })).getByText('Queuing rollback…')).toBeInTheDocument();

  // If a state has no secondary card rendered, Running image preserves the state label instead of hiding it behind Active.
  rerender(<UpdatesScreen api={api} session={mgr} update={makeResource({ supported: true, state: 'staged', booted: availableStatus.booted, rebootNeeded: false })} onSessionLost={noopSessionLost} />);
  expect(within(screen.getByRole('region', { name: 'Running image' })).getByText('Staged — reboot required')).toBeInTheDocument();
});

it('shows download size beforehand and renders live pulling, importing, and staging progress', () => {
  const api = new ApiClient('csrf-tok');
  const mgr = session(['status.read', 'configuration.apply']);
  const makeResource = (data: UpdateStatus) => ({
    data,
    loading: false,
    error: '',
    refresh: () => Promise.resolve(),
    reload: () => Promise.resolve(),
  });

  const withEstimate: UpdateStatus = {
    ...availableStatus,
    download: {
      downloadBytes: 48 * 1024 * 1024,
      downloadLayers: 14,
      totalBytes: 1024 * 1024 * 1024,
      totalLayers: 320,
    },
  };
  const { rerender } = render(<UpdatesScreen api={api} session={mgr} update={makeResource(withEstimate)} onSessionLost={noopSessionLost} />);
  const availSection = screen.getByRole('region', { name: 'Available update' });
  expect(within(availSection).getByText('48 MiB (14 of 320 layers; 1.0 GiB full image)')).toBeInTheDocument();

  // Pulling phase shows determinate progress bar, percentage, bytes, layers, and cached count; role="status" wraps only the title.
  rerender(
    <UpdatesScreen
      api={api}
      session={mgr}
      update={makeResource({
        ...withEstimate,
        state: 'staging',
        progress: {
          phase: 'pulling',
          bytes: 24 * 1024 * 1024,
          bytesTotal: 48 * 1024 * 1024,
          steps: 7,
          stepsTotal: 14,
          stepsCached: 306,
        },
      })}
      onSessionLost={noopSessionLost}
    />,
  );
  expect(within(availSection).getByText('Downloading…')).toBeInTheDocument();
  expect(within(availSection).getByRole('status')).toHaveTextContent('Pulling image layers');
  expect(within(availSection).getByRole('status')).not.toHaveTextContent('24 MiB');
  expect(within(availSection).getByText('50%')).toBeInTheDocument();
  expect(within(availSection).getByText('24 MiB of 48 MiB · 7 of 14 layers (306 cached)')).toBeInTheDocument();
  expect(within(availSection).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '50');

  // Importing phase switches badge and renders an indeterminate progressbar without aria-valuenow.
  rerender(
    <UpdatesScreen
      api={api}
      session={mgr}
      update={makeResource({
        ...withEstimate,
        state: 'staging',
        progress: { phase: 'importing', steps: 0, stepsTotal: 1 },
      })}
      onSessionLost={noopSessionLost}
    />,
  );
  expect(within(availSection).getByText('Importing…')).toBeInTheDocument();
  expect(within(availSection).getByRole('status')).toHaveTextContent('Importing into local storage');
  const importBar = within(availSection).getByRole('progressbar');
  expect(importBar).not.toHaveAttribute('aria-valuenow');
  expect(importBar).toHaveAttribute('aria-valuetext', 'In progress');

  // Metadata-only estimate displays 0 B clearly, and bytes > bytesTotal clamps cleanly at 100%.
  rerender(
    <UpdatesScreen
      api={api}
      session={mgr}
      update={makeResource({
        ...availableStatus,
        state: 'staging',
        download: { downloadBytes: 0, downloadLayers: 0, totalLayers: 320 },
        progress: { phase: 'pulling', bytes: 120, bytesTotal: 100 },
      })}
      onSessionLost={noopSessionLost}
    />,
  );
  expect(within(availSection).getByText('0 B (metadata only; 320 layers cached)')).toBeInTheDocument();
  expect(within(availSection).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '100');

  // Staging without a cached available card still renders an Update in progress section and keeps Running image Active.
  rerender(
    <UpdatesScreen
      api={api}
      session={mgr}
      update={makeResource({
        supported: true,
        state: 'staging',
        booted: availableStatus.booted,
        rebootNeeded: false,
        progress: { phase: 'staging' },
      })}
      onSessionLost={noopSessionLost}
    />,
  );
  expect(within(screen.getByRole('region', { name: 'Running image' })).getByText('Active')).toBeInTheDocument();
  const progressSection = screen.getByRole('region', { name: 'Update in progress' });
  expect(within(progressSection).getByText('Staging…')).toBeInTheDocument();
  expect(within(progressSection).getByRole('status')).toHaveTextContent('Staging deployment for next boot');
  expect(within(progressSection).getByRole('progressbar')).not.toHaveAttribute('aria-valuenow');
});

it('shows why the update failed in the page language', () => {
  const failed: UpdateStatus = {
    ...availableStatus,
    state: 'error',
    error: { message: 'stale English', key: 'update.checkFailed', params: { detail: 'registry timeout' } },
  };
  render(
    <UpdatesScreen
      api={new ApiClient('csrf-tok')}
      session={session(['status.read'])}
      update={{ data: failed, loading: false, error: '', refresh: () => Promise.resolve(), reload: () => Promise.resolve() }}
      onSessionLost={noopSessionLost}
    />,
  );
  expect(screen.getByRole('alert')).toHaveTextContent('The update check failed: registry timeout');
  expect(screen.queryByText('stale English')).not.toBeInTheDocument();
});

it.each([
  ['without a message', undefined],
  ['with an empty message', { message: '' }],
])('shows no failure alert for an error state %s', (_, error) => {
  render(
    <UpdatesScreen
      api={new ApiClient('csrf-tok')}
      session={session(['status.read'])}
      update={{ data: { ...availableStatus, state: 'error', error }, loading: false, error: '', refresh: () => Promise.resolve(), reload: () => Promise.resolve() }}
      onSessionLost={noopSessionLost}
    />,
  );
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

const failed: FailedUpdate = {
  version: '0.5.0-a.5',
  digest: 'sha256:22222222222222222222222222222222',
  booted: '2026-11-24T12:00:00Z',
  at: '2026-11-24T12:12:00Z',
  reverted: true,
  reason: { message: 'English of the engine', key: 'update.why.checks' },
  found: [
    { message: 'x', key: 'update.found.service', params: { target: 'andaru-dns.service' } },
    // A check of a later version, which this page does not know.
    { message: 'Something new failed.', key: 'update.found.later' },
  ],
  place: 'rollback',
};
const undone: UpdateStatus = { ...availableStatus, state: 'up_to_date', available: undefined, rollback: availableStatus.available, failed };
const failedCard = (name = 'Update that was undone') => screen.findByRole('region', { name });

it.each([
  ['rollback', { ...undone }, '/api/v1/system/update/rollback'],
  ['available', { ...undone, rollback: undefined, failed: { ...failed, place: 'available' as const } }, '/api/v1/system/update/stage'],
])('shows the update that was undone with its reason, not as new, and tries it again from %s', async (_, status, path) => {
  const fetchMock = fetchRoutes({
    '/api/v1/system/update': () => jsonResponse(200, status),
    [`POST ${path}`]: () => jsonResponse(200, stagedStatus),
  });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  const card = within(await failedCard());
  expect(card.getByText('0.5.0-a.5')).toBeVisible();
  expect(card.getByText('Not passed')).toBeVisible();
  expect(card.getByText(/andaru-dns\.service/)).toBeVisible();
  expect(card.getByText('Something new failed.')).toBeVisible();
  expect(card.queryByText('English of the engine')).not.toBeInTheDocument();
  expect(screen.getAllByText('0.5.0-a.5')).toHaveLength(1);
  expect(screen.queryByRole('button', { name: 'Download and stage update' })).not.toBeInTheDocument();
  expect(within(screen.getByRole('region', { name: 'Running image' })).getByText('Active')).toBeInTheDocument();

  await userEvent.click(card.getByRole('button', { name: 'Try again' }));
  await waitFor(() => expect(fetchMock.mock.calls.filter(([, init]) => init?.method === 'POST').map(([url]) => url)).toEqual([path]));
});

it.each([
  ['queued it again', { ...undone, state: 'staged' as const, rollbackQueued: true, rebootNeeded: true, failed: { ...failed, place: 'staged' as const } }],
  ['staged another version', { ...undone, state: 'staged' as const, staged: { version: '0.5.0-a.6', digest: 'sha256:3' }, rebootNeeded: true }],
])('shows what is new instead of trying again when somebody else %s meanwhile', async (_, now) => {
  let status: UpdateStatus = undone;
  const fetchMock = fetchRoutes({
    '/api/v1/system/update': () => jsonResponse(200, status),
    'POST /api/v1/system/update/rollback': () => jsonResponse(200, stagedStatus),
  });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  const again = within(await failedCard()).getByRole('button', { name: 'Try again' });
  status = now;
  await userEvent.click(again);
  expect(await screen.findByRole('region', { name: 'Staged for next boot' })).toBeVisible();
  expect(screen.getByRole('alert')).toHaveTextContent('has changed since this page was loaded');
  expect(fetchMock.mock.calls.filter(([, init]) => init?.method === 'POST')).toEqual([]);
});

it('offers a newer version as usual, and keeps the failed one closed once its image is gone', async () => {
  fetchRoutes({ '/api/v1/system/update': { ...availableStatus, available: { ...availableStatus.available, version: '0.5.0-a.6' }, failed: { ...failed, place: undefined } } });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  const card = within(await failedCard());
  expect(card.getByRole('button', { name: 'Update that was undone' })).toHaveAttribute('aria-expanded', 'false');
  expect(screen.getByText('0.5.0-a.6')).toBeVisible();
  expect(screen.getByRole('button', { name: 'Download and stage update' })).toBeEnabled();
  expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
});

it('says that the version keeps running when there was no way back, and offers no new try of it', async () => {
  fetchRoutes({ '/api/v1/system/update': { ...undone, booted: availableStatus.available, rollback: undefined, failed: { ...failed, reverted: false, place: 'booted' } } });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  const card = within(await failedCard('Version that did not pass'));
  expect(card.getByText(/There is no earlier version to go back to/)).toBeVisible();
  expect(card.queryByText('Undone')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
});

it('shows the failed version queued once more as staged, not as a way back', async () => {
  fetchRoutes({ '/api/v1/system/update': { ...undone, state: 'staged', rollbackQueued: true, rebootNeeded: true, failed: { ...failed, place: 'staged' } } });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  expect(await screen.findByRole('region', { name: 'Staged for next boot' })).toHaveTextContent('This version was tried before and did not pass.');
  expect(screen.queryByText('Rollback queued for next boot')).not.toBeInTheDocument();
  expect(screen.queryByRole('region', { name: 'Previous image (rollback)' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
});

it('keeps the page when the failed update has gaps, and lets a reader only look', async () => {
  fetchRoutes({ '/api/v1/system/update': { ...undone, failed: { reverted: true, found: null, place: 'rollback' } } });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read']} />);
  expect(within(await failedCard()).getByText('Not passed')).toBeVisible();
  expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
});

it('offers no new try while another version is staged, which a rollback would discard', async () => {
  fetchRoutes({ '/api/v1/system/update': { ...undone, state: 'staged', staged: { version: '0.5.0-a.6', digest: 'sha256:3' }, rebootNeeded: true } });
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'configuration.apply']} />);
  await failedCard();
  expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
});

it.each([
  ['the engine\'s check', failed.reason, 'Not passed'],
  ['another image that was started', { message: 'x', key: 'update.why.left' }, 'No result'],
])('names the outcome by %s, and the logs only for whom may read them', async (_, reason, badge) => {
  fetchRoutes({ '/api/v1/system/update': { ...undone, failed: { ...failed, reason } } });
  const { unmount } = render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read']} />);
  const card = within(await failedCard());
  expect(card.getByText(badge)).toBeVisible();
  expect(card.queryByText(/System › Logs/)).not.toBeInTheDocument();
  unmount();
  render(<Harness api={new ApiClient('csrf-tok')} capabilities={['status.read', 'logs.read']} />);
  expect(within(await failedCard()).getByText(/System › Logs/)).toBeVisible();
});
