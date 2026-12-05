import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchQueue, jsonResponse } from '../test/fetch';
import { render, screen, waitFor } from '../test/render';
import { setTimeZone } from '../timezone';
import { AuditScreen } from './AuditScreen';

const origCreateObjectURL = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
const origRevokeObjectURL = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');

afterEach(() => {
  vi.restoreAllMocks();
  setTimeZone('local');
  if (origCreateObjectURL) Object.defineProperty(URL, 'createObjectURL', origCreateObjectURL);
  else delete (URL as unknown as Record<string, unknown>).createObjectURL;
  if (origRevokeObjectURL) Object.defineProperty(URL, 'revokeObjectURL', origRevokeObjectURL);
  else delete (URL as unknown as Record<string, unknown>).revokeObjectURL;
});

it('loads bounded audit pages newest first, then older ones by the server cursor', async () => {
  fetchQueue(
    jsonResponse(200, { items: [{ id: 2, at: '2026-11-16T11:00:00Z', actor: { kind: 'account', id: 'admin' }, source: '192.0.2.1', action: 'login.success', target: 'admin', result: 'success', category: 'general', count: 1, metadata: {} }], nextCursor: '2' }),
    jsonResponse(200, { items: [{ id: 1, at: '2026-11-16T10:00:00Z', actor: { kind: 'account', id: 'admin' }, source: '192.0.2.1', action: 'token.revoked', target: 'token', result: 'success', category: 'protected', count: 1, metadata: {} }] }),
  );
  const fetchMock = globalThis.fetch;
  render(<AuditScreen api={new ApiClient()} onSessionLost={vi.fn()} />);

  await screen.findByText('Signed in');
  expect(fetchMock).toHaveBeenLastCalledWith(expect.stringContaining('order=desc'), expect.anything());
  await userEvent.click(await screen.findByRole('button', { name: 'Load older events' }));
  expect(await screen.findByText('API token revoked')).toBeInTheDocument();
  expect(fetchMock).toHaveBeenLastCalledWith(expect.stringContaining('cursor=2'), expect.anything());
});

it('filters loaded audit events by action, actor or result', async () => {
  fetchQueue(jsonResponse(200, { items: [
    { id: 2, at: '2026-11-16T11:00:00Z', actor: { kind: 'account', id: 'admin' }, source: '192.0.2.1', action: 'login.failed', target: 'admin', result: 'denied', category: 'general', count: 1, metadata: {} },
    { id: 1, at: '2026-11-16T10:00:00Z', actor: { kind: 'account', id: 'operator' }, source: '192.0.2.2', action: 'rule.created', target: 'rul_1', result: 'success', category: 'protected', count: 1, metadata: {} },
  ] }));
  render(<AuditScreen api={new ApiClient()} onSessionLost={vi.fn()} />);

  await screen.findByText('login.failed');
  await userEvent.type(screen.getByLabelText('Filter events'), 'denied');
  expect(screen.getByText('login.failed')).toBeInTheDocument();
  expect(screen.queryByText('rule.created')).not.toBeInTheDocument();
});

// The table names events and actors as the page writes them, and the filter finds them by those names too.
it('names events and actors, and filters by those names', async () => {
  fetchQueue(jsonResponse(200, { items: [
    { id: 2, at: '2026-11-16T11:00:00Z', actor: { kind: 'account', id: 'acc-1', name: 'alice' }, source: '192.0.2.1', action: 'password.changed', target: 'acc-1', result: 'success', category: 'general', count: 1, metadata: {} },
    { id: 1, at: '2026-11-16T10:00:00Z', actor: { kind: 'system', id: 'root' }, source: '', action: 'setup.completed', target: '', result: 'success', category: 'general', count: 1, metadata: {} },
  ] }));
  render(<AuditScreen api={new ApiClient()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('Password changed')).toBeInTheDocument();
  // The full ID is a hover away; the system has none to show.
  expect(screen.getByText('alice')).toHaveAttribute('title', 'acc-1');
  expect(screen.getByText('System')).not.toHaveAttribute('title');
  await userEvent.type(screen.getByLabelText('Filter events'), 'alice');
  expect(screen.getByText('Password changed')).toBeInTheDocument();
  expect(screen.queryByText('Setup completed')).not.toBeInTheDocument();
});

it('exports audit JSON via /api/v1/audit/export with filename and blob, announces completion, and handles errors and 401', async () => {
  const user = userEvent.setup();
  const onSessionLost = vi.fn();
  let capturedBlob: Blob | undefined;
  let capturedDownload = '';
  const createObjectURL = vi.fn((blob: Blob) => { capturedBlob = blob; return 'blob:audit-export'; });
  const revokeObjectURL = vi.fn();
  Object.defineProperty(URL, 'createObjectURL', { configurable: true, writable: true, value: createObjectURL });
  Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, writable: true, value: revokeObjectURL });
  const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    capturedDownload = this.download;
  });

  const exportedBody = JSON.stringify({ items: [{ id: 2, action: 'login.success' }] });
  fetchQueue(
    jsonResponse(200, { items: [{ id: 2, at: '2026-11-16T11:00:00Z', actor: { kind: 'account', id: 'admin' }, source: '192.0.2.1', action: 'login.success', target: 'admin', result: 'success', category: 'general', count: 1, metadata: {} }] }),
    new Response(exportedBody, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Content-Disposition': 'attachment; filename="audit-2026.json"',
      },
    }),
    jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Audit store offline.' } }),
    jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Session expired.' } }),
  );
  const fetchMock = globalThis.fetch;

  render(<AuditScreen api={new ApiClient()} onSessionLost={onSessionLost} />);
  await screen.findByText('Signed in');

  await user.click(screen.getByRole('button', { name: 'Export JSON' }));
  expect(await screen.findByText('Exported latest audit page to audit-2026.json.')).toBeInTheDocument();
  expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/audit/export?order=desc&limit=100', expect.anything());
  expect(createObjectURL).toHaveBeenCalledTimes(1);
  expect(clickSpy).toHaveBeenCalledTimes(1);
  expect(capturedDownload).toBe('audit-2026.json');
  expect(capturedBlob).toBeDefined();
  expect(capturedBlob!.size).toBe(exportedBody.length);
  const blobText = typeof capturedBlob!.text === 'function'
    ? await capturedBlob!.text()
    : await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error);
        reader.readAsText(capturedBlob!);
      });
  expect(blobText).toBe(exportedBody);

  await user.click(screen.getByRole('button', { name: 'Export JSON' }));
  expect(await screen.findByText('Audit store offline.')).toBeInTheDocument();

  await user.click(screen.getByRole('button', { name: 'Export JSON' }));
  await waitFor(() => expect(onSessionLost).toHaveBeenCalledTimes(1));
});

// A repeated event shows when it last occurred, and only its count when that time is missing, odd or its first.
it('shows when a repeated event last occurred', async () => {
  const event = { actor: { kind: 'account', id: 'admin' }, source: '192.0.2.1', action: 'audit.queried', target: '', result: 'success', category: 'general', metadata: {} };
  fetchQueue(jsonResponse(200, { items: [
    { ...event, id: 4, at: '2026-11-16T11:00:00Z', count: 3, latestAt: '2026-11-16T11:30:15Z' },
    { ...event, id: 3, at: '2026-11-16T10:00:00Z', count: 2 },
    { ...event, id: 2, at: '2026-11-16T09:00:00Z', count: 4, latestAt: 'not a time' },
    { ...event, id: 1, at: '2026-11-16T08:00:00Z', count: 5, latestAt: '2026-11-16T08:00:00Z' },
  ] }));
  setTimeZone('UTC');
  render(<AuditScreen api={new ApiClient()} onSessionLost={vi.fn()} />);

  expect(await screen.findByText('Repeated 3 times, last at 2026-11-16 11:30:15 +00:00')).toBeInTheDocument();
  expect(screen.getByText('Repeated 2 times')).toBeInTheDocument();
  expect(screen.getByText('Repeated 4 times')).toBeInTheDocument();
  expect(screen.getByText('Repeated 5 times')).toBeInTheDocument();
});
