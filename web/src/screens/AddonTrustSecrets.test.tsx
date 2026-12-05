import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { issuedPem, selfSignedPem } from '../test/pem';
import { listDetail } from '../test/addonLists';
import { render, screen, waitFor, within } from '../test/render';
import type { AddonProperty } from '../types';
import { AddonDetailScreen } from './AddonDetailScreen';

// A log shipper: a CA it trusts for its upstream, and destinations that each trust a CA and hold a password.
const properties: AddonProperty[] = [
  { name: 'upstream', type: 'certificate-reference', format: 'trust', title: 'Upstream CA' },
  {
    name: 'destinations', type: 'object-list', title: 'Destinations', key: 'name', columns: ['name', 'ca', 'password'],
    items: [
      { name: 'name', type: 'string', required: true, title: 'Name' },
      { name: 'ca', type: 'certificate-reference', format: 'trust', title: 'CA' },
      { name: 'password', type: 'secret-reference', title: 'Password' },
    ],
  },
];

const saved = {
  upstream: 'ca_root',
  destinations: [
    { name: 'a', ca: 'ca_root', password: { secret: 'password_aaaaaaaaaaaa', isSet: true, version: '3' } },
    { name: 'b', ca: 'ca_gone', password: { secret: 'password_bbbbbbbbbbbb', isSet: false, unresolved: true } },
  ],
};

const pkiItem = <T,>(value: T) => ({ state: 'saved', savedVersion: '1', version: '1', value });

const ca = (id: string, name: string, cn: string) => pkiItem({ id, name, subject: `CN=${cn}`, serial: '01', fingerprintSha256: '00', notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z', certPem: selfSignedPem });
let cas = [ca('ca_root', 'Root CA', 'Root')];

function show() {
  cas = [ca('ca_root', 'Root CA', 'Root')];
  const base = listDetail();
  const detail = { ...base, manifest: { ...base.manifest, pages: undefined, properties }, saved: { ...base.saved!, settings: saved }, deprecations: [] };
  const bodies: Array<{ settings?: Record<string, unknown> }> = [];
  fetchRoutes({
    '/api/v1/addons/haproxy': detail,
    '/api/v1/config/zones': { items: [] },
    [`/api/v1/config/addons/${detail.id}`]: { value: detail.saved, version: '4' },
    '/api/v1/config/pki/cas': () => jsonResponse(200, { items: cas }),
    // Edge's key was not restored: a trust reference does not need it. Web is not its own root.
    '/api/v1/config/pki/certificates': { items: [
      pkiItem({ id: 'crt_edge', name: 'Edge TLS', subject: 'CN=edge', serial: '02', fingerprintSha256: '00', notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z', certPem: selfSignedPem, keyRef: { secret: 'pki_edge', isSet: false, unresolved: true }, keyAlgorithm: 'ecdsa-p256' }),
      pkiItem({ id: 'crt_web', name: 'Web TLS', subject: 'CN=web', serial: '03', fingerprintSha256: '00', notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z', certPem: issuedPem, keyRef: { secret: 'pki_web', isSet: true, version: '1' }, keyAlgorithm: 'ecdsa-p256' }),
    ] },
    [`PUT /api/v1/config/addons/${detail.id}`]: (init) => {
      const body = JSON.parse(String(init?.body ?? '{}'));
      bodies.push(body);
      return jsonResponse(200, { value: body, version: '5' });
    },
  });
  render(
    <MemoryRouter initialEntries={['/system/addons/haproxy']}>
      <Routes>
        <Route path="/system/addons/:slug" element={(
          <AddonDetailScreen api={new ApiClient('csrf-tok')} session={session(['addons.read', 'configuration.read', 'configuration.write'])} onSaved={vi.fn()} onSessionLost={() => {}} />
        )} />
      </Routes>
    </MemoryRouter>,
  );
  return bodies;
}

const user = () => userEvent.setup();
const drawer = (name: string) => screen.findByRole('dialog', { name });

it('offers a trust reference the CAs and the self-signed certificates, without asking for a key', async () => {
  const u = user();
  show();
  const upstream = (await screen.findAllByLabelText('Upstream CA')).find((e) => e.tagName === 'INPUT')!;
  await waitFor(() => expect(upstream).toHaveValue('Root CA (CN=Root)'));
  await u.click(upstream);
  expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Root CA (CN=Root)', 'Edge TLS (CN=edge)']);
  // CAs and certificates in their own groups, not the one a CA issued, and the field says no key is shared.
  expect(screen.getByText('Certificate authorities')).toBeInTheDocument();
  expect(screen.getByText('Self-signed certificates')).toBeInTheDocument();
  expect(screen.getAllByText('Pick the root CA of the server\'s certificate, or a self-signed certificate. No private key is shared.')).not.toHaveLength(0);
  await u.click(screen.getByRole('option', { name: 'Edge TLS (CN=edge)' }));
  expect(screen.queryByText('Certificate private key is unresolved')).not.toBeInTheDocument();
});

it('offers a CA added in another tab when the page is back in focus, keeping unsaved settings', async () => {
  const u = user();
  show();
  const upstream = (await screen.findAllByLabelText('Upstream CA')).find((e) => e.tagName === 'INPUT')!;
  await waitFor(() => expect(upstream).toHaveValue('Root CA (CN=Root)'));
  await u.click(upstream);
  await u.click(screen.getByRole('option', { name: 'Edge TLS (CN=edge)' }));
  cas = [ca('ca_root', 'Root CA', 'Root'), ca('ca_lab', 'Lab CA', 'Lab')];
  window.dispatchEvent(new Event('focus'));
  await u.click(upstream);
  expect(await screen.findByRole('option', { name: 'Lab CA (CN=Lab)' })).toBeInTheDocument();
  expect(upstream).toHaveValue('Edge TLS (CN=edge)');
});

it('keeps each row\'s secret with its row, asks again for an unresolved one, and names a new row\'s', async () => {
  const u = user();
  const bodies = show();
  const destinations = await screen.findByRole('table', { name: 'Destinations' });
  const rows = within(destinations).getAllByRole('row').slice(1);
  // A restore left b's secret unresolved: its row says so, not that it is set. Its CA was deleted.
  expect(rows.map((row) => row.textContent)).toEqual([expect.stringContaining('aRoot CASet'), expect.stringContaining('bca_gone (missing)Unresolved')]);
  expect(within(rows[1]).getByText('Unresolved secret')).toBeInTheDocument();
  expect(within(rows[1]).getByText('Unresolved')).toHaveClass('error-text');
  expect(within(rows[0]).queryByText('Unresolved secret')).not.toBeInTheDocument();

  await u.click(screen.getByRole('button', { name: 'Edit b' }));
  const b = await drawer('Edit Destinations: b');
  expect(within(b).getByRole('status', { name: 'Unresolved secret' })).toBeInTheDocument();
  expect(within(b).getByText('Unresolved secret. Enter a new value to restore it.')).toBeInTheDocument();
  await u.type(within(b).getByLabelText('Password'), 'bravo-new');
  // A replacement typed: no more warning, and a reminder to save it.
  expect(within(b).queryByRole('status', { name: 'Unresolved secret' })).not.toBeInTheDocument();
  expect(within(b).getByText('New value entered. Save settings to store it.')).toBeInTheDocument();
  await u.click(within(b).getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(screen.queryByText('Unresolved secret')).not.toBeInTheDocument();

  // The first row goes: the second keeps its own secret.
  await u.click(screen.getByRole('button', { name: 'Delete a' }));
  await u.click(screen.getByRole('button', { name: 'Add to Destinations' }));
  const c = await drawer('Add to Destinations');
  await u.type(within(c).getByLabelText(/^Name/), 'c');
  expect(within(c).getByText('Write-only secret. Values are never displayed after saving.')).toBeInTheDocument();
  await u.type(within(c).getByLabelText('Password'), 'charlie');
  await u.click(within(c).getByRole('button', { name: 'Add' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect(bodies[0].settings?.destinations).toEqual([
    { name: 'b', ca: 'ca_gone', password: { secret: 'password_bbbbbbbbbbbb', set: 'bravo-new', expectedVersion: '0' } },
    { name: 'c', password: { secret: expect.stringMatching(/^password_[0-9a-f]{12}$/), set: 'charlie', expectedVersion: '0' } },
  ]);
});

it('sends a row\'s stored secret back by name, and leaves out one removed', async () => {
  const u = user();
  const bodies = show();
  await u.click(await screen.findByRole('button', { name: 'Edit a' }));
  const a = await drawer('Edit Destinations: a');
  expect(within(a).getByText('Stored securely. Leave blank to keep the current value.')).toBeInTheDocument();
  await u.click(within(a).getByRole('button', { name: 'Done' }));
  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect(bodies[0].settings?.destinations).toEqual([
    { name: 'a', ca: 'ca_root', password: { secret: 'password_aaaaaaaaaaaa' } },
    { name: 'b', ca: 'ca_gone', password: { secret: 'password_bbbbbbbbbbbb', unresolved: true } },
  ]);

  await u.click(screen.getByRole('button', { name: 'Edit a' }));
  const again = await drawer('Edit Destinations: a');
  await u.click(within(again).getByRole('checkbox', { name: 'Remove stored password' }));
  await u.click(within(again).getByRole('button', { name: 'Done' }));
  await u.click(screen.getByRole('button', { name: 'Save settings' }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect((bodies[1].settings?.destinations as unknown[])[0]).toEqual({ name: 'a', ca: 'ca_root' });
});
