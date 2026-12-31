import { fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { caPem, selfSignedPem } from '../test/pem';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render, screen, waitFor, within } from '../test/render';
import type { Session } from '../types';
import { OpenVPNScreen } from './OpenVPNScreen';

afterEach(() => {
  vi.restoreAllMocks();
});

const adminSession: Session = {
  account: { id: 'usr_1', login: 'admin', displayName: 'Administrator' },
  capabilities: ['configuration.read', 'configuration.write', 'vpn.read', 'vpn.control', 'certificates.manage'],
  csrfToken: 'csrf',
  expiresAt: '2026-11-29T00:00:00Z',
  idleTimeoutSeconds: 900
};

const list = (items: unknown[]) => () => jsonResponse(200, { state: 'saved', savedVersion: '5', items });
const zone = { version: '1', value: { id: 'zon_vpn', name: 'VPN', color: 'blue' } };
const ca = {
  version: '1',
  value: { id: 'ca_vpn', name: 'VPN CA', subject: 'CN=VPN CA', serial: '01', fingerprintSha256: 'aa', notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z', certPem: caPem },
};
// A self-signed certificate added as a trust anchor (#490): no CA, never offered as an instance's CA.
const anchor = {
  version: '1',
  value: { id: 'ca_nas', name: 'NAS', subject: 'CN=self.example', serial: '03', fingerprintSha256: 'cc', notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z', certPem: selfSignedPem },
};
const cert = (id: string, name: string) => ({
  version: '1',
  value: {
    id, name, caId: 'ca_vpn', subject: `CN=${name}`, serial: '02', fingerprintSha256: 'bb', notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z',
    certPem: 'PEM', keyRef: { secret: `pki_${id}`, isSet: true, version: '1' }, keyAlgorithm: 'ecdsa-p256',
  },
});
const server = {
  version: '4',
  value: {
    id: 'ovp_road', name: 'Road', enabled: true, role: 'server', ifname: 'ovpn0', zone: 'zon_vpn', protocol: 'udp', port: 1194, dco: true,
    caId: 'ca_vpn', certId: 'crt_vpn', dataCiphers: ['AES-256-GCM', 'CHACHA20-POLY1305'], allowListenPort: true, tunnelNetwork4: '10.8.0.0/24',
  },
};
const client = {
  version: '2',
  value: {
    id: 'ovp_hq', name: 'HQ', enabled: true, role: 'client', ifname: 'ovpn1', zone: 'zon_vpn', protocol: 'tcp', port: 443, dco: true, caId: 'ca_vpn',
    dataCiphers: ['AES-256-GCM'], remoteHost: 'hq.example.com', serverName: 'hq.example.com', username: 'branch', passwordRef: { secret: 'openvpn_hq', isSet: true, version: '3' },
  },
};
const status = {
  items: [
    {
      id: 'ovp_road', name: 'Road', role: 'server', ifname: 'ovpn0', applied: true, activeState: 'active', state: 'CONNECTED', dcoEnabled: true,
      clients: [{ cid: '7', commonName: 'laptop', realAddress: '198.51.100.4:51000', virtualAddress: '10.8.0.6', bytesReceived: 2048, bytesSent: 4096, connectedSince: 1795860000 }],
    },
    { id: 'ovp_hq', name: 'HQ', role: 'client', ifname: 'ovpn1', applied: true, activeState: 'active', state: 'RECONNECTING', clients: [] },
  ],
};

function routes(extra: Record<string, (init?: RequestInit) => Response | Promise<Response>>) {
  fetchRoutes({
    '/api/v1/config/vpn/openvpn': list([server, client]),
    '/api/v1/config/zones': list([zone]),
    '/api/v1/config/segments': list([]),
    '/api/v1/config/pki/cas': list([anchor, ca]),
    '/api/v1/config/pki/certificates': list([cert('crt_vpn', 'vpn'), cert('crt_laptop', 'laptop')]),
    '/api/v1/config/pki/tls-crypt-keys': list([]),
    '/api/v1/config/management': () => jsonResponse(200, { version: '1', value: { segment: 'seg_lan' } }),
    '/api/v1/status/vpn/openvpn': () => jsonResponse(200, status),
    ...extra,
  });
}

describe('OpenVPNScreen', () => {
  it('shows live state, disconnects a client, creates a server, edits a client keeping its password, and deletes', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let kicked = 0;
    let created: unknown;
    let updated: unknown;
    let updatedIfMatch: string | null = null;
    let deletedIfMatch: string | null = null;
    routes({
      'POST /api/v1/vpn/openvpn/ovp_road/clients/7/disconnect': () => {
        kicked += 1;
        return jsonResponse(200, { ok: true });
      },
      'POST /api/v1/config/vpn/openvpn': (init) => {
        created = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(201, { state: 'saved', savedVersion: '6', version: '1', value: { ...server.value, id: 'ovp_new', name: 'Sites' } });
      },
      'PUT /api/v1/config/vpn/openvpn/ovp_hq': (init) => {
        updated = JSON.parse(String(init?.body ?? '{}'));
        updatedIfMatch = new Headers(init?.headers).get('If-Match');
        return jsonResponse(200, { state: 'saved', savedVersion: '7', ...client });
      },
      'DELETE /api/v1/config/vpn/openvpn/ovp_hq': (init) => {
        deletedIfMatch = new Headers(init?.headers).get('If-Match');
        return jsonResponse(200, { state: 'saved', savedVersion: '8' });
      },
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={onSaved} onSessionLost={vi.fn()} />);

    expect(await screen.findByText('Road')).toBeInTheDocument();
    expect(await screen.findByText('1 client connected')).toBeInTheDocument();
    expect(screen.getByText('reconnecting')).toBeInTheDocument();
    expect(screen.getByText('laptop')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Disconnect laptop' }));
    await waitFor(() => expect(kicked).toBe(1));
    expect(await screen.findByText('Disconnected OpenVPN client "laptop".')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Add instance' }));
    const add = await screen.findByRole('dialog', { name: 'Add OpenVPN instance' });
    fireEvent.change(within(add).getByLabelText(/^Name/), { target: { value: 'Sites' } });
    await user.click(within(add).getByLabelText(/^Certificate authority/, { selector: 'input' }));
    expect(await screen.findByRole('option', { name: 'VPN CA (CN=VPN CA)' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /^NAS/ })).not.toBeInTheDocument();
    await user.click(within(add).getByLabelText(/^Server certificate/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: 'vpn (CN=vpn)' }));
    await user.click(within(add).getByRole('button', { name: 'Add override' }));
    // An override without a common name is refused on its own row, which takes the focus.
    await user.click(within(add).getByRole('button', { name: 'Save' }));
    expect(await within(add).findByText("Enter the client's common name.")).toBeInTheDocument();
    expect(within(add).getByLabelText('Common name 1')).toHaveFocus();
    expect(within(add).getByLabelText('Common name 1')).toHaveAttribute('aria-invalid', 'true');
    // Removing a row drops the row errors, which go by position.
    await user.click(within(add).getByRole('button', { name: 'Remove override 1' }));
    expect(within(add).queryByText("Enter the client's common name.")).not.toBeInTheDocument();
    await user.click(within(add).getByRole('button', { name: 'Add override' }));
    expect(within(add).getByLabelText('Common name 1')).not.toHaveAttribute('aria-invalid');
    fireEvent.change(within(add).getByLabelText('Common name 1'), { target: { value: 'branch-1' } });
    fireEvent.change(within(add).getByLabelText('Networks behind it 1'), { target: { value: '10.50.0.0/24' } });
    await user.click(within(add).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(created).toMatchObject({
      name: 'Sites', role: 'server', ifname: 'ovpn2', zone: 'zon_vpn', protocol: 'udp', port: 1194, caId: 'ca_vpn', certId: 'crt_vpn',
      tunnelNetwork4: '10.8.0.0/24', clientOverrides: [{ commonName: 'branch-1', remoteSubnets: ['10.50.0.0/24'] }],
    }));
    expect(created).not.toHaveProperty('remoteHost');

    await user.click(screen.getByRole('button', { name: 'Edit OpenVPN instance HQ' }));
    const edit = await screen.findByRole('dialog', { name: 'Edit OpenVPN instance' });
    fireEvent.change(within(edit).getByLabelText(/^Server address/), { target: { value: 'vpn2.example.com' } });
    await user.click(within(edit).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(updatedIfMatch).toBe('"ovp_hq.2"'));
    expect(updated).toMatchObject({ role: 'client', remoteHost: 'vpn2.example.com', serverName: 'hq.example.com', username: 'branch', passwordRef: {} });
    expect(updated).not.toHaveProperty('tunnelNetwork4');

    await user.click(screen.getByRole('button', { name: 'Delete OpenVPN instance HQ' }));
    const del = await screen.findByRole('dialog', { name: 'Delete OpenVPN instance' });
    await user.click(within(del).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(deletedIfMatch).toBe('"ovp_hq.2"'));
    expect(onSaved).toHaveBeenCalledTimes(3);
  });

  it('refuses a client without credentials before saving', async () => {
    const user = userEvent.setup();
    const post = vi.fn();
    routes({ 'POST /api/v1/config/vpn/openvpn': () => { post(); return jsonResponse(500, {}); } });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Add instance' }));
    const add = await screen.findByRole('dialog', { name: 'Add OpenVPN instance' });
    fireEvent.change(within(add).getByLabelText(/^Name/), { target: { value: 'Upstream' } });
    await user.click(within(add).getByLabelText(/^Role/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: 'Client' }));
    fireEvent.change(within(add).getByLabelText(/^Server address/), { target: { value: 'vpn.example.com' } });
    await user.click(within(add).getByRole('button', { name: 'Save' }));
    // A client names the server it accepts (#505).
    expect(await within(add).findByText("Enter the common name of the server's certificate.")).toBeInTheDocument();
    expect(within(add).getByLabelText(/^Server certificate name/)).toHaveFocus();
    fireEvent.change(within(add).getByLabelText(/^Server certificate name/), { target: { value: 'vpn.example.com' } });
    await user.click(within(add).getByRole('button', { name: 'Save' }));
    expect(await within(add).findByText('Select a certificate, or enter a username and password.')).toBeInTheDocument();
    // The first refused field takes the focus.
    expect(within(add).getByLabelText(/^Client certificate/, { selector: 'input' })).toHaveFocus();
    expect(post).not.toHaveBeenCalled();
  });

  it('generates a client profile with the key only when asked', async () => {
    const user = userEvent.setup();
    let body: unknown;
    routes({
      'POST /api/v1/vpn/openvpn/ovp_road/client-profile': (init) => {
        body = JSON.parse(String(init?.body ?? '{}'));
        return new Response('client\nremote vpn.example.com 1194\n', {
          status: 200,
          headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Disposition': 'attachment; filename="ovpn0.ovpn"' },
        });
      },
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Client profile for Road' }));
    const dialog = await screen.findByRole('dialog', { name: /Client profile/ });
    await user.click(within(dialog).getByRole('button', { name: 'Generate' }));
    expect(await within(dialog).findByText('Enter the address or hostname clients reach the server at.')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^Server address/), { target: { value: 'vpn.example.com' } });
    await user.click(within(dialog).getByLabelText(/^Client certificate/, { selector: 'input' }));
    // The server's own certificate is not offered.
    expect(screen.queryByRole('option', { name: 'vpn (CN=vpn)' })).not.toBeInTheDocument();
    await user.click(await screen.findByRole('option', { name: 'laptop (CN=laptop)' }));
    await user.click(within(dialog).getByLabelText("Include the certificate's private key"));
    await user.click(within(dialog).getByRole('button', { name: 'Generate' }));
    await waitFor(() => expect(body).toEqual({ remoteHost: 'vpn.example.com', certId: 'crt_laptop', includePrivateKey: true }));
    expect(await within(dialog).findByDisplayValue(/remote vpn\.example\.com 1194/)).toBeInTheDocument();
    // A changed input hides the profile it no longer describes.
    fireEvent.change(within(dialog).getByLabelText(/^Server address/), { target: { value: 'vpn2.example.com' } });
    expect(within(dialog).queryByRole('button', { name: 'Download' })).not.toBeInTheDocument();
  });

  it('imports a client profile after a review, asking for what the profile leaves out', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    const sent: Array<Record<string, unknown>> = [];
    const preview = {
      remoteHost: 'vpn.example.com', port: 443, protocol: 'tcp', serverName: '', credentials: true, tlsCryptKey: 'v2-client',
      cas: [{ subject: 'CN=HQ Staff', notAfter: '2027-01-01T00:00:00Z' }, { subject: 'CN=HQ Root', notAfter: '2036-01-01T00:00:00Z', storedName: 'HQ Root' }],
      certificate: { subject: 'CN=branch', notAfter: '2027-01-01T00:00:00Z', keyAlgorithm: 'ecdsa-p256' },
    };
    routes({
      'POST /api/v1/vpn/openvpn/import-profile': (init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        sent.push(body);
        if (body.preview) return jsonResponse(200, preview);
        if (sent.length === 2) {
          return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/operations/3/value/name', message: 'The name is taken.' }] } });
        }
        if (sent.length === 3) {
          return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [
            { path: '/operations/0/value/name', message: 'The name is too long.' },
            { path: '/operations/3/value/passwordRef/set', message: 'The password is refused.' },
          ] } });
        }
        return jsonResponse(201, { ...client, value: { ...client.value, id: 'ovp_new', name: body.name } });
      },
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={onSaved} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Import profile' }));
    const dialog = await screen.findByRole('dialog', { name: 'Import OpenVPN client profile' });
    await user.click(within(dialog).getByRole('button', { name: 'Review' }));
    expect(await within(dialog).findByText('Choose a profile file or paste the profile.')).toBeInTheDocument();
    const file = new File(['client\nremote vpn.example.com 443 tcp\n'], 'hq.ovpn', { type: 'text/plain' });
    await user.upload(dialog.querySelector('input[type="file"]') as HTMLInputElement, file);
    await user.click(within(dialog).getByRole('button', { name: 'Review' }));
    expect(await within(dialog).findByText('vpn.example.com port 443 (TCP)')).toBeInTheDocument();
    expect(sent[0]).toEqual({ profile: 'client\nremote vpn.example.com 443 tcp\n', preview: true });
    expect(within(dialog).getByText('Client certificate CN=branch, with a username and password')).toBeInTheDocument();
    expect(within(dialog).getByText('TLS-Crypt v2 client key')).toBeInTheDocument();
    // The name comes from the file; the zone, the server name the profile does not pin, and the credentials are asked for.
    expect(within(dialog).getByLabelText(/^Name/)).toHaveValue('hq');
    expect(within(dialog).getByLabelText(/^Name/)).toHaveFocus();
    await user.click(within(dialog).getByRole('button', { name: 'Import' }));
    expect(await within(dialog).findByText('Select a firewall zone.')).toBeInTheDocument();
    expect(within(dialog).getByText('Enter the username.')).toBeInTheDocument();
    expect(within(dialog).getByText('Enter the password.')).toBeInTheDocument();
    // The first refused field is focused.
    await waitFor(() => expect(within(dialog).getByLabelText(/^Firewall zone/, { selector: 'input' })).toHaveFocus());
    expect(sent).toHaveLength(1);
    await user.click(within(dialog).getByLabelText(/^Firewall zone/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: 'VPN' }));
    // Editing a field clears its refusal alone.
    expect(within(dialog).queryByText('Select a firewall zone.')).not.toBeInTheDocument();
    expect(within(dialog).getByText('Enter the username.')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^Server certificate name/), { target: { value: 'vpn.example.com' } });
    fireEvent.change(within(dialog).getByLabelText(/^Username/), { target: { value: 'branch' } });
    expect(within(dialog).queryByText('Enter the username.')).not.toBeInTheDocument();
    expect(within(dialog).getByText('Enter the password.')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^Password/), { target: { value: 'secret' } });
    expect(within(dialog).queryByText('Enter the password.')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Import' }));
    // A refused name, here a derived object's, shows on the name field.
    expect(await within(dialog).findByText('The name is taken.')).toBeInTheDocument();
    expect(within(dialog).getByLabelText(/^Name/)).toHaveAttribute('aria-invalid', 'true');
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'HQ 2' } });
    expect(within(dialog).queryByText('The name is taken.')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Import' }));
    // A CA the import adds is named after the instance: its name's refusal is the name's. One under the password's
    // reference is the password's.
    expect(await within(dialog).findByText('The name is too long.')).toBeInTheDocument();
    expect(within(dialog).getByLabelText(/^Name/)).toHaveAttribute('aria-invalid', 'true');
    expect(within(dialog).getByText('The password is refused.')).toBeInTheDocument();
    await waitFor(() => expect(within(dialog).getByLabelText(/^Name/)).toHaveFocus());
    await user.click(within(dialog).getByRole('button', { name: 'Import' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Import OpenVPN client profile' })).not.toBeInTheDocument());
    expect(sent[3]).toEqual({ profile: 'client\nremote vpn.example.com 443 tcp\n', name: 'HQ 2', zone: 'zon_vpn', serverName: 'vpn.example.com', username: 'branch', password: 'secret' });
    expect(await screen.findByText('Imported OpenVPN instance "HQ 2".')).toBeInTheDocument();
    expect(onSaved).toHaveBeenCalled();
  });

  it('shows why a profile cannot be imported', async () => {
    const user = userEvent.setup();
    routes({
      'POST /api/v1/vpn/openvpn/import-profile': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', key: 'common.requestInvalid',
        details: [{ path: '/profile', key: 'openvpn.import.directiveUnsupported', message: 'x', params: { line: 4, directive: 'up' } }] } }),
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Import profile' }));
    const dialog = await screen.findByRole('dialog', { name: 'Import OpenVPN client profile' });
    fireEvent.change(within(dialog).getByLabelText('Or paste the profile'), { target: { value: 'client\nup /bin/sh\n' } });
    await user.click(within(dialog).getByRole('button', { name: 'Review' }));
    expect(await within(dialog).findByText(/Line 4: Andaru does not import up\./)).toBeInTheDocument();
    // The profile's refusal alone, without the request's general one.
    expect(within(dialog).getByRole('alert')).not.toHaveTextContent(/not valid/);
  });

  it('does not say that a profile may have been saved when its review got no answer, as a review saves nothing', async () => {
    const user = userEvent.setup();
    routes({ 'POST /api/v1/vpn/openvpn/import-profile': () => jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } }) });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Import profile' }));
    const dialog = await screen.findByRole('dialog', { name: 'Import OpenVPN client profile' });
    fireEvent.change(within(dialog).getByLabelText('Or paste the profile'), { target: { value: 'client\n' } });
    await user.click(within(dialog).getByRole('button', { name: 'Review' }));
    expect(await within(dialog).findByRole('alert')).not.toHaveTextContent('may have been saved');
  });

  it('keeps what was typed across Back, reviews once at a time, and names the instance after a new file', async () => {
    const user = userEvent.setup();
    const sent: Array<Record<string, unknown>> = [];
    const pending: Array<() => void> = [];
    const preview: { serverName: string } & Record<string, unknown> = {
      remoteHost: 'vpn.example.com', port: 1194, protocol: 'udp', serverName: '', credentials: true, tlsCryptKey: '',
      cas: [{ subject: 'CN=HQ', notAfter: '2027-01-01T00:00:00Z' }], certificate: null,
    };
    routes({
      'POST /api/v1/vpn/openvpn/import-profile': (init) => {
        sent.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return new Promise<Response>((resolve) => { pending.push(() => resolve(jsonResponse(200, preview))); });
      },
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Import profile' }));
    const dialog = await screen.findByRole('dialog', { name: 'Import OpenVPN client profile' });
    await user.upload(dialog.querySelector('input[type="file"]') as HTMLInputElement, new File(['client\n'], 'hq.ovpn', { type: 'text/plain' }));
    const form = dialog.querySelector('form') as HTMLFormElement;
    fireEvent.submit(form);
    fireEvent.submit(form);
    await waitFor(() => expect(pending).toHaveLength(1));
    pending[0]();
    const name = await within(dialog).findByLabelText(/^Name/);
    expect(sent).toHaveLength(1);
    expect(name).toHaveValue('hq');
    fireEvent.change(within(dialog).getByLabelText(/^Server certificate name/), { target: { value: 'vpn.example.com' } });
    fireEvent.change(within(dialog).getByLabelText(/^Username/), { target: { value: 'branch' } });
    fireEvent.change(within(dialog).getByLabelText(/^Password/), { target: { value: 'secret' } });
    await user.click(within(dialog).getByRole('button', { name: 'Import' }));
    expect(await within(dialog).findByText('Select a firewall zone.')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Back' }));
    // A file the name was not typed for names the instance.
    await user.upload(dialog.querySelector('input[type="file"]') as HTMLInputElement, new File(['client\n'], 'branch.ovpn', { type: 'text/plain' }));
    await user.click(within(dialog).getByRole('button', { name: 'Review' }));
    await waitFor(() => expect(pending).toHaveLength(2));
    pending[1]();
    expect(await within(dialog).findByLabelText(/^Name/)).toHaveValue('branch');
    expect(within(dialog).getByLabelText(/^Server certificate name/)).toHaveValue('vpn.example.com');
    // The credentials are another server's: Back clears both.
    expect(within(dialog).getByLabelText(/^Username/)).toHaveValue('');
    expect(within(dialog).getByLabelText(/^Password/)).toHaveValue('');
    expect(within(dialog).queryByText('Select a firewall zone.')).not.toBeInTheDocument();
    // A name the user typed stays.
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'Mine' } });
    await user.click(within(dialog).getByRole('button', { name: 'Back' }));
    await user.upload(dialog.querySelector('input[type="file"]') as HTMLInputElement, new File(['client\n'], 'other.ovpn', { type: 'text/plain' }));
    await user.click(within(dialog).getByRole('button', { name: 'Review' }));
    await waitFor(() => expect(pending).toHaveLength(3));
    preview.serverName = 'pinned.example.com';
    pending[2]();
    expect(await within(dialog).findByLabelText(/^Name/)).toHaveValue('Mine');
    expect(within(dialog).getByLabelText(/^Server certificate name/)).toHaveValue('pinned.example.com');
    // Back returns to the file; the name the last profile pinned is not the next one's.
    await user.click(within(dialog).getByRole('button', { name: 'Back' }));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: /^Profile file/ })).toHaveFocus());
    preview.serverName = '';
    await user.click(within(dialog).getByRole('button', { name: 'Review' }));
    await waitFor(() => expect(pending).toHaveLength(4));
    pending[3]();
    expect(await within(dialog).findByLabelText(/^Server certificate name/)).toHaveValue('');
  });

  it('maps override errors to their row and leaves listen segments out with the port closed', async () => {
    const user = userEvent.setup();
    let sent: Record<string, unknown> | undefined;
    const withSegments = { ...server, value: { ...server.value, allowListenSegments: ['seg_wan'], clientOverrides: [{ commonName: 'branch-1', staticIp4: '10.9.0.5' }] } };
    fetchRoutes({
      '/api/v1/config/vpn/openvpn': list([withSegments]),
      '/api/v1/config/zones': list([zone]),
      '/api/v1/config/segments': list([]),
      '/api/v1/config/pki/cas': list([ca]),
      '/api/v1/config/pki/certificates': list([cert('crt_vpn', 'vpn')]),
      '/api/v1/config/pki/tls-crypt-keys': list([]),
      '/api/v1/status/vpn/openvpn': () => jsonResponse(200, { items: [] }),
      'PUT /api/v1/config/vpn/openvpn/ovp_road': (init) => {
        sent = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/clientOverrides/0/staticIp4', message: 'Expected a client address in the tunnel network.' }] } });
      },
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Edit OpenVPN instance Road' }));
    const edit = await screen.findByRole('dialog', { name: 'Edit OpenVPN instance' });
    await user.click(within(edit).getByLabelText('Open the listen port in the firewall'));
    await user.click(within(edit).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent).toBeDefined());
    expect(sent).toMatchObject({ allowListenPort: false });
    expect(sent).not.toHaveProperty('allowListenSegments');
    expect(await within(edit).findByText('Expected a client address in the tunnel network.')).toBeInTheDocument();
    expect(within(edit).getByLabelText('Tunnel address 1')).toHaveAttribute('aria-invalid', 'true');
  });

  it('shows a refused server name on its field', async () => {
    const user = userEvent.setup();
    routes({
      'PUT /api/v1/config/vpn/openvpn/ovp_hq': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/serverName', message: 'Expected the common name.' }] } }),
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Edit OpenVPN instance HQ' }));
    const edit = await screen.findByRole('dialog', { name: 'Edit OpenVPN instance' });
    await user.click(within(edit).getByRole('button', { name: 'Save' }));
    expect(await within(edit).findByText('Expected the common name.')).toBeInTheDocument();
    expect(within(edit).getByLabelText(/^Server certificate name/)).toHaveAttribute('aria-invalid', 'true');
  });

  it('offers each role the tls-crypt keys it can use, and keeps a chosen key that does not fit', async () => {
    const user = userEvent.setup();
    const key = (id: string, name: string, kind?: string) => ({ version: '1', value: { id, name, keyRef: { secret: `pki_${id}`, isSet: true, version: '1' }, ...(kind ? { kind } : {}) } });
    routes({
      '/api/v1/config/vpn/openvpn': list([server, { ...client, value: { ...client.value, tlsCryptKeyId: 'tck_srv' } }]),
      '/api/v1/config/pki/tls-crypt-keys': list([key('tck_srv', 'Own server key', 'v2-server'), key('tck_cli', 'HQ client key', 'v2-client'), key('tck_static', 'Shared key', 'static'), key('tck_unset', 'Unset key')]),
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    const options = async (dialog: HTMLElement) => {
      await user.click(within(dialog).getByLabelText(/^tls-crypt key/, { selector: 'input' }));
      return (await screen.findAllByRole('option')).map((o) => o.textContent);
    };
    await user.click(await screen.findByRole('button', { name: 'Edit OpenVPN instance Road' }));
    const road = await screen.findByRole('dialog', { name: 'Edit OpenVPN instance' });
    expect(await options(road)).toEqual(['Own server key', 'Shared key', 'Unset key']);
    await user.click(within(road).getByRole('button', { name: 'Cancel' }));
    await user.click(await screen.findByRole('button', { name: 'Edit OpenVPN instance HQ' }));
    const hq = await screen.findByRole('dialog', { name: 'Edit OpenVPN instance' });
    // The server key HQ holds stays listed, for the save to refuse; the other choices fit a client.
    expect(await options(hq)).toEqual(['HQ client key', 'Own server key (not for this role)', 'Shared key', 'Unset key']);
  });

  it('offers an enabled client with uplink NAT no management zone', async () => {
    const user = userEvent.setup();
    routes({
      '/api/v1/config/zones': list([zone, { version: '1', value: { id: 'zon_tailnet', name: 'Tailnet', color: 'teal' } }]),
      '/api/v1/config/management': () => jsonResponse(200, { version: '1', value: { segment: 'seg_lan', zones: ['zon_tailnet'] } }),
    });
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Edit OpenVPN instance HQ' }));
    const hq = await screen.findByRole('dialog', { name: 'Edit OpenVPN instance' });
    const options = async () => {
      await user.click(within(hq).getByLabelText(/^Firewall zone/, { selector: 'input' }));
      const names = (await screen.findAllByRole('option')).map((o) => o.textContent);
      await user.keyboard('{Escape}');
      return names;
    };
    expect(await options()).toEqual(['Tailnet', 'VPN']);
    await user.click(within(hq).getByLabelText(/uplink/i));
    expect(await options()).toEqual(['VPN']);
    // A disabled client may sit in one: it puts nothing there.
    await user.click(within(hq).getByLabelText('Enabled'));
    expect(await options()).toEqual(['Tailnet', 'VPN']);
  });

  it('shows status alone to a status reader', async () => {
    routes({});
    render(<OpenVPNScreen api={new ApiClient('csrf')} session={{ ...adminSession, capabilities: ['vpn.read'] }} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    expect(await screen.findByText('1 client connected')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add instance' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Disconnect laptop' })).not.toBeInTheDocument();
  });
});
