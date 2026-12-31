import { fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render, screen, waitFor, within } from '../test/render';
import type { Session, WireGuardInterface } from '../types';
import { WireGuardScreen } from './WireGuardScreen';

afterEach(() => {
  vi.restoreAllMocks();
});

const adminSession: Session = {
  account: { id: 'usr_1', login: 'admin', displayName: 'Administrator' },
  capabilities: ['configuration.read', 'configuration.write', 'vpn.read', 'vpn.control'],
  csrfToken: 'csrf',
  expiresAt: '2026-11-29T00:00:00Z',
  idleTimeoutSeconds: 900
};

const readOnlySession: Session = {
  ...adminSession,
  capabilities: ['configuration.read', 'vpn.read'],
};

const sampleZone = {
  version: '1',
  value: { id: 'zon_vpn', name: 'VPN' },
};

const sampleSegment = {
  version: '1',
  value: {
    id: 'seg_wan',
    name: 'WAN',
    link: 'lnk_wan',
    zone: 'zon_wan',
    addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } },
  },
};

const samplePeer = {
  id: 'wgp_00000000-0000-4000-8000-000000000010',
  name: 'Workstation',
  enabled: true,
  publicKey: 'PEER_PUB_KEY_12345678901234567890123456789=',
  presharedKeyRef: { secret: 'wg_psk_01', isSet: true, version: '1' },
  allowedIps: ['10.200.0.2/32'],
  persistentKeepalive: 25,
  routeAllowedIps: true,
};

const sampleIface: WireGuardInterface = {
  id: 'wg_00000000-0000-4000-8000-000000000001',
  name: 'Remote Access',
  description: 'Laptops and mobile devices',
  ifname: 'wg0',
  enabled: true,
  zone: 'zon_vpn',
  listenPort: 51820,
  allowListenPort: true,
  mtu: 1420,
  addresses: ['10.200.0.1/24'],
  privateKeyRef: { secret: 'wg_key_01', isSet: true, version: '1' },
  publicKey: 'SERVER_PUB_KEY_123456789012345678901234567=',
  peers: [samplePeer],
};

describe('WireGuardScreen', () => {
  it('renders interfaces and live peer status, creates an interface with keypair generation, adds a peer with client-side key injection into QR/config export, and deletes with If-Match', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let createdIfaceBody: unknown;
    let updatedPeerBody: unknown;
    let exportBody: unknown;
    let deletedIfMatch: string | null = null;
    let currentIface: WireGuardInterface = sampleIface;
    let currentVersion = '2';

    fetchRoutes({
      '/api/v1/config/vpn/wireguard': () => jsonResponse(200, {
        state: 'saved',
        savedVersion: '5',
        items: [{ version: currentVersion, value: currentIface }],
      }),
      '/api/v1/config/zones': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleZone] }),
      '/api/v1/config/segments': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleSegment] }),
      '/api/v1/status/vpn/wireguard': () => jsonResponse(200, {
        items: [
          {
            id: sampleIface.id,
            ifname: 'wg0',
            publicKey: sampleIface.publicKey,
            listenPort: 51820,
            active: true,
            peers: [
              {
                id: samplePeer.id,
                name: 'Workstation',
                publicKey: samplePeer.publicKey,
                endpoint: '198.51.100.10:53120',
                latestHandshakeAt: '2026-11-28T06:50:00Z',
                rxBytes: 2048,
                txBytes: 4096,
                online: true,
                applied: true,
              },
            ],
          },
        ],
      }),
      'POST /api/v1/vpn/wireguard/keypair': (init) => {
        const req = JSON.parse(String(init?.body ?? '{}')) as { includePsk?: boolean };
        return jsonResponse(200, {
          privateKey: req.includePsk ? 'CLIENT_PRIV_KEY_SECRET_44_CHARS_1234567890=' : 'IFACE_PRIV_KEY_SECRET_44_CHARS_12345678901=',
          publicKey: req.includePsk ? 'CLIENT_PUB_KEY_123456789012345678901234567=' : 'IFACE_PUB_KEY_1234567890123456789012345678=',
          ...(req.includePsk ? { presharedKey: 'GENERATED_PSK_1234567890123456789012345678=' } : {}),
        });
      },
      'POST /api/v1/config/vpn/wireguard': (init) => {
        createdIfaceBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(201, {
          state: 'saved',
          savedVersion: '6',
          version: '6',
          value: { ...sampleIface, id: 'wg_new', name: 'Site B', ifname: 'wg1', peers: [] },
        });
      },
      [`PUT /api/v1/config/vpn/wireguard/${sampleIface.id}`]: (init) => {
        updatedPeerBody = JSON.parse(String(init?.body ?? '{}'));
        currentVersion = '7';
        currentIface = {
          ...sampleIface,
          peers: [
            samplePeer,
            {
              id: 'wgp_phone',
              name: 'Phone',
              enabled: true,
              publicKey: 'CLIENT_PUB_KEY_123456789012345678901234567=',
              presharedKeyRef: { secret: 'wg_psk_02', isSet: true, version: '1' },
              allowedIps: ['10.200.0.3/32'],
              routeAllowedIps: true,
            },
          ],
        };
        return jsonResponse(200, {
          state: 'saved',
          savedVersion: '7',
          version: '7',
          value: currentIface,
        });
      },
      [`POST /api/v1/vpn/wireguard/${sampleIface.id}/peers/wgp_phone/config`]: (init) => {
        exportBody = JSON.parse(String(init?.body ?? '{}'));
        const text = [
          '[Interface]',
          'PrivateKey = <PRIVATE_KEY>',
          'Address = 10.200.0.3/32',
          '',
          '[Peer]',
          `PublicKey = ${sampleIface.publicKey}`,
          'PresharedKey = GENERATED_PSK_1234567890123456789012345678=',
          'AllowedIPs = 0.0.0.0/0',
          'Endpoint = vpn.example.com:51820',
          '',
        ].join('\n');
        return new Response(text, {
          status: 200,
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'Content-Disposition': 'attachment; filename="wg0.conf"',
          },
        });
      },
      [`DELETE /api/v1/config/vpn/wireguard/${sampleIface.id}`]: (init) => {
        deletedIfMatch = new Headers(init?.headers).get('If-Match');
        if (deletedIfMatch !== `"${sampleIface.id}.${currentVersion}"`) {
          return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Stale version.', details: [] } });
        }
        return jsonResponse(200, { state: 'saved', savedVersion: '8' });
      },
    });

    render(
      <WireGuardScreen
        api={new ApiClient('csrf')}
        session={adminSession}
        onSaved={onSaved}
        onSessionLost={vi.fn()}
      />,
    );

    expect(await screen.findByText('Remote Access')).toBeInTheDocument();
    expect(screen.getByText('Workstation')).toBeInTheDocument();
    expect(screen.getByText('Online')).toBeInTheDocument();
    expect(screen.getByText('1/1 peers online')).toBeInTheDocument();
    // An arrow is no word: a screen reader hears which figure is which.
    expect(screen.getByText(/2\.0 KiB/)).toHaveTextContent('↓Received 2.0 KiB · ↑Sent 4.0 KiB');

    // Create new interface with inline keypair generation.
    await user.click(screen.getByRole('button', { name: 'Add interface' }));
    const ifaceDialog = await screen.findByRole('dialog', { name: 'Add WireGuard interface' });
    fireEvent.change(within(ifaceDialog).getByLabelText(/^Name/), { target: { value: 'Site B' } });
    fireEvent.change(within(ifaceDialog).getByLabelText(/^Tunnel addresses/), { target: { value: '10.201.0.1/24' } });
    await user.click(within(ifaceDialog).getByRole('button', { name: 'Generate keypair' }));
    expect(await within(ifaceDialog).findByText('IFACE_PUB_KEY_1234567890123456789012345678=')).toBeInTheDocument();
    await user.click(within(ifaceDialog).getByRole('button', { name: 'Add interface' }));

    await waitFor(() => expect(createdIfaceBody).toMatchObject({
      name: 'Site B',
      ifname: 'wg1',
      listenPort: 51821,
      addresses: ['10.201.0.1/24'],
      privateKeyRef: { set: 'IFACE_PRIV_KEY_SECRET_44_CHARS_12345678901=', expectedVersion: '0' },
    }));

    // Add a peer with generated client keys (client private key must NOT be sent in PUT body).
    await user.click(screen.getByRole('button', { name: 'Add peer to Remote Access' }));
    const peerDialog = await screen.findByRole('dialog', { name: 'Add peer to wg0' });
    fireEvent.change(within(peerDialog).getByLabelText(/^Peer name/), { target: { value: 'Phone' } });
    await user.click(within(peerDialog).getByRole('button', { name: 'Generate client keys' }));
    expect(await within(peerDialog).findByText(/Client private key kept in browser memory/)).toBeInTheDocument();
    fireEvent.change(within(peerDialog).getByLabelText(/^Allowed IPs/), { target: { value: '10.200.0.3/32' } });
    await user.click(within(peerDialog).getByRole('button', { name: 'Add peer' }));

    await waitFor(() => expect(updatedPeerBody).toBeTruthy());
    expect(JSON.stringify(updatedPeerBody)).not.toContain('CLIENT_PRIV_KEY_SECRET');
    expect(await screen.findByText('Phone')).toBeInTheDocument();

    // Open Config / QR export: client private key is pre-filled from browser memory and replaces <PRIVATE_KEY>.
    await user.click(screen.getByRole('button', { name: 'Export config for peer Phone' }));
    const exportDialog = await screen.findByRole('dialog', { name: 'Client configuration — Phone (wg0)' });
    fireEvent.change(within(exportDialog).getByLabelText(/^Firewall endpoint/), { target: { value: 'vpn.example.com:51820' } });
    await user.click(within(exportDialog).getByRole('button', { name: 'Generate config' }));

    await waitFor(() => expect(exportBody).toEqual({
      endpoint: 'vpn.example.com:51820',
      includePsk: true,
    }));
    expect(await within(exportDialog).findByText(/PrivateKey = CLIENT_PRIV_KEY_SECRET_44_CHARS_1234567890=/)).toBeInTheDocument();
    expect(within(exportDialog).getByRole('img', { name: 'WireGuard QR code for Phone' })).toBeInTheDocument();
    await user.click(within(exportDialog).getByRole('button', { name: 'Done' }));

    // Delete interface with current If-Match version (7, after the peer PUT).
    await user.click(screen.getByRole('button', { name: 'Delete interface Remote Access' }));
    const deleteDialog = await screen.findByRole('dialog', { name: 'Delete WireGuard interface' });
    await user.click(within(deleteDialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(deletedIfMatch).toBe(`"${sampleIface.id}.7"`));
    expect(onSaved).toHaveBeenCalled();
  });

  it('says that a reload loses the client\'s private key when the answer to the save was lost', async () => {
    const user = userEvent.setup();
    // The lost save went through, so the second one is refused.
    const answers = [jsonResponse(502, { error: { code: 'BACKEND_UNAVAILABLE', message: 'Unavailable.' } }), jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed since it was read.' } })];
    fetchRoutes({
      '/api/v1/config/vpn/wireguard': { state: 'saved', savedVersion: '5', items: [{ version: '2', value: sampleIface }] },
      '/api/v1/config/zones': { state: 'saved', savedVersion: '5', items: [sampleZone] },
      '/api/v1/config/segments': { state: 'saved', savedVersion: '5', items: [sampleSegment] },
      '/api/v1/status/vpn/wireguard': { items: [] },
      'POST /api/v1/vpn/wireguard/keypair': { publicKey: 'CLIENT_PUB_KEY_123456789012345678901234567=', privateKey: 'CLIENT_PRIV_KEY_SECRET_44_CHARS_1234567890=' },
      [`PUT /api/v1/config/vpn/wireguard/${sampleIface.id}`]: () => answers.shift()!,
    });
    render(<WireGuardScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Add peer to Remote Access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add peer to wg0' });
    fireEvent.change(within(dialog).getByLabelText(/^Peer name/), { target: { value: 'Phone' } });
    await user.click(within(dialog).getByRole('button', { name: 'Generate client keys' }));
    const box = await within(dialog).findByRole('status', { name: /Client private key kept in browser memory/ });
    expect(box).toHaveTextContent('open Config / QR');
    fireEvent.change(within(dialog).getByLabelText(/^Allowed IPs/), { target: { value: '10.200.0.3/32' } });
    await user.click(within(dialog).getByRole('button', { name: 'Add peer' }));
    await within(dialog).findByRole('alert', { name: 'Your changes may have been saved' });
    expect(box).toHaveTextContent('Reloading clears it');
    expect(box).toHaveTextContent('generate new client keys');
    await user.click(within(dialog).getByRole('button', { name: 'Add peer' }));
    await waitFor(() => expect(answers).toHaveLength(0));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Add peer' })).toBeDisabled());
    expect(box).toHaveTextContent('generate new client keys');
  });

  it('keeps the listen segments when the listen port is turned off', async () => {
    const user = userEvent.setup();
    let body: Partial<WireGuardInterface> | undefined;
    fetchRoutes({
      '/api/v1/config/vpn/wireguard': { state: 'saved', savedVersion: '5', items: [{ version: '2', value: { ...sampleIface, allowListenSegments: ['seg_wan'] } }] },
      '/api/v1/config/zones': { state: 'saved', savedVersion: '5', items: [sampleZone] },
      '/api/v1/config/segments': { state: 'saved', savedVersion: '5', items: [sampleSegment] },
      '/api/v1/status/vpn/wireguard': { items: [] },
      [`PUT /api/v1/config/vpn/wireguard/${sampleIface.id}`]: (init) => {
        body = JSON.parse(String(init?.body ?? '{}')) as Partial<WireGuardInterface>;
        return jsonResponse(200, { state: 'saved', savedVersion: '6', version: '3', value: sampleIface });
      },
    });
    render(<WireGuardScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Edit interface Remote Access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit WireGuard interface (wg0)' });
    await user.click(within(dialog).getByLabelText('Allow listen port in firewall input chain'));
    await user.click(within(dialog).getByRole('button', { name: 'Save interface' }));
    await waitFor(() => expect(body).toMatchObject({ allowListenPort: false, allowListenSegments: ['seg_wan'] }));
  });

  it('keeps the pre-shared key of a peer it does not edit', async () => {
    const user = userEvent.setup();
    const other = { ...samplePeer, id: 'wgp_00000000-0000-4000-8000-000000000011', name: 'Tablet', publicKey: 'OTHER_PUB_KEY_1234567890123456789012345678=',
      presharedKeyRef: { secret: 'wg_psk_02', isSet: true, version: '1' } };
    let body: { peers?: Record<string, unknown>[] } | undefined;
    fetchRoutes({
      '/api/v1/config/vpn/wireguard': { state: 'saved', savedVersion: '5', items: [{ version: '2', value: { ...sampleIface, peers: [samplePeer, other] } }] },
      '/api/v1/config/zones': { state: 'saved', savedVersion: '5', items: [sampleZone] },
      '/api/v1/config/segments': { state: 'saved', savedVersion: '5', items: [sampleSegment] },
      '/api/v1/status/vpn/wireguard': { items: [] },
      [`PUT /api/v1/config/vpn/wireguard/${sampleIface.id}`]: (init) => {
        body = JSON.parse(String(init?.body ?? '{}')) as typeof body;
        return jsonResponse(200, { state: 'saved', savedVersion: '6', version: '3', value: sampleIface });
      },
    });
    render(<WireGuardScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Edit peer Workstation' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit peer on wg0' });
    await user.click(within(dialog).getByRole('button', { name: 'Save peer' }));
    await waitFor(() => expect(body?.peers?.find((p) => p.id === other.id)).toMatchObject({ presharedKeyRef: {} }));
  });

  it('shows a peer disabled in the saved settings as live while the kernel still runs it', async () => {
    fetchRoutes({
      '/api/v1/config/vpn/wireguard': { state: 'saved', savedVersion: '5', items: [{ version: '2', value: { ...sampleIface, peers: [{ ...samplePeer, enabled: false }] } }] },
      '/api/v1/config/zones': { state: 'saved', savedVersion: '5', items: [sampleZone] },
      '/api/v1/config/segments': { state: 'saved', savedVersion: '5', items: [sampleSegment] },
      '/api/v1/status/vpn/wireguard': { items: [{ id: sampleIface.id, ifname: 'wg0', publicKey: sampleIface.publicKey, listenPort: 51820, active: true,
        peers: [{ id: samplePeer.id, name: 'Workstation', publicKey: samplePeer.publicKey, rxBytes: 1, txBytes: 1, online: true, applied: true }] }] },
    });
    render(<WireGuardScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    expect(await screen.findByText('Online')).toBeInTheDocument();
  });

  it('shows a peer only its own refusals, and an unresolved key as unresolved', async () => {
    const user = userEvent.setup();
    const other = { ...samplePeer, id: 'wgp_00000000-0000-4000-8000-000000000011', name: 'Tablet', publicKey: 'OTHER_PUB_KEY_1234567890123456789012345678=' };
    fetchRoutes({
      '/api/v1/config/vpn/wireguard': { state: 'saved', savedVersion: '5', items: [{ version: '2', value: { ...sampleIface, privateKeyRef: { ...sampleIface.privateKeyRef, unresolved: true }, peers: [samplePeer, other] } }] },
      '/api/v1/config/zones': { state: 'saved', savedVersion: '5', items: [sampleZone] },
      '/api/v1/config/segments': { state: 'saved', savedVersion: '5', items: [sampleSegment] },
      '/api/v1/status/vpn/wireguard': { items: [] },
      [`PUT /api/v1/config/vpn/wireguard/${sampleIface.id}`]: () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.',
        details: [{ path: '/peers/1/endpoint', message: 'Enter a host and port.' }] } }),
    });
    render(<WireGuardScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Edit peer Workstation' }));
    const peerDialog = await screen.findByRole('dialog', { name: 'Edit peer on wg0' });
    await user.click(within(peerDialog).getByRole('button', { name: 'Save peer' }));
    expect(await within(peerDialog).findByText('Enter a host and port.')).toBeInTheDocument();
    expect(within(peerDialog).getByLabelText(/^Endpoint/)).not.toHaveAttribute('aria-invalid', 'true');
    await user.click(within(peerDialog).getByRole('button', { name: /Cancel/ }));

    await user.click(screen.getByRole('button', { name: 'Edit interface Remote Access' }));
    const ifaceDialog = await screen.findByRole('dialog', { name: 'Edit WireGuard interface (wg0)' });
    expect(within(ifaceDialog).getByPlaceholderText('Key unresolved')).toBeInTheDocument();
  });

  it('says a failed copy without calling it a failed generation', async () => {
    fetchRoutes({
      '/api/v1/config/vpn/wireguard': { state: 'saved', savedVersion: '5', items: [{ version: '2', value: sampleIface }] },
      '/api/v1/config/zones': { state: 'saved', savedVersion: '5', items: [sampleZone] },
      '/api/v1/config/segments': { state: 'saved', savedVersion: '5', items: [sampleSegment] },
      '/api/v1/status/vpn/wireguard': { items: [] },
      [`POST /api/v1/vpn/wireguard/${sampleIface.id}/peers/${samplePeer.id}/config`]: () => new Response('[Interface]\nPrivateKey = <PRIVATE_KEY>\n', {
        status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Disposition': 'attachment; filename="wg0.conf"' },
      }),
    });
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: vi.fn().mockRejectedValue(new Error('denied')) } });
    render(<WireGuardScreen api={new ApiClient('csrf')} session={adminSession} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Export config for peer Workstation' }));
    const dialog = await screen.findByRole('dialog', { name: 'Client configuration — Workstation (wg0)' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Generate config' }));
    fireEvent.click(await within(dialog).findByRole('button', { name: /^Copy/ }));
    expect(await within(dialog).findByText('Could not copy configuration to clipboard.')).toBeInTheDocument();
    expect(within(dialog).queryByText('Could not generate client config')).not.toBeInTheDocument();
  });

  it('hides write and control actions for read-only users, renders Not applied and omitted peers cleanly, and triggers onSessionLost on 401', async () => {
    const user = userEvent.setup();
    const onSessionLost = vi.fn();
    let fail401 = false;

    const bareDisabledIface: WireGuardInterface = {
      id: 'wg_00000000-0000-4000-8000-000000000002',
      name: 'Backup Tunnel',
      ifname: 'wg1',
      enabled: false,
      listenPort: 51821,
      privateKeyRef: { secret: 'wg_key_02', isSet: false, version: '0', unresolved: true },
    };

    fetchRoutes({
      '/api/v1/config/vpn/wireguard': () => {
        if (fail401) {
          return jsonResponse(401, { error: { code: 'UNAUTHORIZED', message: 'Session expired.', details: [] } });
        }
        return jsonResponse(200, {
          state: 'saved',
          savedVersion: '5',
          items: [
            { version: '2', value: sampleIface },
            { version: '2', value: bareDisabledIface },
          ],
        });
      },
      '/api/v1/config/zones': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleZone] }),
      '/api/v1/config/segments': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleSegment] }),
      '/api/v1/status/vpn/wireguard': () => jsonResponse(200, {
        items: [
          {
            id: sampleIface.id,
            ifname: 'wg0',
            publicKey: sampleIface.publicKey ?? '',
            listenPort: 51820,
            active: false,
            peers: [
              {
                id: samplePeer.id,
                name: 'Workstation',
                publicKey: samplePeer.publicKey,
                rxBytes: 0,
                txBytes: 0,
                online: false,
                applied: false,
              },
            ],
          },
        ],
      }),
    });

    render(
      <WireGuardScreen
        api={new ApiClient('csrf')}
        session={readOnlySession}
        onSaved={vi.fn()}
        onSessionLost={onSessionLost}
      />,
    );

    expect(await screen.findByText('Remote Access')).toBeInTheDocument();
    expect(screen.getByText('Backup Tunnel')).toBeInTheDocument();
    expect(screen.getByText('Key unresolved')).toBeInTheDocument();
    expect(screen.getByText('Not applied')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add interface' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add peer to Remote Access' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Export config for peer Workstation' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete interface Remote Access' })).not.toBeInTheDocument();

    fail401 = true;
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(onSessionLost).toHaveBeenCalledTimes(1));
  });
});
