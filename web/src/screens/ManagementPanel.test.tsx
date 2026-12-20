import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse, unsetSingleton } from '../test/fetch';
import { render, screen, waitFor, within } from '../test/render';
import type { ManagementConfig, Snapshot } from '../types';
import { ManagementPanel } from './ManagementPanel';

afterEach(() => {
  vi.restoreAllMocks();
});

const baseSnapshot: Snapshot = {
  state: 'saved',
  savedVersion: '10',
  value: {
    links: [
      { id: 'lnk_lan', name: 'LAN port', kind: 'ethernet', mtu: 1500, enabled: true },
      { id: 'lnk_dmz', name: 'DMZ port', kind: 'ethernet', mtu: 1500, enabled: true },
      { id: 'lnk_parent_off', name: 'Disabled trunk', kind: 'ethernet', mtu: 1500, enabled: false },
      { id: 'lnk_vlan_off', name: 'VLAN 20', kind: 'vlan', parent: 'lnk_parent_off', vlanId: 20, mtu: 1500, enabled: true },
    ],
    segments: [
      { id: 'seg_lan', name: 'LAN', link: 'lnk_lan', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.1.1/24'] }, ipv6: { mode: 'none' } } },
      { id: 'seg_dmz', name: 'DMZ', link: 'lnk_dmz', zone: 'zon_dmz', addressing: { ipv4: { mode: 'dhcp' }, ipv6: { mode: 'none' } } },
      { id: 'seg_wan', name: 'Static WAN', link: 'lnk_dmz', zone: 'zon_dmz', addressing: { ipv4: { mode: 'static', addresses: ['203.0.113.2/24'], gateway: '203.0.113.1' }, ipv6: { mode: 'none' } } },
      { id: 'seg_v6', name: 'Dual stack', link: 'lnk_dmz', zone: 'zon_dmz', addressing: { ipv4: { mode: 'static', addresses: ['198.51.100.1/24'] }, ipv6: { mode: 'slaac' } } },
      { id: 'seg_v6static', name: 'Static dual stack', link: 'lnk_dmz', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['198.51.100.65/26'] }, ipv6: { mode: 'static', addresses: ['2001:db8:2::1/64'] } } },
      { id: 'seg_off', name: 'Mgmt VLAN', link: 'lnk_vlan_off', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['10.0.20.1/24'] }, ipv6: { mode: 'none' } } },
    ],
    zones: [
      { id: 'zon_lan', name: 'LAN', color: 'green' },
      { id: 'zon_dmz', name: 'DMZ', color: 'violet' },
    ],
    aliases: {
      addresses: [
        { id: 'adr_admin', name: 'Admin workstation', kind: 'host', address: '192.168.1.10' },
        { id: 'adr_ops', name: 'Ops subnet', kind: 'network', prefix: '10.0.0.0/24' },
      ],
      ports: [],
    },
    management: { segment: 'seg_lan', allowedSources: ['adr_admin'] },
  },
};

describe('ManagementPanel', () => {
  it('shows configured management segment and allowed management sources, offers only static IPv4 segments, warns on move/disabled parent/SSH restriction, and saves PUT with If-Match', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let savedBody: unknown;
    let ifMatch: string | null = null;

    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, {
        state: 'saved',
        savedVersion: '10',
        version: '3',
        value: { segment: 'seg_lan', allowedSources: ['adr_admin'] },
      }),
      '/api/v1/config': () => jsonResponse(200, baseSnapshot),
      'PUT /api/v1/config/management': (init) => {
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        ifMatch = new Headers(init?.headers).get('If-Match');
        return jsonResponse(200, {
          state: 'saved',
          savedVersion: '11',
          version: '4',
          value: savedBody,
        });
      },
    });

    render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={baseSnapshot} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Admin workstation')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    expect(await screen.findByRole('dialog', { name: 'Edit management access' })).toBeInTheDocument();
    expect(screen.getByText('Verify management access before applying')).toBeInTheDocument();

    // Management is reached at a static IPv4 address and never reaches out: the DHCP DMZ, the static WAN with its
    // gateway and the segment taking IPv6 by SLAAC are not offered; a static IPv6 address beside the IPv4 one is.
    await user.click(screen.getByLabelText(/^Management segment/, { selector: 'input' }));
    expect(screen.queryByRole('option', { name: /DMZ/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Static WAN/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /^Dual stack/ })).not.toBeInTheDocument();
    expect(screen.getByRole('option', { name: /Static dual stack/ })).toBeInTheDocument();

    // Moving management to a VLAN with a disabled parent link shows move and disabled warnings.
    await user.click(await screen.findByRole('option', { name: /Mgmt VLAN/ }));
    expect(await screen.findByText('Selected link is disabled')).toBeInTheDocument();
    expect(screen.getByText('Moving management segment')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(ifMatch).toBe('"management.3"');
    expect(savedBody).toEqual({ segment: 'seg_off', allowedSources: ['adr_admin'] });
  });

  it('turns SSH on with its port and keeps it with the other settings', async () => {
    const user = userEvent.setup();
    let savedBody: unknown;
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan' } }),
      '/api/v1/config': () => jsonResponse(200, { ...baseSnapshot, value: { ...baseSnapshot.value, management: { segment: 'seg_lan' } } }),
      'PUT /api/v1/config/management': (init) => {
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: savedBody });
      },
    });
    const onSaved = vi.fn();
    const { rerender } = render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={{ ...baseSnapshot, value: { ...baseSnapshot.value, management: { segment: 'seg_lan' } } }} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByText('Admin SSH:').nextSibling).toHaveTextContent('Off');
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    expect(within(dialog).getByLabelText('Port')).toBeDisabled();
    await user.click(within(dialog).getByLabelText('Enable SSH'));
    const port = within(dialog).getByLabelText('Port');
    await user.clear(port);
    await user.type(port, '2222');
    await user.type(within(dialog).getByLabelText('Admin keys'), '# laptop{enter} ssh-ed25519 AAAA admin@laptop {enter}{enter}');
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(savedBody).toEqual({ segment: 'seg_lan', ssh: { enabled: true, port: 2222, passwords: false, keys: ['ssh-ed25519 AAAA admin@laptop'] } });

    rerender(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={{ ...baseSnapshot, value: { ...baseSnapshot.value, management: { segment: 'seg_lan', ssh: { enabled: true, port: 2222, passwords: true } } } }} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByText('Admin SSH:').nextSibling).toHaveTextContent('Port 2222 · keys and admin password');
  });

  it('chooses further segments for SSH, names them in the summary, and lets a deleted one be removed', async () => {
    const user = userEvent.setup();
    const bodies: unknown[] = [];
    const management = { segment: 'seg_lan', ssh: { enabled: true, port: 22, passwords: false, segments: ['seg_gone'] } };
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: management }),
      '/api/v1/config': () => jsonResponse(200, { ...baseSnapshot, value: { ...baseSnapshot.value, management } }),
      'PUT /api/v1/config/management': (init) => {
        bodies.push(JSON.parse(String(init?.body ?? '{}')));
        if (bodies.length > 1) return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: bodies[1] });
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'configuration validation failed', details: [{ path: '/management/ssh/segments/0', key: 'config.object.segmentMissing', message: 'Expected an existing segment.' }] } });
      },
    });
    const onSaved = vi.fn();
    const panel = (value: ManagementConfig) => (
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={{ ...baseSnapshot, value: { ...baseSnapshot.value, management: value } }} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />
      </MemoryRouter>
    );
    const { rerender } = render(panel(management));
    expect(screen.getByText('seg_gone (missing)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    const picker = within(dialog).getByRole('group', { name: 'Also listen on' });
    expect(picker).toHaveAccessibleDescription(expect.stringContaining('a firewall rule must also allow SSH there'));
    // The management segment is not offered: SSH listens there anyway. An uplink is.
    expect(within(picker).queryByRole('checkbox', { name: /^LAN / })).not.toBeInTheDocument();
    await user.click(within(picker).getByRole('checkbox', { name: /^Static WAN / }));
    const save = within(dialog).getByRole('button', { name: 'Save management access' });
    await user.click(save);
    expect(await within(dialog).findByText('Expected an existing segment.')).toBeInTheDocument();
    // The refusal takes the focus to the list's first box.
    await waitFor(() => expect(within(picker).getAllByRole('checkbox')[0]).toHaveFocus());
    await user.click(within(picker).getByRole('checkbox', { name: 'seg_gone (missing)' }));
    await user.click(save);
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    const ssh = { enabled: true, port: 22, passwords: false };
    expect(bodies).toEqual([
      { segment: 'seg_lan', ssh: { ...ssh, segments: ['seg_gone', 'seg_wan'] } },
      { segment: 'seg_lan', ssh: { ...ssh, segments: ['seg_wan'] } },
    ]);
    rerender(panel({ segment: 'seg_lan', ssh: { ...ssh, segments: ['seg_wan'] } }));
    expect(screen.getByText('· also on').nextSibling).toHaveTextContent('Static WAN');
  });

  it('opens without its menus, with Advanced closed unless something in it is set or refused, and focuses a refusal there', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan' } }),
      '/api/v1/config': () => jsonResponse(200, baseSnapshot),
      'PUT /api/v1/config/management': () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'configuration validation failed', details: [{ path: '/management/zones/0', key: 'config.field.zoneMissing', message: 'Expected an existing zone.' }] } }),
    });
    render(<MemoryRouter><ManagementPanel api={new ApiClient('csrf')} snapshot={baseSnapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    await waitFor(() => expect(within(dialog).getByLabelText(/^Management segment/, { selector: 'input' })).toHaveFocus());
    expect(screen.queryByRole('option')).not.toBeInTheDocument();
    const advanced = within(dialog).getByRole('button', { name: 'Advanced' });
    expect(advanced).toHaveAttribute('aria-expanded', 'false');
    const zones = within(dialog).getByLabelText(/^Management zones/, { selector: 'input' });
    expect(zones).not.toBeVisible();
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(zones).toHaveFocus());
    expect(advanced).toHaveAttribute('aria-expanded', 'true');
  });

  it('keeps a segment chosen for SSH when it is the management segment for a moment', async () => {
    const user = userEvent.setup();
    const ssh = { enabled: true, port: 22, passwords: false, segments: ['seg_off', 'seg_wan'] };
    const management = { segment: 'seg_lan', ssh };
    const bodies: unknown[] = [];
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: management }),
      '/api/v1/config': () => jsonResponse(200, { ...baseSnapshot, value: { ...baseSnapshot.value, management } }),
      'PUT /api/v1/config/management': (init) => {
        bodies.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: bodies.at(-1) });
      },
    });
    render(<MemoryRouter><ManagementPanel api={new ApiClient('csrf')} snapshot={{ ...baseSnapshot, value: { ...baseSnapshot.value, management } }} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    const segment = within(dialog).getByLabelText(/^Management segment/, { selector: 'input' });
    await user.click(segment);
    await user.click(await screen.findByRole('option', { name: /Mgmt VLAN/ }));
    expect(within(dialog).queryByRole('checkbox', { name: /^Mgmt VLAN/ })).not.toBeInTheDocument();
    await user.click(segment);
    await user.click(await screen.findByRole('option', { name: /^LAN/ }));
    expect(within(dialog).getByRole('checkbox', { name: /^Mgmt VLAN/ })).toBeChecked();
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(bodies).toEqual([{ segment: 'seg_lan', ssh }]));
  });

  it('leaves the management segment and repeats out of SSH\'s further segments, and says when there is no other', async () => {
    const user = userEvent.setup();
    const bodies: unknown[] = [];
    const ssh = { enabled: true, port: 22, passwords: false };
    const management = { segment: 'seg_lan', ssh: { ...ssh, segments: ['seg_lan', 'seg_off', 'seg_wan', 'seg_wan'] } };
    const only = { ...baseSnapshot, value: { ...baseSnapshot.value, segments: [baseSnapshot.value.segments[0]], management } };
    let snapshot: Snapshot = { ...baseSnapshot, value: { ...baseSnapshot.value, management } };
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: snapshot.value.management }),
      '/api/v1/config': () => jsonResponse(200, snapshot),
      'PUT /api/v1/config/management': (init) => {
        bodies.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: bodies.at(-1) });
      },
    });
    const panel = () => <MemoryRouter><ManagementPanel api={new ApiClient('csrf')} snapshot={snapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>;
    const { rerender } = render(panel());
    expect(screen.getByText('· also on').parentElement).toHaveTextContent(/also onMgmt VLANStatic WAN$/);
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    expect(within(dialog).getByRole('checkbox', { name: 'Static WAN (DMZ)' })).toHaveAccessibleDescription('203.0.113.2/24');
    await user.click(within(dialog).getByLabelText(/^Management segment/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: /Mgmt VLAN/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(bodies).toEqual([{ segment: 'seg_off', ssh: { ...ssh, segments: ['seg_lan', 'seg_wan'] } }]));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    snapshot = { ...only, value: { ...only.value, management: { segment: 'seg_lan', ssh } } };
    rerender(panel());
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    expect(await screen.findByText('There are no other segments.')).toBeInTheDocument();
  });

  it('keeps admin\'s keys when saving other settings, and shows a refused key under the keys field', async () => {
    const user = userEvent.setup();
    const management = { segment: 'seg_lan', ssh: { enabled: true, port: 22, passwords: false, keys: ['ssh-ed25519 AAAA admin@laptop'] } };
    const bodies: unknown[] = [];
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: management }),
      '/api/v1/config': () => jsonResponse(200, { ...baseSnapshot, value: { ...baseSnapshot.value, management } }),
      'PUT /api/v1/config/management': (init) => {
        bodies.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'configuration validation failed', details: [{ path: '/management/ssh/keys/0', key: 'config.ssh.keyInvalid', params: { index: 1 }, message: 'Bad key.' }] } });
      },
    });
    render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={{ ...baseSnapshot, value: { ...baseSnapshot.value, management } }} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(within(dialog).getByLabelText('Admin keys')).toHaveAccessibleDescription(expect.stringContaining('SSH key 1 must be one OpenSSH public key')));
    expect(bodies).toEqual([management]);
  });

  it('offers a segment with delegated IPv6, says which segments are listed when a search finds none, and shows the IPv4-source refusal under the sources field', async () => {
    const user = userEvent.setup();
    const snapshot: Snapshot = {
      ...baseSnapshot,
      value: {
        ...baseSnapshot.value,
        segments: [
          ...baseSnapshot.value.segments,
          { id: 'seg_pd', name: 'Delegated LAN', link: 'lnk_lan', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.2.1/24'] }, ipv6: { mode: 'delegated', from: 'seg_v6', subnetId: '1' } } },
        ],
      },
    };
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', allowedSources: ['adr_admin'] } }),
      '/api/v1/config': () => jsonResponse(200, snapshot),
      'PUT /api/v1/config/management': () => jsonResponse(422, {
        error: {
          code: 'VALIDATION_FAILED',
          message: 'configuration validation failed',
          details: [{ path: '/management/allowedSources', key: 'config.policy.managementSourcesIPv4', message: 'IPv4 source needed.' }],
        },
      }),
    });
    render(<ManagementPanel api={new ApiClient('csrf')} snapshot={snapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });

    const picker = within(dialog).getByLabelText(/^Management segment/, { selector: 'input' });
    await user.click(picker);
    expect(await screen.findByRole('option', { name: /Delegated LAN/ })).toBeInTheDocument();
    await user.clear(picker);
    await user.type(picker, 'no such segment');
    expect(await screen.findByText('No match. Only internal segments with a static IPv4 address are listed.')).toBeInTheDocument();
    await user.keyboard('{Escape}');

    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    const message = await within(dialog).findByText('Management allowed sources need at least one IPv4 address: the web interface listens on the management segment\'s static IPv4 address, the only one a factory reset keeps.');
    const sources = within(dialog).getByLabelText(/^Allowed management sources/, { selector: 'input' });
    expect(sources).toHaveAttribute('aria-invalid', 'true');
    expect(sources.getAttribute('aria-describedby') ?? '').toContain(message.id);
  });

  it('requires explicit segment selection when unset, hides Configure for read-only or empty segments, and omits empty allowedSources', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    const unsetSnapshot: Snapshot = {
      ...baseSnapshot,
      value: { ...baseSnapshot.value, management: undefined },
    };
    const emptySegmentsSnapshot: Snapshot = {
      ...unsetSnapshot,
      value: { ...unsetSnapshot.value, segments: [] },
    };

    const { rerender } = render(
      <ManagementPanel api={new ApiClient('csrf')} snapshot={unsetSnapshot} canWrite={false} canManageCertificates={false} onSaved={onSaved} onSessionLost={vi.fn()} />,
    );
    expect(screen.getByText('No management segment is set')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /management access/i })).not.toBeInTheDocument();

    rerender(
      <ManagementPanel api={new ApiClient('csrf')} snapshot={emptySegmentsSnapshot} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />,
    );
    expect(screen.queryByRole('button', { name: /management access/i })).not.toBeInTheDocument();

    let ifMatch: string | null = null;
    let savedBody: unknown;
    fetchRoutes({
      '/api/v1/config/management': unsetSingleton,
      '/api/v1/config': () => jsonResponse(200, unsetSnapshot),
      'PUT /api/v1/config/management': (init) => {
        ifMatch = new Headers(init?.headers).get('If-Match');
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '1', value: savedBody });
      },
    });

    rerender(
      <ManagementPanel api={new ApiClient('csrf')} snapshot={unsetSnapshot} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />,
    );
    await user.click(screen.getByRole('button', { name: 'Configure management access' }));

    // Submitting without choosing a segment fails client validation instead of auto-selecting segments[0].
    await user.click(await screen.findByRole('button', { name: 'Save management access' }));
    expect(await screen.findByText('Choose a management segment.')).toBeInTheDocument();
    expect(onSaved).not.toHaveBeenCalled();

    await user.click(screen.getByLabelText(/^Management segment/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: /^LAN \(/ }));
    await user.click(screen.getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(ifMatch).toBe('"management.0"');
    expect(savedBody).toEqual({ segment: 'seg_lan' });
  });

  it('handles unprefixed 422 field errors, 412 conflict refresh, open errors, dangling IDs, and 401 session loss', async () => {
    const user = userEvent.setup();
    const onSessionLost = vi.fn();
    const onRefresh = vi.fn();
    let getMode: 'fail' | 'ok' = 'fail';
    let putMode: 'invalid' | 'conflict' | 'unauth' = 'invalid';

    const danglingSnapshot: Snapshot = {
      ...baseSnapshot,
      value: {
        ...baseSnapshot.value,
        management: { segment: 'seg_gone', allowedSources: ['adr_gone'] },
      },
    };

    fetchRoutes({
      '/api/v1/config/management': () => (
        getMode === 'fail'
          ? jsonResponse(503, { error: { code: 'UNAVAILABLE', message: 'Store unavailable.' } })
          : jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', allowedSources: ['adr_admin'] } })
      ),
      '/api/v1/config': () => jsonResponse(200, baseSnapshot),
      'PUT /api/v1/config/management': () => {
        if (putMode === 'invalid') {
          return jsonResponse(422, {
            error: {
              code: 'VALIDATION_FAILED',
              message: 'Invalid management config.',
              details: [
                { path: '/segment', message: 'Segment must be enabled.' },
                { path: '/allowedSources/0', message: 'Alias does not exist.' },
              ],
            },
          });
        }
        if (putMode === 'conflict') {
          return jsonResponse(412, { error: { code: 'CONFLICT', message: 'Version mismatch.' } });
        }
        return jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Expired.' } });
      },
    });

    render(<ManagementPanel api={new ApiClient('csrf')} snapshot={danglingSnapshot} canWrite canManageCertificates onSaved={vi.fn()} onRefresh={onRefresh} onSessionLost={onSessionLost} />);
    expect(screen.getByText('seg_gone (missing)')).toBeInTheDocument();
    expect(screen.getByText('adr_gone (missing)')).toBeInTheDocument();

    // Open error surfaces inline.
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    expect(await screen.findByText('Store unavailable.')).toBeInTheDocument();

    // Retry open -> succeeds, then 422 maps unprefixed /segment and /allowedSources/0.
    getMode = 'ok';
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    await user.click(await screen.findByRole('button', { name: 'Save management access' }));
    expect(await screen.findByText('Segment must be enabled.')).toBeInTheDocument();
    expect(screen.getByText('Alias does not exist.')).toBeInTheDocument();

    // 412 conflict calls onRefresh so parent snapshot reloads and keeps the conflict alert visible.
    putMode = 'conflict';
    await user.click(screen.getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/changed by someone else/i)).toBeInTheDocument();

    // 401 signs out.
    putMode = 'unauth';
    await user.click(screen.getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(onSessionLost).toHaveBeenCalledTimes(1));
  });

  it('keeps the open editor drawer mounted with unsaved edits if the parent snapshot temporarily disappears', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, {
        state: 'saved',
        savedVersion: '10',
        version: '3',
        value: { segment: 'seg_lan', allowedSources: ['adr_admin'] },
      }),
      '/api/v1/config': () => jsonResponse(200, baseSnapshot),
    });

    const api = new ApiClient('csrf');
    const { rerender } = render(
      <ManagementPanel api={api} snapshot={baseSnapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />,
    );

    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    await screen.findByRole('dialog', { name: 'Edit management access' });
    const segmentSelect = screen.getByLabelText(/^Management segment/, { selector: 'input' });
    await user.click(segmentSelect);
    await user.click(await screen.findByRole('option', { name: /Mgmt VLAN/ }));
    expect(await screen.findByText('Moving management segment')).toBeInTheDocument();

    // Transient poll failure clears parent snapshot; drawer and unsaved edits must stay mounted.
    rerender(<ManagementPanel api={api} snapshot={undefined} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    expect(screen.getByRole('dialog', { name: 'Edit management access' })).toBeInTheDocument();
    expect(screen.getByText('Moving management segment')).toBeInTheDocument();
  });

  it('excludes dynamic url and hostnames aliases from Allowed management sources', async () => {
    const user = userEvent.setup();
    const snapWithDynamic = {
      ...baseSnapshot,
      value: {
        ...baseSnapshot.value,
        aliases: {
          addresses: [
            ...(baseSnapshot.value.aliases?.addresses ?? []),
            { id: 'adr_url', name: 'cf-feed', kind: 'url' as const, url: 'https://www.cloudflare.com/ips-v4', refreshSeconds: 3600 },
            { id: 'adr_dns', name: 'vpn-dns', kind: 'hostnames' as const, names: ['vpn.example.com'], refreshSeconds: 300 },
          ],
          ports: [],
        },
      },
    };
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, {
        state: 'saved',
        savedVersion: '10',
        version: '3',
        value: { segment: 'seg_lan', allowedSources: [] },
      }),
      '/api/v1/config': () => jsonResponse(200, snapWithDynamic),
    });

    render(<ManagementPanel api={new ApiClient('csrf')} snapshot={snapWithDynamic} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    const sourcesInput = within(dialog).getByLabelText(/^Allowed management sources/, { selector: 'input' });
    await user.click(sourcesInput);
    const listbox = document.getElementById(sourcesInput.getAttribute('aria-controls')!)!;
    const labels = within(listbox).getAllByRole('option', { hidden: true }).map((o) => o.textContent);
    expect(labels).toContain('Admin workstation');
    expect(labels).not.toContain('cf-feed');
    expect(labels).not.toContain('vpn-dns');
  });

  it('accepts literal addresses in Allowed management sources directly without creating an alias and displays them normally', async () => {
    const user = userEvent.setup();
    let savedBody: unknown;
    let aliasCreateCalls = 0;

    const snapWithLiteral = {
      ...baseSnapshot,
      value: {
        ...baseSnapshot.value,
        management: { segment: 'seg_lan', allowedSources: ['10.0.0.1', 'adr_admin'] },
      },
    };

    fetchRoutes({
      '/api/v1/config/aliases/search': () => jsonResponse(200, { state: 'saved', savedVersion: '10', items: [] }),
      'POST /api/v1/config/aliases/addresses': () => {
        aliasCreateCalls += 1;
        return jsonResponse(500, {});
      },
      '/api/v1/config/management': () => jsonResponse(200, {
        state: 'saved',
        savedVersion: '10',
        version: '3',
        value: { segment: 'seg_lan', allowedSources: [] },
      }),
      'PUT /api/v1/config/management': (init) => {
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: savedBody });
      },
      '/api/v1/config': () => jsonResponse(200, snapWithLiteral),
    });

    const onSaved = vi.fn();
    render(<ManagementPanel api={new ApiClient('csrf')} snapshot={snapWithLiteral} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />);

    // Saved literal displays as a normal badge (not "(missing)" and not red error-text).
    const litBadge = screen.getByText('10.0.0.1');
    expect(litBadge).toBeInTheDocument();
    expect(litBadge.closest('.error-text')).toBeNull();
    expect(screen.queryByText('10.0.0.1 (missing)')).not.toBeInTheDocument();

    // Typing a literal IP and saving sends it directly without creating any alias.
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    const sourcesInput = within(dialog).getByLabelText(/^Allowed management sources/, { selector: 'input' });
    await user.type(sourcesInput, '10.0.0.1{Enter}');
    await user.type(sourcesInput, '10.0.0.0/24');
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(aliasCreateCalls).toBe(0);
    expect(savedBody).toEqual({ segment: 'seg_lan', allowedSources: ['10.0.0.1', '10.0.0.0/24'] });
  });

  it('displays and saves a managed HTTPS certificate in management config', async () => {
    const user = userEvent.setup();
    let savedBody: unknown;
    const snapWithCert: Snapshot = {
      ...baseSnapshot,
      value: {
        ...baseSnapshot.value,
        pki: {
          certificates: [
            {
              id: 'crt_web',
              name: 'Gateway HTTPS',
              subject: 'CN=fw.example.lan',
              serial: '01',
              fingerprintSha256: 'abcd',
              notBefore: '2026-01-01T00:00:00Z',
              notAfter: '2027-01-01T00:00:00Z',
              certPem: '-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----',
              keyRef: { secret: 'crt_web', isSet: true, version: '1' },
              keyAlgorithm: 'ecdsa-p256',
            },
          ],
        },
        management: { segment: 'seg_lan' },
      },
    };

    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, {
        state: 'saved',
        savedVersion: '10',
        version: '3',
        value: { segment: 'seg_lan' },
      }),
      '/api/v1/config': () => jsonResponse(200, snapWithCert),
      'PUT /api/v1/config/management': (init) => {
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: savedBody });
      },
    });

    const onSaved = vi.fn();
    render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={snapWithCert} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );

    expect(screen.getByText('Built-in self-signed certificate')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    await user.click(within(dialog).getByLabelText(/^HTTPS certificate/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: /Gateway HTTPS/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(savedBody).toEqual({ segment: 'seg_lan', certificate: 'crt_web' });
  });

  it('shows the SHA-256 fingerprint of the certificate the web UI serves', async () => {
    const fingerprint = 'BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD';
    render(<ManagementPanel api={new ApiClient('csrf')} snapshot={baseSnapshot} webCertificateSha256={fingerprint} canWrite={false} canManageCertificates={false} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    expect(screen.getByText(fingerprint)).toBeInTheDocument();
    expect(screen.getByText('Active certificate SHA-256 fingerprint:')).toBeInTheDocument();
  });

  it('offers only LAN segments other than management as recovery segments, and saves them in order', async () => {
    const user = userEvent.setup();
    let savedBody: unknown;
    const snapshot: Snapshot = {
      ...baseSnapshot,
      value: {
        ...baseSnapshot.value,
        segments: [
          ...baseSnapshot.value.segments,
          { id: 'seg_iot', name: 'IoT', link: 'lnk_dmz', zone: 'zon_lan', addressing: { ipv4: { mode: 'static', addresses: ['192.168.3.1/24'] }, ipv6: { mode: 'none' } } },
        ],
      },
    };
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan' } }),
      '/api/v1/config': () => jsonResponse(200, snapshot),
      'PUT /api/v1/config/management': (init) => {
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: savedBody });
      },
    });
    render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={snapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByText('Recovery segments:')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    await screen.findByRole('dialog', { name: 'Edit management access' });
    await user.click(screen.getByRole('button', { name: 'Advanced' }));
    await user.click(screen.getByLabelText(/^Recovery segments/, { selector: 'input' }));
    const options = (await screen.findAllByRole('option')).map((o) => o.textContent);
    // Not the management segment (LAN), not the DHCP uplink (DMZ).
    expect(options.some((o) => o?.startsWith('LAN'))).toBe(false);
    expect(options.some((o) => o?.startsWith('DMZ'))).toBe(false);
    await user.click(screen.getByRole('option', { name: /IoT/ }));
    await user.click(screen.getByRole('option', { name: /Mgmt VLAN/ }));
    await user.click(screen.getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(savedBody).toEqual({ segment: 'seg_lan', recoverySegments: ['seg_iot', 'seg_off'] }));
  });

  it('drops a recovery segment that becomes the management segment', async () => {
    const user = userEvent.setup();
    let savedBody: unknown;
    fetchRoutes({
      '/api/v1/config/management': () =>
        jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', recoverySegments: ['seg_off'] } }),
      '/api/v1/config': () => jsonResponse(200, baseSnapshot),
      'PUT /api/v1/config/management': (init) => {
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: savedBody });
      },
    });
    render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={baseSnapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    await screen.findByRole('dialog', { name: 'Edit management access' });
    await user.click(screen.getByLabelText(/^Management segment/, { selector: 'input' }));
    await user.click(await screen.findByRole('option', { name: /Mgmt VLAN/ }));
    await user.click(screen.getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(savedBody).toEqual({ segment: 'seg_off' }));
  });

  it('lists a saved recovery segment that no longer exists, so it can be removed', async () => {
    fetchRoutes({
      '/api/v1/config/management': () =>
        jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', recoverySegments: ['seg_gone'] } }),
      '/api/v1/config': () => jsonResponse(200, baseSnapshot),
    });
    render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={baseSnapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );
    await userEvent.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    expect(within(dialog).getAllByText('seg_gone (missing)').length).toBeGreaterThan(0);
  });
  it('offers only zones without a segment or an uplink as management zones, shows them, and saves them once each', async () => {
    const user = userEvent.setup();
    let savedBody: unknown;
    const snapshot: Snapshot = {
      ...baseSnapshot,
      value: {
        ...baseSnapshot.value,
        zones: [...baseSnapshot.value.zones, { id: 'zon_tailnet', name: 'Tailnet', color: 'blue' }, { id: 'zon_ovpn', name: 'Provider VPN' }, { id: 'zon_wg', name: 'Tunnel' }],
        vpn: { openvpn: [{ id: 'ovp_1', name: 'provider', enabled: true, role: 'client', ifname: 'ovpn0', zone: 'zon_ovpn', protocol: 'udp', port: 1194, uplinkNat: true } as never] },
        management: { segment: 'seg_lan', zones: ['zon_wg', 'zon_wg'] },
      },
    };
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', zones: ['zon_wg', 'zon_wg'] } }),
      '/api/v1/config': () => jsonResponse(200, snapshot),
      'PUT /api/v1/config/management': (init) => {
        savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: savedBody });
      },
    });
    render(
      <MemoryRouter>
        <ManagementPanel api={new ApiClient('csrf')} snapshot={snapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByText('Management zones:')).toBeInTheDocument();
    expect(screen.getAllByText('Tunnel')).toHaveLength(1);
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    await screen.findByRole('dialog', { name: 'Edit management access' });
    await user.click(screen.getByLabelText(/^Management zones/, { selector: 'input' }));
    const options = (await screen.findAllByRole('option')).map((o) => o.textContent);
    // Not LAN or DMZ, which hold segments, nor the zone of the OpenVPN client used as an uplink.
    expect(options).toEqual(['Tailnet', 'Tunnel']);
    await user.click(screen.getByRole('option', { name: 'Tailnet' }));
    await user.click(screen.getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(savedBody).toEqual({ segment: 'seg_lan', zones: ['zon_wg', 'zon_tailnet'] }));
  });

  it('says when no zone can be a management zone', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan' } }),
      '/api/v1/config': () => jsonResponse(200, baseSnapshot),
    });
    render(<MemoryRouter><ManagementPanel api={new ApiClient('csrf')} snapshot={baseSnapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    await screen.findByRole('dialog', { name: 'Edit management access' });
    await user.click(screen.getByRole('button', { name: 'Advanced' }));
    await user.click(screen.getByLabelText(/^Management zones/, { selector: 'input' }));
    expect(await screen.findByText(/^No eligible zones\./)).toBeInTheDocument();
  });

  it('lists a saved management zone that no longer exists, binds its refusal to the picker, and widens the any-source summary', async () => {
    const user = userEvent.setup();
    const snapshot: Snapshot = { ...baseSnapshot, value: { ...baseSnapshot.value, management: { segment: 'seg_lan', zones: ['zon_gone'] } } };
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', zones: ['zon_gone'] } }),
      '/api/v1/config': () => jsonResponse(200, snapshot),
      'PUT /api/v1/config/management': () => jsonResponse(422, {
        error: {
          code: 'VALIDATION_FAILED',
          message: 'configuration validation failed',
          details: [{ path: '/management/zones/0', key: 'config.field.zoneMissing', message: 'Expected an existing zone.' }],
        },
      }),
    });
    render(<MemoryRouter><ManagementPanel api={new ApiClient('csrf')} snapshot={snapshot} canWrite canManageCertificates onSaved={vi.fn()} onSessionLost={vi.fn()} /></MemoryRouter>);
    expect(screen.getByText('zon_gone (missing)')).toBeInTheDocument();
    expect(screen.getByText('Any address on the management segment or in the management zones')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    expect(within(dialog).getAllByText('zon_gone (missing)').length).toBeGreaterThan(0);
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    const zones = within(dialog).getByLabelText(/^Management zones/, { selector: 'input' });
    await waitFor(() => expect(zones).toHaveAttribute('aria-invalid', 'true'));
  });
  it('saves the standby address, picked from the segment\'s static IPv4 addresses, and gateway, shows their refusals on them, and summarizes them', async () => {
    const user = userEvent.setup();
    const segments = baseSnapshot.value.segments.map((seg) => (seg.id === 'seg_lan' ? { ...seg, addressing: { ...seg.addressing, ipv4: { mode: 'static' as const, addresses: ['192.168.1.1/24', '192.168.1.2/24'] } } } : seg));
    const snapshot: Snapshot = { ...baseSnapshot, value: { ...baseSnapshot.value, segments } };
    const bodies: unknown[] = [];
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', allowedSources: ['adr_admin'] } }),
      '/api/v1/config': () => jsonResponse(200, snapshot),
      'PUT /api/v1/config/management': (init) => {
        const sent = JSON.parse(String(init?.body ?? '{}')) as { standby?: { gateway: string } };
        bodies.push(sent);
        if (sent.standby?.gateway === '192.168.1.2') {
          return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'configuration validation failed', details: [
            { path: '/management/standby/gateway', key: 'config.policy.managementStandbyGateway', message: 'Bad gateway.' },
          ] } });
        }
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: sent });
      },
    });
    const onSaved = vi.fn();
    render(<MemoryRouter><ManagementPanel api={new ApiClient('csrf')} snapshot={snapshot} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
    expect(screen.getByText('Settings sync standby:').nextElementSibling).toHaveTextContent('None');
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    await user.click(within(dialog).getByRole('button', { name: 'Advanced' }));
    expect(within(dialog).getByText(/the gateway for its own traffic: the active node's address/)).toBeInTheDocument();

    await user.click(within(dialog).getByLabelText('Standby address', { selector: 'input' }));
    expect(screen.getByRole('option', { name: '192.168.1.1/24' })).toBeInTheDocument();
    await user.click(screen.getByRole('option', { name: '192.168.1.2/24' }));
    await user.type(within(dialog).getByLabelText('Standby gateway'), '192.168.1.2');
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    expect(await within(dialog).findByText('The standby gateway must be a host address in the standby address\'s subnet, other than the standby address.')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Standby gateway')).toHaveAttribute('aria-invalid', 'true');

    await user.clear(within(dialog).getByLabelText('Standby gateway'));
    await user.type(within(dialog).getByLabelText('Standby gateway'), '192.168.1.1');
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(bodies.at(-1)).toEqual({ segment: 'seg_lan', allowedSources: ['adr_admin'], standby: { address: '192.168.1.2/24', gateway: '192.168.1.1' } });
  });

  it('shows a saved standby in the summary and leaves it out of a save once its address is cleared', async () => {
    const user = userEvent.setup();
    const standby = { address: '192.168.1.1/24', gateway: '192.168.1.254' };
    const snapshot: Snapshot = { ...baseSnapshot, value: { ...baseSnapshot.value, management: { segment: 'seg_lan', standby } } };
    let saved: unknown;
    fetchRoutes({
      '/api/v1/config/management': () => jsonResponse(200, { state: 'saved', savedVersion: '10', version: '3', value: { segment: 'seg_lan', standby } }),
      '/api/v1/config': () => jsonResponse(200, snapshot),
      'PUT /api/v1/config/management': (init) => {
        saved = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(200, { state: 'saved', savedVersion: '11', version: '4', value: saved });
      },
    });
    const onSaved = vi.fn();
    render(<MemoryRouter><ManagementPanel api={new ApiClient('csrf')} snapshot={snapshot} canWrite canManageCertificates onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
    expect(screen.getByText('192.168.1.1/24 via 192.168.1.254')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit management access' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit management access' });
    expect(within(dialog).getByLabelText('Standby address', { selector: 'input' })).toHaveValue('192.168.1.1/24');
    await user.click(within(dialog).getByLabelText('Standby address', { selector: 'input' }));
    await user.click(screen.getByRole('option', { name: '192.168.1.1/24' }));
    // The gateway left as it was does not keep half a standby block.
    expect(within(dialog).getByLabelText('Standby gateway')).toHaveValue('192.168.1.254');
    await user.click(within(dialog).getByRole('button', { name: 'Save management access' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(saved).toEqual({ segment: 'seg_lan' });
  });
});
