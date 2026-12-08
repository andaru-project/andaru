import { fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { caPem, issuedPem, selfSignedPem } from '../test/pem';
import { render, screen, waitFor, within } from '../test/render';
import { CertificatesScreen } from './CertificatesScreen';

afterEach(() => {
  vi.restoreAllMocks();
});

// Certificates expire in 90 and in 10 days from a fixed clock.
const now = new Date('2026-12-01T12:00:00Z');
beforeEach(() => { vi.useFakeTimers({ toFake: ['Date'], now }); });
const futureDate = '2027-03-01T12:00:00.000Z';
const soonDate = '2026-12-11T12:00:00.000Z';

const sampleCA = {
  state: 'saved',
  savedVersion: '5',
  version: '1',
  value: {
    id: 'ca_root',
    name: 'Internal root CA',
    subject: 'CN=Andaru Internal Root CA',
    serial: '01',
    fingerprintSha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    notBefore: '2026-01-01T00:00:00Z',
    notAfter: futureDate,
    certPem: '-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----',
    keyRef: { secret: 'ca_root', isSet: true, version: '1' },
  },
};

const sampleCert = {
  state: 'saved',
  savedVersion: '5',
  version: '2',
  value: {
    id: 'crt_web',
    name: 'Gateway HTTPS',
    caId: 'ca_root',
    subject: 'CN=fw.example.lan',
    sans: ['fw.example.lan', '192.168.1.1'],
    serial: '02',
    fingerprintSha256: 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
    notBefore: '2026-01-01T00:00:00Z',
    notAfter: soonDate,
    certPem: '-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----',
    keyRef: { secret: 'crt_web', isSet: true, version: '1' },
    keyAlgorithm: 'ecdsa-p256',
  },
};

const sampleTlsCrypt = {
  state: 'saved',
  savedVersion: '5',
  version: '1',
  value: {
    id: 'tck_office',
    name: 'Office OpenVPN Key',
    keyRef: { secret: 'tck_office', isSet: true, version: '1' },
  },
};

describe('CertificatesScreen', () => {
  it('generates and imports certificates and deletes with If-Match', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let generatedCertBody: unknown;
    let importedCertBody: unknown;
    let deletedCertHeader: string | null = null;

    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCA] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCert] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleTlsCrypt] }),
      'POST /api/v1/pki/certificates/generate': (init) => {
        generatedCertBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(201, sampleCert);
      },
      'POST /api/v1/pki/certificates/import': (init) => {
        importedCertBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(201, { ...sampleCert, value: { ...sampleCert.value, id: 'crt_imp', name: 'Imported Edge' } });
      },
      'DELETE /api/v1/config/pki/certificates/crt_web': (init) => {
        deletedCertHeader = new Headers(init?.headers).get('If-Match');
        return jsonResponse(200, { state: 'saved', savedVersion: '6' });
      },
    });

    render(
      <CertificatesScreen
        api={new ApiClient('csrf')}
        session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])}
        onSaved={onSaved}
        onSessionLost={vi.fn()}
      />,
    );

    expect(await screen.findByText('Gateway HTTPS')).toBeInTheDocument();
    const certPanel = screen.getByRole('tabpanel');
    expect(within(certPanel).getByText(/Expires in \d+d/)).toBeInTheDocument();
    expect(within(certPanel).getByText('Internal root CA')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Generate certificate' }));
    const genDialog = await screen.findByRole('dialog', { name: 'Generate certificate' });
    fireEvent.change(within(genDialog).getByLabelText(/^Name/), { target: { value: 'VPN Server' } });
    fireEvent.change(within(genDialog).getByLabelText(/^Common name/), { target: { value: 'vpn.example.lan' } });
    fireEvent.change(within(genDialog).getByLabelText(/Subject alternative names/), { target: { value: 'vpn.example.lan, 10.0.0.1' } });
    await user.click(within(genDialog).getByRole('button', { name: 'Generate' }));
    await waitFor(() => expect(generatedCertBody).toEqual({
      name: 'VPN Server',
      caId: 'ca_root',
      commonName: 'vpn.example.lan',
      sans: ['vpn.example.lan', '10.0.0.1'],
      usage: 'server',
      keyAlgorithm: 'ecdsa-p256',
      validDays: 365,
    }));

    await user.click(screen.getByRole('button', { name: 'Import PEM' }));
    const impDialog = await screen.findByRole('dialog', { name: 'Import PEM certificate' });
    fireEvent.change(within(impDialog).getByLabelText(/^Name/), { target: { value: 'Imported Edge' } });
    fireEvent.change(within(impDialog).getByLabelText(/^Certificate PEM/), { target: { value: '-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----' } });
    fireEvent.change(within(impDialog).getByLabelText(/^Private key PEM/), { target: { value: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----' } });
    await user.click(within(impDialog).getByRole('button', { name: 'Import certificate' }));
    await waitFor(() => expect(importedCertBody).toEqual({
      name: 'Imported Edge',
      certPem: '-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----',
      privateKeyPem: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
    }));

    await user.click(within(certPanel).getByRole('button', { name: 'Delete' }));
    const delDialog = await screen.findByRole('dialog', { name: 'Delete PKI object' });
    await user.click(within(delDialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(deletedCertHeader).toBe('"crt_web.2"'));
    expect(onSaved).toHaveBeenCalledTimes(3);
  });

  it('creates certificate authorities and generates TLS-Crypt keys', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let generatedCaBody: unknown;
    let generatedTlsCryptBody: unknown;

    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCA] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCert] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleTlsCrypt] }),
      'POST /api/v1/pki/cas/generate': (init) => {
        generatedCaBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(201, sampleCA);
      },
      'POST /api/v1/pki/tls-crypt-keys/generate': (init) => {
        generatedTlsCryptBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonResponse(201, sampleTlsCrypt);
      },
    });

    render(
      <CertificatesScreen
        api={new ApiClient('csrf')}
        session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])}
        onSaved={onSaved}
        onSessionLost={vi.fn()}
      />,
    );

    expect(await screen.findByText('Gateway HTTPS')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /Certificate authorities/ }));
    expect(await screen.findByText('Can sign')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Create CA' }));
    const caDialog = await screen.findByRole('dialog', { name: 'Create certificate authority' });
    fireEvent.change(within(caDialog).getByLabelText(/^Name/), { target: { value: 'VPN CA' } });
    fireEvent.change(within(caDialog).getByLabelText(/^Common name/), { target: { value: 'Andaru VPN CA' } });
    await user.click(within(caDialog).getByRole('button', { name: 'Create CA' }));
    await waitFor(() => expect(generatedCaBody).toEqual({
      name: 'VPN CA',
      commonName: 'Andaru VPN CA',
      keyAlgorithm: 'ecdsa-p384',
      validDays: 3650,
    }));

    await user.click(screen.getByRole('tab', { name: /TLS-Crypt keys/ }));
    expect(await screen.findByText('Office OpenVPN Key')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Generate TLS-Crypt key' }));
    const tckDialog = await screen.findByRole('dialog', { name: 'Generate OpenVPN TLS-Crypt key' });
    fireEvent.change(within(tckDialog).getByLabelText(/^Name/), { target: { value: 'Branch Key' } });
    await user.click(within(tckDialog).getByRole('button', { name: 'Generate key' }));
    await waitFor(() => expect(generatedTlsCryptBody).toEqual({ name: 'Branch Key' }));
    expect(onSaved).toHaveBeenCalledTimes(2);
  });

  it('imports a TLS-Crypt key another server issued and shows each key\'s kind', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let importBody: unknown;
    const pasted = '-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n-----END OpenVPN tls-crypt-v2 client key-----';
    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [{ ...sampleTlsCrypt, value: { ...sampleTlsCrypt.value, kind: 'v2-server' } }] }),
      'POST /api/v1/pki/tls-crypt-keys/import': (init) => {
        importBody = JSON.parse(String(init?.body ?? '{}'));
        if ((importBody as { name: string }).name === 'Bad') {
          return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/key', message: 'Expected one OpenVPN key.' }] } });
        }
        return jsonResponse(201, sampleTlsCrypt);
      },
    });
    render(
      <CertificatesScreen
        api={new ApiClient('csrf')}
        session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])}
        onSaved={onSaved}
        onSessionLost={vi.fn()}
      />,
    );
    await user.click(await screen.findByRole('tab', { name: /TLS-Crypt keys/ }));
    expect(await screen.findByText('TLS-Crypt v2 server key')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Import TLS-Crypt key' }));
    const dialog = await screen.findByRole('dialog', { name: 'Import OpenVPN TLS-Crypt key' });
    await user.click(within(dialog).getByRole('button', { name: 'Import key' }));
    expect(await within(dialog).findByText('Paste the key.')).toBeInTheDocument();
    expect(importBody).toBeUndefined();
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'Bad' } });
    fireEvent.change(within(dialog).getByLabelText(/^Key/), { target: { value: 'not a key' } });
    await user.click(within(dialog).getByRole('button', { name: 'Import key' }));
    expect(await within(dialog).findByText('Expected one OpenVPN key.')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'HQ' } });
    fireEvent.change(within(dialog).getByLabelText(/^Key/), { target: { value: pasted } });
    await user.click(within(dialog).getByRole('button', { name: 'Import key' }));
    await waitFor(() => expect(importBody).toEqual({ name: 'HQ', key: pasted }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('dialog', { name: 'Import OpenVPN TLS-Crypt key' })).not.toBeInTheDocument();
  });

  it('hides mutating actions for read-only users while keeping PEM download', async () => {
    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCA] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCert] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleTlsCrypt] }),
    });

    render(
      <CertificatesScreen
        api={new ApiClient('csrf')}
        session={session(['configuration.read', 'certificates.read'])}
        onSaved={vi.fn()}
        onSessionLost={vi.fn()}
      />,
    );

    expect(await screen.findByText('Gateway HTTPS')).toBeInTheDocument();
    const certPanel = screen.getByRole('tabpanel');
    expect(within(certPanel).getByRole('button', { name: 'Download PEM' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Generate certificate' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import PEM' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
  });
  it('names each add-on that still uses a CA once, by its name when the add-ons can be read', async () => {
    const user = userEvent.setup();
    const used = (addon: string, setting: string) => ({
      path: '/operations/0/id', key: 'config.changes.addonStillUsing', params: { addon, setting },
      message: `Still used by add-on ${addon} (${setting}).`,
    });
    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCA] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      '/api/v1/addons': () => jsonResponse(200, { items: [{ id: 'org.example.shipper', slug: 'shipper', name: 'Log Shipper' }], safeMode: {} }),
      'DELETE /api/v1/config/pki/cas/ca_root': () => jsonResponse(400, { error: {
        code: 'VALIDATION_FAILED', message: 'Validation failed.',
        details: [used('org.example.shipper', 'destinations'), used('org.example.shipper', 'destinations'), used('org.example.gone', 'ca')],
      } }),
    });
    render(<CertificatesScreen api={new ApiClient('csrf')} session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('tab', { name: /Certificate authorities/ }));
    await user.click(within(screen.getByRole('tabpanel')).getByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete PKI object' });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent('Still used by add-on Log Shipper (destinations). Still used by add-on org.example.gone (ca).');
    expect(alert.textContent?.match(/Log Shipper/g)).toHaveLength(1);
  });
  it('adds a trusted CA from its certificate alone, from a link to the CAs', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let importedCaBody: unknown;
    // A trust anchor: no key.
    const trusted = { ...sampleCA, value: { ...sampleCA.value, id: 'ca_lab', name: 'Lab receiver CA', certPem: caPem, keyRef: undefined as typeof sampleCA.value.keyRef | undefined } };
    // A server's own self-signed certificate, added the same way (#490): no CA, told apart in the list.
    const device = { ...trusted, value: { ...trusted.value, id: 'ca_nas', name: 'NAS', certPem: selfSignedPem } };
    // An intermediate added under it (#506): no key, linked to its parent.
    const intermediate = { ...trusted, value: { ...trusted.value, id: 'ca_mid', name: 'Lab intermediate', parentCaId: 'ca_lab' } };
    let cas: Array<typeof trusted> = [sampleCA, device];
    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: cas }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      'POST /api/v1/pki/cas/import': (init) => {
        importedCaBody = JSON.parse(String(init?.body ?? '{}'));
        cas = [sampleCA, device, trusted, intermediate];
        return jsonResponse(201, trusted);
      },
    });
    // A trust picker links here: the CAs show first.
    window.history.pushState({}, '', '/system/certificates?tab=cas');
    try {
      render(<CertificatesScreen api={new ApiClient('csrf')} session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])} onSaved={onSaved} onSessionLost={vi.fn()} />);
      expect(await screen.findByText('Can sign')).toBeInTheDocument();
      expect(screen.getByText('Self-signed certificate')).toBeInTheDocument();
      expect(screen.queryByText('Trust anchor only')).not.toBeInTheDocument();
    } finally {
      window.history.pushState({}, '', '/');
    }

    await user.click(screen.getByRole('button', { name: 'Add trusted CA' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add trusted CA or self-signed certificate' });
    // No key is asked for.
    expect(within(dialog).queryByLabelText(/Private key/)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    expect(within(dialog).getByText('Enter a name.')).toBeInTheDocument();
    expect(importedCaBody).toBeUndefined();
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: ' Lab receiver CA ' } });
    fireEvent.change(within(dialog).getByLabelText(/^CA or self-signed certificate PEM/), { target: { value: `\n${caPem}\n` } });
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await waitFor(() => expect(importedCaBody).toEqual({ name: 'Lab receiver CA', certPem: caPem.trim() }));
    expect(await screen.findByText('Added trusted certificate "Lab receiver CA".')).toBeInTheDocument();
    expect(await screen.findByText('Trust anchor only')).toBeInTheDocument();
    expect(screen.getByText('Intermediate, no key')).toBeInTheDocument();
    expect(screen.getByText('Issued by Lab receiver CA')).toBeInTheDocument();
    expect(onSaved).toHaveBeenCalledTimes(1);
  });

  it('shows why the engine refused a CA certificate', async () => {
    const user = userEvent.setup();
    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      'POST /api/v1/pki/cas/import': () => jsonResponse(422, { error: {
        code: 'VALIDATION_FAILED', message: 'The request is not valid.', key: 'common.requestInvalid',
        details: [{ path: '/certPem', key: 'pki.issuerNotStored', message: 'The engine English.' }],
      } }),
    });
    render(<CertificatesScreen api={new ApiClient('csrf')} session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])} onSaved={vi.fn()} onSessionLost={vi.fn()} />);
    await user.click(await screen.findByRole('tab', { name: /Certificate authorities/ }));
    expect(screen.getByText(/or use Add trusted CA to trust an external CA or a server's self-signed certificate/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Add trusted CA' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add trusted CA or self-signed certificate' });
    expect(within(dialog).getByText(/for an intermediate, add its issuing CA first/)).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'Intermediate' } });
    fireEvent.change(within(dialog).getByLabelText(/^CA or self-signed certificate PEM/), { target: { value: issuedPem } });
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    expect(await within(dialog).findByText('Add the certificate authority that issued this intermediate first.')).toBeInTheDocument();
  });
});

describe('certificate revocation', () => {
  it('revokes a certificate its CA issued and shows it revoked', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    let ca = sampleCA;
    let revokes = 0;
    let revokedHeader: string | null = null;
    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [ca] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCert] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
      'POST /api/v1/pki/certificates/crt_web/revoke': (init) => {
        revokes++;
        revokedHeader = new Headers(init?.headers).get('If-Match');
        ca = { ...sampleCA, value: { ...sampleCA.value, crl: { pem: 'CRL', nextUpdate: '2027-05-30T12:00:00Z', revoked: [{ serial: '02', revokedAt: '2026-12-01T12:00:00Z' }] } } } as typeof sampleCA;
        return jsonResponse(200, ca);
      },
    });
    render(
      <CertificatesScreen
        api={new ApiClient('csrf')}
        session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])}
        onSaved={onSaved}
        onSessionLost={vi.fn()}
      />,
    );
    expect(await screen.findByText('Gateway HTTPS')).toBeInTheDocument();
    // Deleting says it does not revoke.
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    const deleteDialog = await screen.findByRole('dialog', { name: 'Delete PKI object' });
    expect(within(deleteDialog).getByText(/Deleting does not revoke it.*Revoke it first/)).toBeInTheDocument();
    await user.click(within(deleteDialog).getByRole('button', { name: 'Cancel' }));

    await user.click(screen.getByRole('button', { name: 'Revoke' }));
    const dialog = await screen.findByRole('dialog', { name: 'Revoke certificate' });
    await user.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    expect(await screen.findByText('Revoked "Gateway HTTPS".')).toBeInTheDocument();
    expect(revokes).toBe(1);
    expect(revokedHeader).toBe('"crt_web.2"');
    expect(onSaved).toHaveBeenCalled();
    const panel = screen.getByRole('tabpanel');
    expect(await within(panel).findByText('Revoked')).toBeInTheDocument();
    expect(within(panel).queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: /Certificate authorities/ }));
    expect(await screen.findByText(/Revoked: 1/)).toBeInTheDocument();
  });

  it('offers no revocation while the CA key is unresolved, and still warns that deleting does not revoke', async () => {
    const user = userEvent.setup();
    const ca = { ...sampleCA, value: { ...sampleCA.value, keyRef: { ...sampleCA.value.keyRef, unresolved: true } } } as typeof sampleCA;
    fetchRoutes({
      '/api/v1/config/pki/cas': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [ca] }),
      '/api/v1/config/pki/certificates': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [sampleCert] }),
      '/api/v1/config/pki/tls-crypt-keys': () => jsonResponse(200, { state: 'saved', savedVersion: '5', items: [] }),
    });
    render(
      <CertificatesScreen
        api={new ApiClient('csrf')}
        session={session(['configuration.read', 'configuration.write', 'certificates.read', 'certificates.manage'])}
        onSaved={vi.fn()}
        onSessionLost={vi.fn()}
      />,
    );
    expect(await screen.findByText('Gateway HTTPS')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    const note = within(await screen.findByRole('dialog', { name: 'Delete PKI object' })).getByText(/Deleting does not revoke it/);
    expect(note).not.toHaveTextContent('Revoke it first');
  });
});
