import { expect, it, vi } from 'vitest';
import userEvent from '@testing-library/user-event';
import { initialPropertyDraft } from '../addons';
import { issuedPem, selfSignedPem } from '../test/pem';
import { render, screen } from '../test/render';
import type { AddonProperty, PKICA, PKICertificate } from '../types';
import { AddonPropertyForm } from './AddonPropertyForm';

const properties: AddonProperty[] = [{ name: 'ca', type: 'certificate-reference', format: 'trust', title: 'CA' }];
const certificate = (id: string, certPem: string): PKICertificate => ({
  id, name: id, subject: `CN=${id}`, serial: '01', fingerprintSha256: '00', notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z',
  certPem, keyRef: { secret: id, isSet: true, version: '1' }, keyAlgorithm: 'ecdsa-p256',
});

// A trust field counts only what it offers: a certificate a CA issued is no choice.
it('says a trust field has no choices when no certificate is its own root', () => {
  const form = (certificates: PKICertificate[]) => (
    <AddonPropertyForm properties={properties} draft={initialPropertyDraft(properties, {})} zones={[]} certificates={certificates}
      readOnly={false} errors={new Map()} onChange={vi.fn()} />
  );
  const { rerender } = render(form([certificate('crt_issued', issuedPem)]));
  expect(screen.getByPlaceholderText('No root CAs or self-signed certificates configured')).toBeInTheDocument();
  rerender(form([certificate('crt_self', selfSignedPem)]));
  expect(screen.getByPlaceholderText('Select a root CA or self-signed certificate')).toBeInTheDocument();
});

// Nor is an intermediate CA: an OpenSSL client trusts no chain through it alone.
it('offers only root CAs to a trust field', async () => {
  const ca = (id: string, certPem: string): PKICA => ({
    id, name: id, subject: `CN=${id}`, serial: '01', fingerprintSha256: '00', notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z', certPem,
  });
  const form = (cas: PKICA[]) => (
    <AddonPropertyForm properties={properties} draft={initialPropertyDraft(properties, {})} zones={[]} cas={cas}
      readOnly={false} errors={new Map()} onChange={vi.fn()} />
  );
  const { rerender } = render(form([ca('ca_sub', issuedPem)]));
  expect(screen.getByPlaceholderText('No root CAs or self-signed certificates configured')).toBeInTheDocument();
  rerender(form([ca('ca_root', selfSignedPem), ca('ca_sub', issuedPem)]));
  await userEvent.click(screen.getByPlaceholderText('Select a root CA or self-signed certificate'));
  expect(await screen.findByRole('option', { name: 'ca_root (CN=ca_root)' })).toBeInTheDocument();
  expect(screen.queryByRole('option', { name: 'ca_sub (CN=ca_sub)' })).not.toBeInTheDocument();
});
