import { expect, it } from 'vitest';
import { caPem, issuedPem, selfSignedPem } from './test/pem';
import { certificateAuthority, selfIssued } from './x509';

it('tells a certificate that is its own issuer', () => {
  expect(selfIssued(selfSignedPem)).toBe(true);
  expect(selfIssued(caPem)).toBe(true);
  expect(selfIssued(issuedPem)).toBe(false);
  // A chain is judged by its first certificate.
  expect(selfIssued(issuedPem + caPem)).toBe(false);
});

it('calls anything it cannot read not self-issued', () => {
  for (const odd of ['', 'junk', '-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n',
    '-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n', selfSignedPem.slice(0, 120)]) {
    expect(selfIssued(odd)).toBe(false);
  }
});

it('tells a CA certificate from a self-signed or issued one', () => {
  expect(certificateAuthority(caPem)).toBe(true);
  expect(certificateAuthority(selfSignedPem)).toBe(false);
  expect(certificateAuthority(issuedPem)).toBe(false);
  for (const odd of ['', 'junk', caPem.slice(0, 120)]) expect(certificateAuthority(odd)).toBe(false);
});
