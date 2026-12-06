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

it('reads a cA written out as false as no CA', () => {
  // DER leaves a default out, so no tool writes this; a parser that ignores the value would call it a CA.
  const body = /-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/.exec(caPem)![1].replace(/\s+/g, '');
  const der = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  const at = der.findIndex((_, i) => [0x06, 0x03, 0x55, 0x1d, 0x13].every((b, j) => der[i + j] === b));
  // extnID, critical TRUE, then the OCTET STRING holding SEQUENCE { cA }.
  const ca = der.indexOf(0xff, der.indexOf(0x04, at + 5));
  expect(der.subarray(ca - 2, ca)).toEqual(Uint8Array.of(0x01, 0x01));
  der[ca] = 0x00;
  const pem = `-----BEGIN CERTIFICATE-----\n${btoa(String.fromCharCode(...der))}\n-----END CERTIFICATE-----\n`;
  expect(certificateAuthority(pem)).toBe(false);
});
