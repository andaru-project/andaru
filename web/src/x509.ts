// What the web UI reads from a certificate's PEM itself: the engine records the rest beside it.

interface Element { tag: number; start: number; end: number }

// element reads the DER element at offset: its tag, where its content starts and ends.
function element(der: Uint8Array, offset: number, limit: number): Element | null {
  if (offset + 2 > limit) return null;
  const tag = der[offset];
  let length = der[offset + 1];
  let start = offset + 2;
  if (length & 0x80) {
    const bytes = length & 0x7f;
    if (bytes < 1 || bytes > 3 || start + bytes > limit) return null;
    length = 0;
    for (let i = 0; i < bytes; i++) length = length * 256 + der[start + i];
    start += bytes;
  }
  const end = start + length;
  return end > limit ? null : { tag, start, end };
}

// tbsFields reads the DER of the first certificate in pem and the fields of its tbsCertificate: null when it does not
// read as a certificate.
function tbsFields(pem: string): { der: Uint8Array; fields: Element[] } | null {
  const body = /-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/.exec(pem)?.[1];
  if (!body) return null;
  let der: Uint8Array;
  try {
    der = Uint8Array.from(atob(body.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
  const certificate = element(der, 0, der.length);
  const tbs = certificate?.tag === 0x30 ? element(der, certificate.start, certificate.end) : null;
  if (tbs?.tag !== 0x30) return null;
  const fields: Element[] = [];
  for (let at = tbs.start; at < tbs.end;) {
    const field = element(der, at, tbs.end);
    if (!field) return null;
    fields.push(field);
    at = field.end;
  }
  return { der, fields };
}

/**
 * selfIssued says whether the first certificate in pem names itself as its issuer: a root, which a TLS client can
 * trust on its own. The engine also checks the signature; anything that does not read as a certificate is not.
 */
export function selfIssued(pem: string): boolean {
  const tbs = tbsFields(pem);
  if (!tbs) return false;
  const { der, fields } = tbs;
  // tbsCertificate: [0] version (optional), serialNumber, signature, issuer, validity, subject.
  const [issuer, , subject] = fields.slice(fields[0]?.tag === 0xa0 ? 3 : 2);
  if (issuer?.tag !== 0x30 || subject?.tag !== 0x30) return false;
  const name = (e: Element) => der.subarray(e.start, e.end).join(',');
  return name(issuer) === name(subject);
}

// basicConstraints is the DER OID 2.5.29.19.
const basicConstraints = '85,29,19';

/**
 * certificateAuthority says whether the first certificate in pem is a CA: its basic constraints say cA. A self-signed
 * certificate that is not, added as a trust anchor, only ever serves a trust picker (#490).
 */
export function certificateAuthority(pem: string): boolean {
  const tbs = tbsFields(pem);
  if (!tbs) return false;
  const extensions = tbs.fields.find((f) => f.tag === 0xa3);
  if (!extensions) return false;
  const { der } = tbs;
  const list = element(der, extensions.start, extensions.end);
  if (list?.tag !== 0x30) return false;
  for (let at = list.start; at < list.end;) {
    const extension = element(der, at, list.end);
    if (extension?.tag !== 0x30) return false;
    at = extension.end;
    // Extension: extnID, critical (optional), extnValue, an OCTET STRING holding BasicConstraints: cA, pathLen.
    const id = element(der, extension.start, extension.end);
    if (id?.tag !== 0x06 || der.subarray(id.start, id.end).join(',') !== basicConstraints) continue;
    let value = element(der, id.end, extension.end);
    if (value?.tag === 0x01) value = element(der, value.end, extension.end);
    const constraints = value?.tag === 0x04 ? element(der, value.start, value.end) : null;
    const ca = constraints?.tag === 0x30 ? element(der, constraints.start, constraints.end) : null;
    return ca?.tag === 0x01 && ca.end > ca.start && der[ca.start] !== 0;
  }
  return false;
}

// trustableCertificates are the certificates and CAs a trust picker offers: those that are their own root. An OpenSSL
// client trusts no chain through an intermediate CA alone.
export function trustableCertificates<T extends { certPem?: string }>(certificates: T[]): T[] {
  return certificates.filter((c) => selfIssued(c.certPem ?? ''));
}
