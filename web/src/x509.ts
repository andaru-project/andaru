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

/**
 * selfIssued says whether the first certificate in pem names itself as its issuer: a root, which a TLS client can
 * trust on its own. The engine also checks the signature; anything that does not read as a certificate is not.
 */
export function selfIssued(pem: string): boolean {
  const body = /-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/.exec(pem)?.[1];
  if (!body) return false;
  let der: Uint8Array;
  try {
    der = Uint8Array.from(atob(body.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
  } catch {
    return false;
  }
  const certificate = element(der, 0, der.length);
  const tbs = certificate?.tag === 0x30 ? element(der, certificate.start, certificate.end) : null;
  if (tbs?.tag !== 0x30) return false;
  // tbsCertificate: [0] version (optional), serialNumber, signature, issuer, validity, subject.
  const fields: Element[] = [];
  for (let at = tbs.start; at < tbs.end && fields.length < 6;) {
    const field = element(der, at, tbs.end);
    if (!field) return false;
    fields.push(field);
    at = field.end;
  }
  const [issuer, , subject] = fields.slice(fields[0]?.tag === 0xa0 ? 3 : 2);
  if (issuer?.tag !== 0x30 || subject?.tag !== 0x30) return false;
  const name = (e: Element) => der.subarray(e.start, e.end).join(',');
  return name(issuer) === name(subject);
}

// trustableCertificates are the certificates a trust picker offers: those that are their own root.
export function trustableCertificates<T extends { certPem?: string }>(certificates: T[]): T[] {
  return certificates.filter((c) => selfIssued(c.certPem ?? ''));
}

// rootCAs are the CAs a trust picker offers: an OpenSSL client trusts no chain through an intermediate alone.
export function rootCAs<T extends { parentCaId?: string }>(cas: T[]): T[] {
  return cas.filter((c) => !c.parentCaId);
}
