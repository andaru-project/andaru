import { Alert, Anchor, Select, Stack, Text, type ComboboxItem, type ComboboxItemGroup, type SelectProps } from '@mantine/core';
import { useState } from 'react';
import { t } from '../i18n';
import type { SecretView } from '../types';
import { certificateAuthority, trustableCertificates } from '../x509';

// A certificate or a CA as the pickers list it.
export interface CertificateChoice {
  id: string;
  name: string;
  subject?: string;
  notAfter?: string;
  keyRef?: SecretView;
  certPem?: string;
}

interface CertificateSelectProps extends Omit<SelectProps, 'data' | 'value' | 'onChange'> {
  // The choices, or null when they could not be read: a saved ID then shows as it is, not as missing.
  certificates: CertificateChoice[] | null;
  // cas, when given, make it a trust picker: the root CAs the caller passes are offered first, then only the
  // certificates that are their own root (self-signed), which a TLS client can verify a server against.
  cas?: CertificateChoice[];
  value: string;
  onChange(id: string): void;
  // A CA is only trusted, so its private key does not matter; a certificate the firewall serves needs its key.
  needsKey?: boolean;
  // The link offers to manage the certificates to an account that may (certificates.manage), and to view them otherwise.
  canManage: boolean;
  // A form with two pickers links once.
  manageLink?: boolean;
  // The link opens the certificate authorities, where one is added: so for a trust picker, unless told otherwise.
  linkToCAs?: boolean;
}

/**
 * CertificateSelect picks a managed certificate or CA: searchable, a saved ID that no longer exists listed as missing,
 * warnings for an expired choice and for one whose private key was not restored, and a link to the certificates page
 * in a new tab, so unsaved edits stay where they are.
 */
export function CertificateSelect({ certificates, cas, value, onChange, needsKey = true, canManage, manageLink = true, linkToCAs = cas !== undefined, ...select }: CertificateSelectProps) {
  // The moment the expiry is judged at: when the picker opened or its choice last changed, by the user or the parent.
  const [judged, setJudged] = useState(() => ({ value, at: Date.now() }));
  if (judged.value !== value) setJudged(() => ({ value, at: Date.now() }));
  const offered = cas ? trustableCertificates(certificates ?? []) : certificates ?? [];
  const list = [...(cas ?? []), ...offered];
  const option = (c: CertificateChoice) => {
    const name = c.name || c.id;
    return { value: c.id, label: c.subject ? `${name} (${c.subject})` : name };
  };
  // A server's self-signed certificate added as a trusted CA (#490) is no CA: it lists with the self-signed certificates.
  const anchor = (c: CertificateChoice) => c.certPem !== undefined && !certificateAuthority(c.certPem);
  const data: Array<ComboboxItem | ComboboxItemGroup<ComboboxItem>> = cas
    ? [
        { group: t('certificates.select.group.cas'), items: cas.filter((c) => !anchor(c)).map(option) },
        { group: t('certificates.select.group.certificates'), items: [...cas.filter(anchor), ...offered].map(option) },
      ].filter((g) => g.items.length > 0)
    : list.map(option);
  const chosen = list.find((c) => c.id === value);
  if (value && !chosen) data.push({ value, label: certificates ? t('certificates.select.missing', { id: value }) : value });
  const notAfter = chosen?.notAfter ? Date.parse(chosen.notAfter) : NaN;
  const expired = Number.isFinite(notAfter) && notAfter <= judged.at;
  const unresolved = needsKey && Boolean(chosen?.keyRef?.unresolved);
  return (
    <Stack gap={4}>
      <Select searchable nothingFoundMessage={t('certificates.select.nothingFound')} {...select} data={data} value={value || null}
        onChange={(id) => onChange(id ?? '')} />
      {unresolved && <Alert color="orange" role="status" title={t('certificates.select.unresolved.title')}>{t('certificates.select.unresolved.text')}</Alert>}
      {expired && <Alert color="orange" role="status" title={t('certificates.select.expired.title')}>{t('certificates.select.expired.text')}</Alert>}
      {manageLink && (
        <Text size="xs">
          <Anchor href={linkToCAs ? '/system/certificates?tab=cas' : '/system/certificates'} target="_blank" rel="noopener noreferrer" size="xs">
            {linkToCAs
              ? canManage ? t('certificates.select.manageCas') : t('certificates.select.viewCas')
              : canManage ? t('certificates.select.manage') : t('certificates.select.view')}
          </Anchor>
        </Text>
      )}
    </Stack>
  );
}
