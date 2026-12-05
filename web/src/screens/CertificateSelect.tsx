import { Alert, Anchor, Select, Stack, Text, type SelectProps } from '@mantine/core';
import { useState } from 'react';
import { t } from '../i18n';
import type { SecretView } from '../types';

// A certificate or a CA as the pickers list it.
export interface CertificateChoice {
  id: string;
  name: string;
  subject?: string;
  notAfter?: string;
  keyRef?: SecretView;
}

interface CertificateSelectProps extends Omit<SelectProps, 'data' | 'value' | 'onChange'> {
  // The choices, or null when they could not be read: a saved ID then shows as it is, not as missing.
  certificates: CertificateChoice[] | null;
  value: string;
  onChange(id: string): void;
  // A CA is only trusted, so its private key does not matter; a certificate the firewall serves needs its key.
  needsKey?: boolean;
  // The link offers to manage the certificates to an account that may (certificates.manage), and to view them otherwise.
  canManage: boolean;
  // A form with two pickers links once.
  manageLink?: boolean;
}

/**
 * CertificateSelect picks a managed certificate or CA: searchable, a saved ID that no longer exists listed as missing,
 * warnings for an expired choice and for one whose private key was not restored, and a link to the certificates page
 * in a new tab, so unsaved edits stay where they are.
 */
export function CertificateSelect({ certificates, value, onChange, needsKey = true, canManage, manageLink = true, ...select }: CertificateSelectProps) {
  // The moment the expiry is judged at: when the picker opened or its choice last changed, by the user or the parent.
  const [judged, setJudged] = useState(() => ({ value, at: Date.now() }));
  if (judged.value !== value) setJudged(() => ({ value, at: Date.now() }));
  const list = certificates ?? [];
  const data = list.map((c) => {
    const name = c.name || c.id;
    return { value: c.id, label: c.subject ? `${name} (${c.subject})` : name };
  });
  if (value && !data.some((o) => o.value === value)) data.push({ value, label: certificates ? t('certificates.select.missing', { id: value }) : value });
  const chosen = list.find((c) => c.id === value);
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
          <Anchor href="/system/certificates" target="_blank" rel="noopener noreferrer" size="xs">{canManage ? t('certificates.select.manage') : t('certificates.select.view')}</Anchor>
        </Text>
      )}
    </Stack>
  );
}
