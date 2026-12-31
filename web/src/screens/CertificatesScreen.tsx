import {
  Alert,
  Badge,
  Button,
  Group,
  Modal,
  NumberInput,
  ScrollArea,
  Select,
  Stack,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core';
import { useCallback, useId, useMemo, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, fieldErrors, reportError, saveFailure } from '../api';
import { triggerDownload } from '../download';
import { localized, t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import type {
  ErrorDetail,
  PKICA,
  PKICertificate,
  PkiKeyAlgorithm,
  SavedObject,
  Session,
  TlsCryptKey,
} from '../types';
import { useResource } from '../useResource';
import { certificateAuthority } from '../x509';
import { AcmePanel } from './AcmePanel';
import { Loaded } from './Loaded';

// withAddonNames is error with each add-on that still uses the object named as the add-ons page names it. The engine
// names it by its ID, which stays when the add-ons cannot be read.
async function withAddonNames(api: ApiClient, error: unknown) {
  const using = (d: ErrorDetail) => d.key === 'config.changes.addonStillUsing' && typeof d.params?.addon === 'string';
  if (!(error instanceof ApiError) || !error.details.some(using)) return error;
  const addons = await api.addons().catch(() => undefined);
  const names = new Map(addons?.items.map((a) => [a.id, a.name]) ?? []);
  const details = error.details.map((d) => {
    const name = using(d) ? names.get(String(d.params?.addon)) : undefined;
    return name ? localized({ ...d, params: { ...d.params, addon: name } }) : d;
  });
  return new ApiError(error.status, error.code, error.message, details, error.findings);
}

interface CertificatesScreenProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

interface LoadedPki {
  cas: Array<SavedObject<PKICA>>;
  certificates: Array<SavedObject<PKICertificate>>;
  tlsCryptKeys: Array<SavedObject<TlsCryptKey>>;
}

type DeleteTarget =
  | { kind: 'ca'; item: SavedObject<PKICA> }
  | { kind: 'certificate'; item: SavedObject<PKICertificate> }
  | { kind: 'revoke'; item: SavedObject<PKICertificate> }
  | { kind: 'tls-crypt'; item: SavedObject<TlsCryptKey> };

// Algorithm names are not translated.
const algorithmNames: Record<PkiKeyAlgorithm, string> = {
  'ecdsa-p256': 'ECDSA P-256',
  'ecdsa-p384': 'ECDSA P-384',
  'rsa-2048': 'RSA 2048',
  'rsa-4096': 'RSA 4096',
};

const algorithmOptions: Array<{ value: PkiKeyAlgorithm; label: string }> = [
  { value: 'ecdsa-p256', label: t('certificates.algorithm.recommended', { name: algorithmNames['ecdsa-p256'] }) },
  { value: 'ecdsa-p384', label: algorithmNames['ecdsa-p384'] },
  { value: 'rsa-2048', label: algorithmNames['rsa-2048'] },
  { value: 'rsa-4096', label: algorithmNames['rsa-4096'] },
];

// Example values and PEM markers shown as placeholders are not prose.
const commonNameExample = 'fw.example.lan';
const sansExample = 'fw.example.lan\n192.168.1.1';
const certificatePemMarker = '-----BEGIN CERTIFICATE-----';
const privateKeyPemMarker = '-----BEGIN PRIVATE KEY-----';
const pkiTabs = ['certificates', 'cas', 'tls-crypt', 'acme'];

const usageOptions: Array<{ value: 'server' | 'client' | 'both'; label: string }> = [
  { value: 'server', label: t('certificates.usage.server') },
  { value: 'client', label: t('certificates.usage.client') },
  { value: 'both', label: t('certificates.usage.both') },
];

const pkiFieldPattern = /^\/?(name|commonName|organization|caId|parentCaId|sans|usage|keyAlgorithm|validDays|certPem|chainPem|privateKeyPem|key)(?:\/|$)/;

function parseSanInput(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

function expiryBadge(notAfter: string): { color: string; label: string } {
  const ts = Date.parse(notAfter);
  if (!Number.isFinite(ts)) return { color: 'gray', label: t('certificates.expiry.unknown') };
  const days = Math.ceil((ts - Date.now()) / 86_400_000);
  if (days <= 0) return { color: 'red', label: t('certificates.expiry.expired') };
  if (days <= 30) return { color: 'orange', label: t('certificates.expiry.expiresIn', { days }) };
  return { color: 'green', label: t('certificates.expiry.valid') };
}

function shortFingerprint(fp: string): string {
  const clean = fp.replace(/:/g, '').toLowerCase();
  if (clean.length <= 16) return clean || '—';
  return `${clean.slice(0, 8)}…${clean.slice(-8)}`;
}

export function CertificatesScreen({ api, session, onSaved, onSessionLost }: CertificatesScreenProps) {
  const timeZone = useTimeZone();
  const capabilities = useMemo(() => new Set(session.capabilities), [session.capabilities]);
  const canReadConfig = capabilities.has('configuration.read');
  const canReadCerts = capabilities.has('certificates.read');
  const canManageCerts = capabilities.has('certificates.manage');

  // A link may open a tab, as the trust pickers open the CAs: ?tab=cas.
  const [activeTab, setActiveTab] = useState(() => {
    const tab = new URLSearchParams(window.location.search).get('tab');
    return tab && pkiTabs.includes(tab) ? tab : 'certificates';
  });
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const [activeModal, setActiveModal] = useState<'ca' | 'cert' | 'import' | 'trust-ca' | 'tls-crypt' | 'tls-crypt-import' | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');

  const load = useCallback(async (): Promise<LoadedPki> => {
    if (!canReadConfig) {
      return { cas: [], certificates: [], tlsCryptKeys: [] };
    }
    const [cas, certificates, tlsCryptKeys] = await Promise.all([
      api.pkiCAs(),
      api.pkiCertificates(),
      api.pkiTlsCryptKeys(),
    ]);
    return {
      cas: cas.items,
      certificates: certificates.items,
      tlsCryptKeys: tlsCryptKeys.items,
    };
  }, [api, canReadConfig]);

  const resource = useResource(load, onSessionLost);
  const cas = useMemo(() => resource.data?.cas ?? [], [resource.data]);
  const certificates = useMemo(() => resource.data?.certificates ?? [], [resource.data]);
  const tlsCryptKeys = useMemo(() => resource.data?.tlsCryptKeys ?? [], [resource.data]);

  const casById = useMemo(() => new Map(cas.map((c) => [c.value.id, c.value])), [cas]);
  const signingCAs = useMemo(
    () => cas.filter((c) => Boolean(c.value.keyRef && !c.value.keyRef.unresolved)).map((c) => c.value),
    [cas],
  );

  async function downloadPem(kind: 'ca' | 'certificate', id: string) {
    setDownloadingId(id);
    setActionError('');
    try {
      const result = kind === 'ca'
        ? await api.downloadPkiCAPem(id)
        : await api.downloadPkiCertificatePem(id);
      triggerDownload(result.blob, result.filename);
    } catch (error) {
      reportError(error, onSessionLost, setActionError);
    } finally {
      setDownloadingId(null);
    }
  }

  // A certificate is revoked when the CA that issued it lists its serial; only a CA with its key can revoke.
  const revoked = (cert: PKICertificate) => Boolean(cert.caId && casById.get(cert.caId)?.crl?.revoked.some((r) => r.serial === cert.serial));
  // Issued by a CA with its key and not revoked: revocable once that key is at hand.
  const unrevoked = (cert: PKICertificate) => Boolean(cert.caId && casById.get(cert.caId)?.keyRef && !revoked(cert));
  const revocable = (cert: PKICertificate) => unrevoked(cert) && !casById.get(cert.caId ?? '')?.keyRef?.unresolved;
  const revoking = deleteTarget?.kind === 'revoke';

  async function confirmDelete() {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError('');
    try {
      if (deleteTarget.kind === 'revoke') {
        await api.revokePkiCertificate(deleteTarget.item.value.id, deleteTarget.item.version);
      } else if (deleteTarget.kind === 'ca') {
        await api.deletePkiCA(deleteTarget.item.value.id, deleteTarget.item.version);
      } else if (deleteTarget.kind === 'certificate') {
        await api.deletePkiCertificate(deleteTarget.item.value.id, deleteTarget.item.version);
      } else {
        await api.deletePkiTlsCryptKey(deleteTarget.item.value.id, deleteTarget.item.version);
      }
      const name = deleteTarget.item.value.name;
      setNotice(t(deleteTarget.kind === 'revoke' ? 'certificates.revoked' : 'certificates.deleted', { name }));
      setDeleteTarget(null);
      onSaved();
      void resource.reload();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && error.status === 412) {
        void resource.reload();
      }
      setDeleteError(saveFailure(await withAddonNames(api, error), new Map(), t('certificates.what.object')));
    } finally {
      setDeleting(false);
    }
  }

  function handleCreated(message: string) {
    setNotice(message);
    setActionError('');
    onSaved();
    void resource.reload();
  }

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <div>
          <Title order={2}>{t('certificates.title')}</Title>
          <Text c="dimmed">
            {t('certificates.description')}
          </Text>
        </div>
        <Group gap="xs">
          {canManageCerts && activeTab === 'certificates' && (
            <>
              <Button size="xs" variant="default" onClick={() => setActiveModal('import')}>
                {t('certificates.importPem')}
              </Button>
              <Button size="xs" onClick={() => setActiveModal('cert')}>
                {t('certificates.generateCertificate')}
              </Button>
            </>
          )}
          {canManageCerts && activeTab === 'cas' && (
            <>
              <Button size="xs" variant="light" onClick={() => setActiveModal('trust-ca')}>
                {t('certificates.addTrustedCa')}
              </Button>
              <Button size="xs" onClick={() => setActiveModal('ca')}>
                {t('certificates.createCa')}
              </Button>
            </>
          )}
          {canManageCerts && activeTab === 'tls-crypt' && (
            <>
              <Button size="xs" variant="default" onClick={() => setActiveModal('tls-crypt-import')}>
                {t('certificates.importTlsCrypt')}
              </Button>
              <Button size="xs" onClick={() => setActiveModal('tls-crypt')}>
                {t('certificates.generateTlsCrypt')}
              </Button>
            </>
          )}
          <Button size="xs" variant="default" onClick={() => void resource.reload()}>
            {t('certificates.refresh')}
          </Button>
        </Group>
      </Group>

      {notice && (
        <Alert color="green" role="status" withCloseButton onClose={() => setNotice('')}>
          {notice}
        </Alert>
      )}
      {actionError && (
        <Alert color="red" role="alert" title={t('certificates.actionFailed')} withCloseButton onClose={() => setActionError('')}>
          {actionError}
        </Alert>
      )}

      <Loaded resource={resource} what={t('certificates.what.list')}>
        {() => (
          <Tabs value={activeTab} onChange={(val) => setActiveTab(val ?? 'certificates')}>
            <Tabs.List>
              <Tabs.Tab value="certificates">{t('certificates.tab.certificates', { count: certificates.length })}</Tabs.Tab>
              <Tabs.Tab value="cas">{t('certificates.tab.cas', { count: cas.length })}</Tabs.Tab>
              <Tabs.Tab value="tls-crypt">{t('certificates.tab.tlsCrypt', { count: tlsCryptKeys.length })}</Tabs.Tab>
              <Tabs.Tab value="acme">{t('certificates.tab.acme')}</Tabs.Tab>
            </Tabs.List>

            <Tabs.Panel value="certificates" pt="md">
              {certificates.length === 0 ? (
                <Alert role="status" title={t('certificates.empty.title')}>
                  {t('certificates.empty.text')}
                </Alert>
              ) : (
                <ScrollArea>
                  <Table className="data-table" striped highlightOnHover>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('certificates.column.name')}</Table.Th>
                        <Table.Th>{t('certificates.column.subjectSans')}</Table.Th>
                        <Table.Th>{t('certificates.column.issuer')}</Table.Th>
                        <Table.Th>{t('certificates.column.algorithm')}</Table.Th>
                        <Table.Th>{t('certificates.column.validity')}</Table.Th>
                        <Table.Th>{t('common.actions')}</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {certificates.map((saved) => {
                        const cert = saved.value;
                        const issuer = cert.caId ? casById.get(cert.caId)?.name ?? cert.caId : t('certificates.issuer.external');
                        const exp = expiryBadge(cert.notAfter);
                        return (
                          <Table.Tr key={cert.id}>
                            <Table.Td data-label={t('certificates.column.name')}>
                              <Stack gap={2}>
                                <Text fw={600} size="sm">{cert.name}</Text>
                                <Text size="xs" c="dimmed" ff="monospace" title={cert.fingerprintSha256}>
                                  {shortFingerprint(cert.fingerprintSha256)}
                                </Text>
                                {cert.keyRef?.unresolved && (
                                  <Badge size="xs" color="orange" variant="light">{t('certificates.keyUnresolved')}</Badge>
                                )}
                                {revoked(cert) && (
                                  <Badge size="xs" color="red" variant="filled">{t('certificates.revoke.badge')}</Badge>
                                )}
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.subjectSans')}>
                              <Stack gap={2}>
                                <Text size="sm" ff="monospace">{cert.subject}</Text>
                                {(cert.sans?.length ?? 0) > 0 && (
                                  <Text size="xs" c="dimmed" ff="monospace">
                                    {t('certificates.sans', { sans: cert.sans!.join(', ') })}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.issuer')}>
                              <Text size="sm">{issuer}</Text>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.algorithm')}>
                              <Badge size="sm" variant="default" tt="none">{cert.keyAlgorithm}</Badge>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.validity')}>
                              <Stack gap={2}>
                                <Badge size="sm" color={exp.color} variant="light">{exp.label}</Badge>
                                <Text size="xs" c="dimmed" className="tabular">
                                  {t('certificates.until', { time: formatTimestamp(cert.notAfter, timeZone) })}
                                </Text>
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('common.actions')}>
                              <Group gap="xs" wrap="nowrap">
                                {canReadCerts && (
                                  <Button
                                    size="xs"
                                    variant="default"
                                    loading={downloadingId === cert.id}
                                    onClick={() => void downloadPem('certificate', cert.id)}
                                  >
                                    {t('certificates.downloadPem')}
                                  </Button>
                                )}
                                {canManageCerts && revocable(cert) && (
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="orange"
                                    onClick={() => {
                                      setDeleteError('');
                                      setDeleteTarget({ kind: 'revoke', item: saved });
                                    }}
                                  >
                                    {t('certificates.revoke.action')}
                                  </Button>
                                )}
                                {canManageCerts && (
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="red"
                                    onClick={() => {
                                      setDeleteError('');
                                      setDeleteTarget({ kind: 'certificate', item: saved });
                                    }}
                                  >
                                    {t('common.delete')}
                                  </Button>
                                )}
                              </Group>
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              )}
            </Tabs.Panel>

            <Tabs.Panel value="cas" pt="md">
              {cas.length === 0 ? (
                <Alert role="status" title={t('certificates.cas.empty.title')}>
                  {t('certificates.cas.empty.text')}
                </Alert>
              ) : (
                <ScrollArea>
                  <Table className="data-table" striped highlightOnHover>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('certificates.column.name')}</Table.Th>
                        <Table.Th>{t('certificates.column.subject')}</Table.Th>
                        <Table.Th>{t('certificates.column.signingKey')}</Table.Th>
                        <Table.Th>{t('certificates.column.validity')}</Table.Th>
                        <Table.Th>{t('common.actions')}</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {cas.map((saved) => {
                        const ca = saved.value;
                        const exp = expiryBadge(ca.notAfter);
                        // A self-signed certificate added as a trust anchor (#490) is no CA: it only serves trust pickers. An
                        // intermediate added without its key (#506) is trusted only through its parent.
                        const keylessLabel = !certificateAuthority(ca.certPem)
                          ? t('certificates.signing.selfSignedCertificate')
                          : ca.parentCaId ? t('certificates.signing.intermediateNoKey') : t('certificates.signing.trustAnchor');
                        const signingBadge = ca.keyRef?.unresolved
                          ? { color: 'orange', label: t('certificates.keyUnresolved') }
                          : ca.keyRef
                            ? { color: 'green', label: t('certificates.signing.canSign') }
                            : { color: 'gray', label: keylessLabel };
                        return (
                          <Table.Tr key={ca.id}>
                            <Table.Td data-label={t('certificates.column.name')}>
                              <Stack gap={2}>
                                <Text fw={600} size="sm">{ca.name}</Text>
                                <Text size="xs" c="dimmed" ff="monospace" title={ca.fingerprintSha256}>
                                  {shortFingerprint(ca.fingerprintSha256)}
                                </Text>
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.subject')}>
                              <Stack gap={2}>
                                <Text size="sm" ff="monospace">{ca.subject}</Text>
                                {ca.parentCaId && (
                                  <Text size="xs" c="dimmed">
                                    {t('certificates.ca.issuedBy', { name: casById.get(ca.parentCaId)?.name ?? ca.parentCaId })}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.signingKey')}>
                              <Stack gap={2}>
                                <Badge size="sm" color={signingBadge.color} variant="light">
                                  {signingBadge.label}
                                </Badge>
                                {ca.crl && (
                                  <Text size="xs" c="dimmed" className="tabular">
                                    {t('certificates.crl.revoked', { count: ca.crl.revoked.length })}
                                    {' · '}
                                    {t('certificates.crl.nextUpdate', { time: formatTimestamp(ca.crl.nextUpdate, timeZone) })}
                                  </Text>
                                )}
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.validity')}>
                              <Stack gap={2}>
                                <Badge size="sm" color={exp.color} variant="light">{exp.label}</Badge>
                                <Text size="xs" c="dimmed" className="tabular">
                                  {t('certificates.until', { time: formatTimestamp(ca.notAfter, timeZone) })}
                                </Text>
                              </Stack>
                            </Table.Td>
                            <Table.Td data-label={t('common.actions')}>
                              <Group gap="xs" wrap="nowrap">
                                {canReadCerts && (
                                  <Button
                                    size="xs"
                                    variant="default"
                                    loading={downloadingId === ca.id}
                                    onClick={() => void downloadPem('ca', ca.id)}
                                  >
                                    {t('certificates.downloadPem')}
                                  </Button>
                                )}
                                {canManageCerts && (
                                  <Button
                                    size="xs"
                                    variant="light"
                                    color="red"
                                    onClick={() => {
                                      setDeleteError('');
                                      setDeleteTarget({ kind: 'ca', item: saved });
                                    }}
                                  >
                                    {t('common.delete')}
                                  </Button>
                                )}
                              </Group>
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              )}
            </Tabs.Panel>

            <Tabs.Panel value="tls-crypt" pt="md">
              {tlsCryptKeys.length === 0 ? (
                <Alert role="status" title={t('certificates.tlsCrypt.empty.title')}>
                  {t('certificates.tlsCrypt.empty.text')}
                </Alert>
              ) : (
                <ScrollArea>
                  <Table className="data-table" striped highlightOnHover>
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>{t('certificates.column.name')}</Table.Th>
                        <Table.Th>{t('certificates.column.kind')}</Table.Th>
                        <Table.Th>{t('certificates.column.keyStatus')}</Table.Th>
                        <Table.Th>{t('common.actions')}</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {tlsCryptKeys.map((saved) => {
                        const key = saved.value;
                        return (
                          <Table.Tr key={key.id}>
                            <Table.Td data-label={t('certificates.column.name')}>
                              <Text fw={600} size="sm">{key.name}</Text>
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.kind')}>
                              {key.kind
                                ? <Text size="sm">{t(tlsCryptKindLabel[key.kind])}</Text>
                                : <Text size="sm" c="dimmed">{t(key.keyRef?.unresolved ? 'certificates.tlsCrypt.kind.unset' : 'certificates.tlsCrypt.kind.unknown')}</Text>}
                            </Table.Td>
                            <Table.Td data-label={t('certificates.column.keyStatus')}>
                              <Badge size="sm" color={key.keyRef?.unresolved ? 'orange' : 'green'} variant="light">
                                {key.keyRef?.unresolved ? t('certificates.keyStatus.unresolved') : t('certificates.keyStatus.stored')}
                              </Badge>
                            </Table.Td>
                            <Table.Td data-label={t('common.actions')}>
                              {canManageCerts && (
                                <Button
                                  size="xs"
                                  variant="light"
                                  color="red"
                                  onClick={() => {
                                    setDeleteError('');
                                    setDeleteTarget({ kind: 'tls-crypt', item: saved });
                                  }}
                                >
                                  {t('common.delete')}
                                </Button>
                              )}
                            </Table.Td>
                          </Table.Tr>
                        );
                      })}
                    </Table.Tbody>
                  </Table>
                </ScrollArea>
              )}
            </Tabs.Panel>

            <Tabs.Panel value="acme" pt="md">
              {activeTab === 'acme' && (
                <AcmePanel
                  api={api}
                  certificates={certificates.map((c) => c.value)}
                  canReadConfig={canReadConfig}
                  canReadCerts={canReadCerts}
                  canManageCerts={canManageCerts}
                  onSaved={() => {
                    onSaved();
                    void resource.reload();
                  }}
                  onSessionLost={onSessionLost}
                />
              )}
            </Tabs.Panel>
          </Tabs>
        )}
      </Loaded>

      {activeModal === 'ca' && (
        <CreateCAModal
          api={api}
          signingCAs={signingCAs}
          onClose={() => setActiveModal(null)}
          onCreated={(created) => {
            setActiveModal(null);
            handleCreated(t('certificates.created.ca', { name: created.value.name }));
          }}
          onSessionLost={onSessionLost}
        />
      )}

      {activeModal === 'cert' && (
        <GenerateCertModal
          api={api}
          signingCAs={signingCAs}
          onClose={() => setActiveModal(null)}
          onCreated={(created) => {
            setActiveModal(null);
            handleCreated(t('certificates.created.certificate', { name: created.value.name }));
          }}
          onSessionLost={onSessionLost}
        />
      )}

      {(activeModal === 'import' || activeModal === 'trust-ca') && (
        <ImportCertModal
          api={api}
          ca={activeModal === 'trust-ca'}
          onClose={() => setActiveModal(null)}
          onCreated={(created) => {
            setActiveModal(null);
            handleCreated(activeModal === 'trust-ca'
              ? t('certificates.created.trustedCa', { name: created.value.name })
              : t('certificates.created.imported', { name: created.value.name }));
          }}
          onSessionLost={onSessionLost}
        />
      )}

      {(activeModal === 'tls-crypt' || activeModal === 'tls-crypt-import') && (
        <GenerateTlsCryptModal
          api={api}
          importing={activeModal === 'tls-crypt-import'}
          onClose={() => setActiveModal(null)}
          onCreated={(created) => {
            setActiveModal(null);
            handleCreated(t(activeModal === 'tls-crypt-import' ? 'certificates.created.tlsCryptImported' : 'certificates.created.tlsCrypt', { name: created.value.name }));
          }}
          onSessionLost={onSessionLost}
        />
      )}

      <Modal
        opened={deleteTarget !== null}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        title={t(revoking ? 'certificates.revoke.title' : 'certificates.delete.title')}
        centered
        lockScroll={false}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: deleting }}
      >
        <Stack>
          {deleteError && (
            <Alert color="red" role="alert" title={t(revoking ? 'certificates.revoke.failed' : 'certificates.delete.failed')}>
              {deleteError}
            </Alert>
          )}
          {revoking ? (
            <Text size="sm">
              {t('certificates.revoke.before')}<strong>{deleteTarget.item.value.name}</strong>{t('certificates.revoke.after')}
            </Text>
          ) : (
            <Text size="sm">
              {t('certificates.delete.before')}<strong>{deleteTarget?.item.value.name}</strong>{t('certificates.delete.after')}
            </Text>
          )}
          {deleteTarget?.kind === 'certificate' && unrevoked(deleteTarget.item.value) && (
            <Alert color="orange" role="note">
              {t('certificates.delete.notRevoked')}
              {revocable(deleteTarget.item.value) && ` ${t('certificates.delete.revokeFirst')}`}
            </Alert>
          )}
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={deleting} onClick={() => setDeleteTarget(null)}>
              {t('common.cancel')}
            </Button>
            <Button color={revoking ? 'orange' : 'red'} loading={deleting} onClick={() => void confirmDelete()}>
              {t(revoking ? 'certificates.revoke.action' : 'common.delete')}
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}

interface CreateCAModalProps {
  api: ApiClient;
  signingCAs: PKICA[];
  onClose(): void;
  onCreated(created: SavedObject<PKICA>): void;
  onSessionLost(): void;
}

function CreateCAModal({ api, signingCAs, onClose, onCreated, onSessionLost }: CreateCAModalProps) {
  const [name, setName] = useState('');
  const [commonName, setCommonName] = useState('');
  const [organization, setOrganization] = useState('');
  const [parentCaId, setParentCaId] = useState('');
  const [keyAlgorithm, setKeyAlgorithm] = useState<PkiKeyAlgorithm>('ecdsa-p384');
  const [validDays, setValidDays] = useState<number | string>(3650);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;
    const nextErrors = new Map<string, string>();
    if (!name.trim()) nextErrors.set('name', t('certificates.error.name'));
    if (!commonName.trim()) nextErrors.set('commonName', t('certificates.error.commonName'));
    const days = typeof validDays === 'number' ? validDays : Number(validDays);
    if (!Number.isInteger(days) || days < 1 || days > 36500) {
      nextErrors.set('validDays', t('certificates.error.validDays', { max: 36500 }));
    }
    if (nextErrors.size > 0) {
      setErrors(nextErrors);
      return;
    }

    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const created = await api.generatePkiCA({
        name: name.trim(),
        commonName: commonName.trim(),
        ...(organization.trim() ? { organization: organization.trim() } : {}),
        ...(parentCaId ? { parentCaId } : {}),
        keyAlgorithm,
        validDays: days,
      });
      onCreated(created);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      const fields = fieldErrors(error, pkiFieldPattern);
      setErrors(fields);
      setFailure(error instanceof ApiError && error.code === 'CA_KEY_UNAVAILABLE'
        ? error.message
        : saveFailure(error, fields, t('certificates.what.ca')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={t('certificates.ca.title')}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('certificates.ca.failed')}>{failure}</Alert>}
          <TextInput
            label={t('certificates.field.name')}
            placeholder={t('certificates.ca.namePlaceholder')}
            required
            disabled={busy}
            value={name}
            error={errors.get('name')}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <TextInput
            label={t('certificates.field.commonName')}
            placeholder={t('certificates.ca.commonNamePlaceholder')}
            required
            disabled={busy}
            value={commonName}
            error={errors.get('commonName')}
            onChange={(e) => setCommonName(e.currentTarget.value)}
          />
          <TextInput
            label={t('certificates.ca.organization')}
            placeholder={t('certificates.ca.organizationPlaceholder')}
            disabled={busy}
            value={organization}
            error={errors.get('organization')}
            onChange={(e) => setOrganization(e.currentTarget.value)}
          />
          {signingCAs.length > 0 && (
            <Select
              label={t('certificates.ca.parent')}
              description={t('certificates.ca.parentDescription')}
              placeholder={t('certificates.ca.parentPlaceholder')}
              clearable
              searchable
              disabled={busy}
              data={signingCAs.map((ca) => ({ value: ca.id, label: ca.name }))}
              value={parentCaId || null}
              error={errors.get('parentCaId')}
              onChange={(val) => setParentCaId(val ?? '')}
            />
          )}
          <Select
            label={t('certificates.field.keyAlgorithm')}
            disabled={busy}
            allowDeselect={false}
            data={algorithmOptions}
            value={keyAlgorithm}
            error={errors.get('keyAlgorithm')}
            onChange={(val) => { if (val) setKeyAlgorithm(val as PkiKeyAlgorithm); }}
          />
          <NumberInput
            label={t('certificates.field.validDays')}
            required
            disabled={busy}
            allowDecimal={false}
            min={1}
            max={36500}
            value={validDays}
            error={errors.get('validDays')}
            onChange={setValidDays}
          />
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{t('certificates.createCa')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

interface GenerateCertModalProps {
  api: ApiClient;
  signingCAs: PKICA[];
  onClose(): void;
  onCreated(created: SavedObject<PKICertificate>): void;
  onSessionLost(): void;
}

function GenerateCertModal({ api, signingCAs, onClose, onCreated, onSessionLost }: GenerateCertModalProps) {
  const [name, setName] = useState('');
  const [caId, setCaId] = useState(signingCAs[0]?.id ?? '');
  const [commonName, setCommonName] = useState('');
  const [sansInput, setSansInput] = useState('');
  const [usage, setUsage] = useState<'server' | 'client' | 'both'>('server');
  const [keyAlgorithm, setKeyAlgorithm] = useState<PkiKeyAlgorithm>('ecdsa-p256');
  const [validDays, setValidDays] = useState<number | string>(365);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;
    const nextErrors = new Map<string, string>();
    if (!name.trim()) nextErrors.set('name', t('certificates.error.name'));
    if (!caId) nextErrors.set('caId', t('certificates.error.caId'));
    if (!commonName.trim()) nextErrors.set('commonName', t('certificates.error.commonName'));
    const days = typeof validDays === 'number' ? validDays : Number(validDays);
    if (!Number.isInteger(days) || days < 1 || days > 3650) {
      nextErrors.set('validDays', t('certificates.error.validDays', { max: 3650 }));
    }
    if (nextErrors.size > 0) {
      setErrors(nextErrors);
      return;
    }

    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const sans = parseSanInput(sansInput);
      const created = await api.generatePkiCertificate({
        name: name.trim(),
        caId,
        commonName: commonName.trim(),
        ...(sans.length > 0 ? { sans } : {}),
        usage,
        keyAlgorithm,
        validDays: days,
      });
      onCreated(created);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      const fields = fieldErrors(error, pkiFieldPattern);
      setErrors(fields);
      setFailure(error instanceof ApiError && error.code === 'CA_KEY_UNAVAILABLE'
        ? error.message
        : saveFailure(error, fields, t('certificates.what.certificate')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={t('certificates.generateCertificate')}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t('certificates.generate.failed')}>{failure}</Alert>}
          {signingCAs.length === 0 && (
            <Alert color="orange" role="status" title={t('certificates.generate.noSigningCa.title')}>
              {t('certificates.generate.noSigningCa.text')}
            </Alert>
          )}
          <TextInput
            label={t('certificates.field.name')}
            placeholder={t('certificates.generate.namePlaceholder')}
            required
            disabled={busy}
            value={name}
            error={errors.get('name')}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <Select
            label={t('certificates.generate.issuingCa')}
            required
            searchable
            allowDeselect={false}
            disabled={busy || signingCAs.length === 0}
            data={signingCAs.map((ca) => ({ value: ca.id, label: ca.name }))}
            value={caId || null}
            error={errors.get('caId')}
            onChange={(val) => setCaId(val ?? '')}
          />
          <TextInput
            label={t('certificates.field.commonName')}
            placeholder={commonNameExample}
            required
            disabled={busy}
            value={commonName}
            error={errors.get('commonName')}
            onChange={(e) => setCommonName(e.currentTarget.value)}
          />
          <Textarea
            label={t('certificates.generate.sans')}
            description={t('certificates.generate.sansDescription')}
            placeholder={sansExample}
            autosize
            minRows={2}
            maxRows={5}
            disabled={busy}
            value={sansInput}
            error={errors.get('sans')}
            onChange={(e) => setSansInput(e.currentTarget.value)}
          />
          <Select
            label={t('certificates.generate.usage')}
            disabled={busy}
            allowDeselect={false}
            data={usageOptions}
            value={usage}
            error={errors.get('usage')}
            onChange={(val) => { if (val) setUsage(val as 'server' | 'client' | 'both'); }}
          />
          <Select
            label={t('certificates.field.keyAlgorithm')}
            disabled={busy}
            allowDeselect={false}
            data={algorithmOptions}
            value={keyAlgorithm}
            error={errors.get('keyAlgorithm')}
            onChange={(val) => { if (val) setKeyAlgorithm(val as PkiKeyAlgorithm); }}
          />
          <NumberInput
            label={t('certificates.field.validDays')}
            required
            disabled={busy}
            allowDecimal={false}
            min={1}
            max={3650}
            value={validDays}
            error={errors.get('validDays')}
            onChange={setValidDays}
          />
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy} disabled={signingCAs.length === 0}>{t('certificates.generate.submit')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

interface ImportCertModalProps {
  api: ApiClient;
  // ca adds an external CA from its certificate alone, which Andaru trusts but signs nothing with.
  ca?: boolean;
  onClose(): void;
  onCreated(created: SavedObject<PKICertificate> | SavedObject<PKICA>): void;
  onSessionLost(): void;
}

function ImportCertModal({ api, ca = false, onClose, onCreated, onSessionLost }: ImportCertModalProps) {
  const descriptionId = useId();
  const [name, setName] = useState('');
  const [certPem, setCertPem] = useState('');
  const [chainPem, setChainPem] = useState('');
  const [privateKeyPem, setPrivateKeyPem] = useState('');
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;
    const nextErrors = new Map<string, string>();
    if (!name.trim()) nextErrors.set('name', t('certificates.error.name'));
    if (!certPem.trim()) nextErrors.set('certPem', t('certificates.error.certPem'));
    if (!ca && !privateKeyPem.trim()) nextErrors.set('privateKeyPem', t('certificates.error.privateKeyPem'));
    if (nextErrors.size > 0) {
      setErrors(nextErrors);
      return;
    }

    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const created = ca
        ? await api.importPkiCA({ name: name.trim(), certPem: certPem.trim() })
        : await api.importPkiCertificate({
          name: name.trim(),
          certPem: certPem.trim(),
          ...(chainPem.trim() ? { chainPem: chainPem.trim() } : {}),
          privateKeyPem: privateKeyPem.trim(),
        });
      setPrivateKeyPem('');
      onCreated(created);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      const fields = fieldErrors(error, pkiFieldPattern);
      setErrors(fields);
      setFailure(error instanceof ApiError && error.code === 'CA_KEY_UNAVAILABLE'
        ? error.message
        : saveFailure(error, fields, ca ? t('certificates.what.ca') : t('certificates.what.certificate')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={ca ? t('certificates.trustCa.title') : t('certificates.import.title')}
      size="lg"
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form onSubmit={submit} noValidate aria-describedby={ca ? descriptionId : undefined}>
        <Stack>
          {failure && <Alert color="red" role="alert" title={ca ? t('certificates.trustCa.failed') : t('certificates.import.failed')}>{failure}</Alert>}
          {ca && <Text id={descriptionId} size="sm" c="dimmed">{t('certificates.trustCa.description')}</Text>}
          <TextInput
            data-autofocus
            label={t('certificates.field.name')}
            placeholder={ca ? t('certificates.trustCa.namePlaceholder') : t('certificates.import.namePlaceholder')}
            required
            disabled={busy}
            value={name}
            error={errors.get('name')}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <Textarea
            label={ca ? t('certificates.trustCa.certPem') : t('certificates.import.certPem')}
            placeholder={certificatePemMarker}
            required
            autosize
            minRows={4}
            maxRows={8}
            ff="monospace"
            disabled={busy}
            value={certPem}
            error={errors.get('certPem')}
            onChange={(e) => setCertPem(e.currentTarget.value)}
          />
          {!ca && (
            <>
              <Textarea
                label={t('certificates.import.chainPem')}
                placeholder={certificatePemMarker}
                autosize
                minRows={3}
                maxRows={6}
                ff="monospace"
                disabled={busy}
                value={chainPem}
                error={errors.get('chainPem')}
                onChange={(e) => setChainPem(e.currentTarget.value)}
              />
              <Textarea
                label={t('certificates.import.privateKeyPem')}
                description={t('certificates.import.privateKeyDescription')}
                placeholder={privateKeyPemMarker}
                required
                autosize
                minRows={4}
                maxRows={8}
                ff="monospace"
                disabled={busy}
                value={privateKeyPem}
                error={errors.get('privateKeyPem')}
                onChange={(e) => setPrivateKeyPem(e.currentTarget.value)}
              />
            </>
          )}
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{ca ? t('certificates.trustCa.submit') : t('certificates.import.submit')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

const tlsCryptKindLabel = {
  static: 'certificates.tlsCrypt.kind.static',
  'v2-server': 'certificates.tlsCrypt.kind.v2Server',
  'v2-client': 'certificates.tlsCrypt.kind.v2Client',
} as const;

interface GenerateTlsCryptModalProps {
  api: ApiClient;
  /** Stores a pasted key another server issued instead of generating one. */
  importing: boolean;
  onClose(): void;
  onCreated(created: SavedObject<TlsCryptKey>): void;
  onSessionLost(): void;
}

function GenerateTlsCryptModal({ api, importing, onClose, onCreated, onSessionLost }: GenerateTlsCryptModalProps) {
  const [name, setName] = useState('');
  // The pasted key lives only here: it goes in the import request and nowhere else.
  const [key, setKey] = useState('');
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;
    const missing = new Map<string, string>();
    if (!name.trim()) missing.set('name', t('certificates.error.name'));
    if (importing && !key.trim()) missing.set('key', t('certificates.tlsCrypt.error.key'));
    if (missing.size > 0) {
      setErrors(missing);
      return;
    }
    submitting.current = true;
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const created = importing
        ? await api.importPkiTlsCryptKey({ name: name.trim(), key })
        : await api.generatePkiTlsCryptKey({ name: name.trim() });
      onCreated(created);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      const fields = fieldErrors(error, pkiFieldPattern);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('certificates.what.tlsCrypt')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={t(importing ? 'certificates.tlsCrypt.importTitle' : 'certificates.tlsCrypt.title')}
      size={importing ? 'lg' : undefined}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert" title={t(importing ? 'certificates.tlsCrypt.importFailed' : 'certificates.tlsCrypt.failed')}>{failure}</Alert>}
          <TextInput
            data-autofocus
            label={t('certificates.field.name')}
            placeholder={t('certificates.tlsCrypt.namePlaceholder')}
            required
            disabled={busy}
            value={name}
            error={errors.get('name')}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          {importing && (
            <Textarea
              label={t('certificates.tlsCrypt.field.key')}
              description={t('certificates.tlsCrypt.field.keyDescription')}
              required
              disabled={busy}
              autosize
              minRows={6}
              maxRows={12}
              spellCheck={false}
              autoComplete="off"
              styles={{ input: { fontFamily: 'monospace' } }}
              value={key}
              error={errors.get('key')}
              onChange={(e) => setKey(e.currentTarget.value)}
            />
          )}
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{t(importing ? 'certificates.tlsCrypt.importSubmit' : 'certificates.tlsCrypt.submit')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
