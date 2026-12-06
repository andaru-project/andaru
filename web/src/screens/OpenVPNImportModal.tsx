import { Accordion, Alert, Button, FileInput, Group, Modal, PasswordInput, Select, Stack, Table, Text, Textarea, TextInput } from '@mantine/core';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, fieldErrors, saveFailure } from '../api';
import { t } from '../i18n';
import type { OpenVPNImportPreview, OpenVPNInstance, SavedObject, Zone } from '../types';
import { formatTimestamp, useTimeZone } from '../timezone';

// The engine refuses a request over 1 MiB; a profile is a few kilobytes.
const maxProfileBytes = 1 << 20;
const importFields = /\/(name|zone|serverName|username|password)(?:Ref)?(?:\/|$)/;

// readText is a file's text; FileReader, which every browser and the tests' DOM have.
function readText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(reader.error ?? new Error('read'));
    reader.readAsText(file);
  });
}

interface OpenVPNImportModalProps {
  api: ApiClient;
  zones: Zone[];
  onClose(): void;
  onImported(saved: SavedObject<OpenVPNInstance>): void;
  onSessionLost(): void;
}

// OpenVPNImportModal makes a client instance from a profile another server exported: the profile is read and shown
// for review first, and the user names the instance and its zone before anything is saved.
export function OpenVPNImportModal({ api, zones, onClose, onImported, onSessionLost }: OpenVPNImportModalProps) {
  const timeZone = useTimeZone();
  const [file, setFile] = useState<File | null>(null);
  const [pasted, setPasted] = useState('');
  const [profile, setProfile] = useState('');
  const [preview, setPreview] = useState<OpenVPNImportPreview | null>(null);
  const [name, setName] = useState('');
  const [zone, setZone] = useState('');
  const [serverName, setServerName] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [errors, setErrors] = useState<Map<string, string>>(new Map());
  // edited clears a field's refusal once the user changes it.
  const edited = (field: string) => setErrors((m) => {
    if (!m.has(field)) return m;
    const next = new Map(m);
    next.delete(field);
    return next;
  });
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  // nameEdited is whether the user typed the name: until then, each file picked names the instance.
  const nameEdited = useRef(false);
  const nameRef = useRef<HTMLInputElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  // The review's first field is focused when it appears.
  useEffect(() => { if (preview) nameRef.current?.focus(); }, [preview]);
  // A refused field is focused, once per refusal.
  useEffect(() => {
    if (errorFocusTick === 0) return;
    // PasswordInput marks its input data-invalid alone.
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled), input[data-invalid="true"]:not(:disabled)');
    invalid?.scrollIntoView?.({ block: 'nearest' });
    invalid?.focus?.();
  }, [errorFocusTick]);

  async function review(event: FormEvent) {
    event.preventDefault();
    if (submitting.current) return;
    setError('');
    if (file && file.size > maxProfileBytes) {
      setError(t('openvpn.import.tooLarge'));
      return;
    }
    submitting.current = true;
    setBusy(true);
    try {
      let text = pasted;
      if (file) {
        try {
          text = await readText(file);
        } catch {
          setError(t('openvpn.import.unreadable'));
          return;
        }
      }
      if (!text.trim()) {
        setError(t('openvpn.import.profileRequired'));
        return;
      }
      const result = await api.previewOpenvpnProfile(text);
      setProfile(text);
      setPreview(result);
      // A server name the user typed stays unless the profile pins one.
      if (result.serverName) setServerName(result.serverName);
      if (!nameEdited.current && file) setName(file.name.replace(/\.(ovpn|conf)$/i, ''));
      setErrors(new Map());
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onSessionLost();
      // The profile's refusals alone, without the request's general one.
      else setError(saveFailure(err, fieldErrors(err, () => ''), t('openvpn.instance')));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  async function save(event: FormEvent) {
    event.preventDefault();
    if (submitting.current || !preview) return;
    const next = new Map<string, string>();
    if (!name.trim()) next.set('name', t('openvpn.error.name'));
    if (!zone) next.set('zone', t('openvpn.import.error.zone'));
    if (!serverName.trim()) next.set('serverName', t('openvpn.error.serverName'));
    if (preview.credentials && !username.trim()) next.set('username', t('openvpn.import.error.username'));
    if (preview.credentials && password === '') next.set('password', t('openvpn.error.password'));
    setErrors(next);
    setError('');
    if (next.size > 0) {
      setErrorFocusTick((n) => n + 1);
      return;
    }
    // The CAs the import adds come first in its change; a refusal of one is not about the instance's fields.
    const newCAs = preview.cas.filter((c) => !c.storedName).length;
    const field = (path: string) => {
      const op = /^\/operations\/(\d+)\//.exec(path);
      return op && Number(op[1]) < newCAs ? '' : importFields.exec(path)?.[1] ?? '';
    };
    submitting.current = true;
    setBusy(true);
    try {
      const saved = await api.importOpenvpnProfile({
        profile,
        name: name.trim(),
        zone,
        serverName: serverName.trim(),
        ...(preview.credentials ? { username: username.trim(), password } : {}),
      });
      onImported(saved);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onSessionLost();
        return;
      }
      const fields = fieldErrors(err, field);
      setErrors(fields);
      setError(saveFailure(err, fields, t('openvpn.instance')));
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  const ca = preview?.cas[0];
  const certificate = preview?.certificate;
  const tlsCrypt = { '': 'openvpn.import.review.tlsCryptNone', static: 'certificates.tlsCrypt.kind.static', 'v2-client': 'certificates.tlsCrypt.kind.v2Client' } as const;
  return (
    <Modal
      opened
      onClose={() => { if (!busy) onClose(); }}
      title={t('openvpn.import.title')}
      size="lg"
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      {!preview ? (
        <form onSubmit={(e) => void review(e)} noValidate>
          <Stack>
            <Text size="sm">{t('openvpn.import.intro')}</Text>
            {error && <Alert color="red" role="alert" title={t('openvpn.import.refused')}>{error}</Alert>}
            <FileInput
              data-autofocus
              label={t('openvpn.import.file')}
              placeholder={t('openvpn.import.filePlaceholder')}
              accept=".ovpn,.conf,text/plain"
              clearable
              clearButtonProps={{ 'aria-label': t('openvpn.import.fileClear') }}
              disabled={busy}
              value={file}
              onChange={(f) => { setFile(f); setError(''); }}
            />
            {!file && (
              <Textarea
                label={t('openvpn.import.paste')}
                ff="monospace"
                spellCheck={false}
                autoComplete="off"
                autosize
                minRows={4}
                maxRows={12}
                disabled={busy}
                value={pasted}
                onChange={(e) => { setPasted(e.currentTarget.value); setError(''); }}
              />
            )}
            <Group justify="flex-end">
              <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
              <Button type="submit" loading={busy}>{t('openvpn.import.review')}</Button>
            </Group>
          </Stack>
        </form>
      ) : (
        <form ref={formRef} onSubmit={(e) => void save(e)} noValidate>
          <Stack>
            {error && <Alert color="red" role="alert" title={t('openvpn.import.failed')}>{error}</Alert>}
            <Table className="facts" withRowBorders={false} verticalSpacing={2} horizontalSpacing={0} aria-label={t('openvpn.import.review.label')}>
              <Table.Tbody>
                <Table.Tr>
                  <Table.Th scope="row">{t('openvpn.import.review.server')}</Table.Th>
                  <Table.Td><Text ff="monospace" size="sm" style={{ overflowWrap: 'anywhere' }}>{t('openvpn.import.review.remote', { host: preview.remoteHost, port: preview.port, protocol: preview.protocol.toUpperCase() })}</Text></Table.Td>
                </Table.Tr>
                <Table.Tr>
                  <Table.Th scope="row">{t('openvpn.import.review.ca')}</Table.Th>
                  <Table.Td>
                    <Text size="sm" style={{ overflowWrap: 'anywhere' }}>{ca?.subject ?? ''}</Text>
                    {ca?.storedName && <Text size="xs" c="dimmed">{t('openvpn.import.review.caStored', { name: ca.storedName })}</Text>}
                  </Table.Td>
                </Table.Tr>
                <Table.Tr>
                  <Table.Th scope="row">{t('openvpn.import.review.signIn')}</Table.Th>
                  <Table.Td>
                    <Text size="sm" style={{ overflowWrap: 'anywhere' }}>
                      {certificate
                        ? t(preview.credentials ? 'openvpn.import.review.certificateAndPassword' : 'openvpn.import.review.certificate', { subject: certificate.subject })
                        : t('openvpn.import.review.password')}
                    </Text>
                  </Table.Td>
                </Table.Tr>
                <Table.Tr>
                  <Table.Th scope="row">{t('openvpn.import.review.tlsCrypt')}</Table.Th>
                  <Table.Td><Text size="sm">{t(tlsCrypt[preview.tlsCryptKey] ?? 'certificates.tlsCrypt.kind.unknown')}</Text></Table.Td>
                </Table.Tr>
              </Table.Tbody>
            </Table>
            <Accordion variant="contained">
              <Accordion.Item value="details">
                <Accordion.Control>{t('openvpn.import.review.details')}</Accordion.Control>
                <Accordion.Panel>
                  <Stack gap="xs">
                    {preview.cas.map((c, i) => (
                      <Text key={c.subject + c.notAfter} size="xs" style={{ overflowWrap: 'anywhere' }}>
                        {t(i === 0 ? 'openvpn.import.review.caDetail' : 'openvpn.import.review.parentDetail', { subject: c.subject, expires: formatTimestamp(c.notAfter, timeZone) })}
                      </Text>
                    ))}
                    {certificate && (
                      <Text size="xs" style={{ overflowWrap: 'anywhere' }}>
                        {t('openvpn.import.review.certificateDetail', { subject: certificate.subject, algorithm: certificate.keyAlgorithm, expires: formatTimestamp(certificate.notAfter, timeZone) })}
                      </Text>
                    )}
                  </Stack>
                </Accordion.Panel>
              </Accordion.Item>
            </Accordion>
            <TextInput
              ref={nameRef}
              label={t('common.name')}
              required
              disabled={busy}
              value={name}
              error={errors.get('name')}
              onChange={(e) => { nameEdited.current = true; setName(e.currentTarget.value); edited('name'); }}
            />
            <Select
              label={t('openvpn.field.zone')}
              required
              allowDeselect={false}
              disabled={busy}
              data={zones.map((z) => ({ value: z.id, label: z.name }))}
              value={zone || null}
              error={errors.get('zone')}
              onChange={(v) => { setZone(v ?? ''); edited('zone'); }}
            />
            <TextInput
              label={t('openvpn.field.serverName')}
              description={t(preview.serverName ? 'openvpn.import.serverNameFromProfile' : 'openvpn.field.serverNameDescription')}
              required
              disabled={busy}
              value={serverName}
              error={errors.get('serverName')}
              onChange={(e) => { setServerName(e.currentTarget.value); edited('serverName'); }}
            />
            {preview.credentials && (
              <Group grow align="flex-start">
                <TextInput label={t('openvpn.field.username')} required disabled={busy} value={username} error={errors.get('username')} onChange={(e) => { setUsername(e.currentTarget.value); edited('username'); }} />
                <PasswordInput label={t('common.password')} autoComplete="off" required disabled={busy} value={password} error={errors.get('password')} onChange={(e) => { setPassword(e.currentTarget.value); edited('password'); }} />
              </Group>
            )}
            <Group justify="flex-end">
              <Button variant="default" disabled={busy} onClick={() => { setPreview(null); setError(''); setErrors(new Map()); setUsername(''); setPassword(''); }}>{t('openvpn.import.back')}</Button>
              <Button type="submit" loading={busy}>{t('openvpn.import.submit')}</Button>
            </Group>
          </Stack>
        </form>
      )}
    </Modal>
  );
}
