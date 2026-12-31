import { AccordionChevron, Alert, Button, Code, Collapse, Group, Input, Loader, Modal, Paper, PasswordInput, Stack, Switch, Text, TextInput, Title, UnstyledButton } from '@mantine/core';
import { useEffect, useId, useRef, useState, type FormEvent, type RefObject } from 'react';
import { safeExternalHttpUrl } from '../addons';
import { ApiError, reportError, type ApiClient, type ManagementDhcp, withoutAnswer } from '../api';
import { t } from '../i18n';
import { newPasswordRefusal } from '../password';
import { useProviderAccount } from '../providerAccount';
import { LocalAccountNeeded } from './LocalAccountNeeded';

const mono = { input: 'mono-input' };

// FactoryResetStarted is what the sign-in page says after a reset: where the box comes back, and whether it is certain
// that it was reset, which a lost connection leaves open.
export interface FactoryResetStarted {
  url: string;
  certain: boolean;
}

interface FactoryResetPanelProps {
  api: ApiClient;
  // onStarted runs once the box restarts, or when the connection went before the answer: the session ends with it.
  onStarted(reset: FactoryResetStarted): void;
  onSessionLost(): void;
}

// FactoryResetPanel erases the box from the web UI. The new password for admin is asked here, twice, as the console
// asks it: the box comes back with that account only. The management LAN comes back with the DHCP server chosen here,
// the one the engine offers unless changed: the LAN's current range, or one derived from its address (#541).
export function FactoryResetPanel({ api, onStarted, onSessionLost }: FactoryResetPanelProps) {
  const providerAccount = useProviderAccount();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  // error is the engine's refusal; fieldError the form's own, on the field it is about.
  const [error, setError] = useState('');
  const [fieldError, setFieldError] = useState<{ field: 'current' | 'new' | 'confirm' | 'dhcp'; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  // undefined until the engine's offer arrives; null when no management LAN is kept, and only the console can reset.
  const [dhcp, setDhcp] = useState<ManagementDhcp | null | undefined>(undefined);
  const [url, setUrl] = useState('');
  const [lan, setLan] = useState<string>();
  const [droppedArguments, setDroppedArguments] = useState<string[]>([]);
  const [argumentsOpen, setArgumentsOpen] = useState(false);
  const argumentsId = useId();
  const currentRef = useRef<HTMLInputElement>(null);
  const dhcpRef = useRef<HTMLInputElement>(null);
  const newRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLInputElement>(null);
  const errorRef = useRef<HTMLDivElement>(null);
  const runningRef = useRef<HTMLParagraphElement>(null);
  const rangeErrorId = useId();
  const lostId = useId();

  // A request disables every control, so the focus goes to what it says meanwhile, and at its end to the field the engine
  // refused, or to the refusal.
  const refusedRef = useRef<RefObject<HTMLElement | null>>(errorRef);
  useEffect(() => {
    (busy ? runningRef : refusedRef.current).current?.focus();
  }, [busy]);

  // Only the newest offer is taken: one asked for before a close may answer after the next open.
  const offerRequest = useRef(0);
  const [offerFailed, setOfferFailed] = useState(false);
  const loading = dhcp === undefined && !offerFailed;
  // The form that replaces the loader takes the focus, on what it says or else on its first field, without scrolling, so
  // a small screen still shows the warning above it. When the offer was faster, the dialog's focus trap does the same, by data-autofocus.
  useEffect(() => {
    if (!loading) (errorRef.current ?? currentRef.current)?.focus({ preventScroll: true });
  }, [loading]);

  // refusal is what the engine says of an offer that is out of date: the next one replaces it, and the passwords stay. It
  // is said again when that one arrives only at another try.
  const outdated = useRef('');
  async function loadOffer(refusal = '') {
    outdated.current = refusal;
    const request = ++offerRequest.current;
    setDhcp(undefined);
    setUrl('');
    setDroppedArguments([]);
    setArgumentsOpen(false);
    setOfferFailed(false);
    setError(refusal);
    try {
      const offer = await api.factoryResetOffer();
      if (request !== offerRequest.current) return;
      setDhcp(offer.dhcp ?? null);
      setUrl(offer.url ?? '');
      setLan(offer.lan);
      setDroppedArguments(Array.isArray(offer.droppedKernelArguments) ? offer.droppedKernelArguments : []);
    } catch (requestError) {
      if (request !== offerRequest.current) return;
      setOfferFailed(true);
      reportError(requestError, onSessionLost, setError);
    }
  }

  function changeDhcp(change: Partial<ManagementDhcp>) {
    setDhcp((current) => current && { ...current, ...change });
    if (fieldError?.field === 'dhcp') setFieldError(null);
  }

  // clearFieldError drops the form's refusal once the field it is about changes.
  function clearFieldError(field: 'current' | 'new' | 'confirm') {
    if (fieldError?.field === field) setFieldError(null);
  }

  function close() {
    if (busy) return;
    offerRequest.current++;
    setOpen(false);
    setPassword('');
    setNewPassword('');
    setConfirmation('');
    setError('');
    setFieldError(null);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !dhcp) return;
    setError('');
    const range = dhcp.enabled ? { enabled: true, first: dhcp.first?.trim() ?? '', last: dhcp.last?.trim() ?? '' } : { enabled: false };
    const refused = !password ? { field: 'current' as const, message: t('backups.sync.passwordRequired') }
      : newPasswordRefusal(newPassword, confirmation)
      ?? (range.enabled && (!range.first || !range.last) ? { field: 'dhcp' as const, message: t('backups.factoryReset.dhcp.required') } : null);
    setFieldError(refused);
    if (refused) {
      ({ current: currentRef, new: newRef, confirm: confirmRef, dhcp: dhcpRef })[refused.field].current?.focus();
      return;
    }
    setBusy(true);
    try {
      // The offer's address is all there is to go by when the answer's body did not arrive.
      const started = await api.factoryReset(password, newPassword, range, lan);
      onStarted({ url: started ? started.url ?? '' : url, certain: true });
    } catch (requestError) {
      if (withoutAnswer(requestError)) {
        onStarted({ url, certain: false });
        return;
      }
      // A wrong password is asked again; a refused new password is changed; anything else leaves the form as it is.
      const code = requestError instanceof ApiError ? requestError.code : '';
      if (code === 'PASSWORD_INCORRECT') setPassword('');
      if (code === 'FACTORY_RESET_OUTDATED') {
        setBusy(false);
        void loadOffer((requestError as ApiError).message);
        return;
      }
      // A range the kept LAN does not take is said beside it.
      const said = requestError instanceof ApiError ? requestError.details.filter((detail) => detail.path?.startsWith('/dhcp/')).map((detail) => detail.message) : [];
      if (said.length) setFieldError({ field: 'dhcp', message: [...new Set(said)].join(' ') });
      else reportError(requestError, onSessionLost, setError);
      refusedRef.current = code === 'PASSWORD_INCORRECT' ? currentRef : code === 'PASSWORD_POLICY' ? newRef : said.length ? dhcpRef : errorRef;
      setBusy(false);
    }
  }

  const address = safeExternalHttpUrl(url);
  return (
    <Paper withBorder p="lg">
      <Stack gap="xs">
        <Title order={3} size="h4">{t('backups.factoryReset.title')}</Title>
        <Text size="sm" c="dimmed">{t('backups.factoryReset.intro')}</Text>
        {providerAccount ? <LocalAccountNeeded /> : (
          <Group>
            <Button color="red" variant="light" onClick={() => { setOpen(true); void loadOffer(); }}>{t('backups.factoryReset.open')}</Button>
          </Group>
        )}
      </Stack>
      <Modal
        opened={open}
        onClose={close}
        title={t('backups.factoryReset.title')}
        centered
        closeOnEscape={!busy}
        closeOnClickOutside={!busy}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
      >
        {loading ? (
          <Stack>
            <Loader size="sm" aria-label={t('backups.factoryReset.loading')} />
            <Group justify="flex-end">
              {/* eslint-disable-next-line jsx-a11y/no-autofocus -- the dialog goes on to another step, and the button that had the focus is gone */}
              <Button variant="default" onClick={close} autoFocus data-autofocus>{t('common.cancel')}</Button>
            </Group>
          </Stack>
        ) : dhcp === null ? (
          // A key of its own: React would else keep the loader's button for this one, and not focus it.
          <Stack key="console">
            <Alert color="yellow" role="alert" title={t('backups.factoryReset.console.title')}>
              <Stack gap="xs">
                {t('backups.factoryReset.console.text')}
                <Code block>{t('backups.factoryReset.console.command')}</Code>
              </Stack>
            </Alert>
            <Group justify="flex-end">
              {/* eslint-disable-next-line jsx-a11y/no-autofocus -- the dialog goes on to another step, and the button that had the focus is gone */}
              <Button variant="default" onClick={close} autoFocus data-autofocus>{t('common.close')}</Button>
            </Group>
          </Stack>
        ) : <form onSubmit={(event) => void submit(event)} noValidate aria-describedby={lostId}>
          <Stack>
            <Alert id={lostId} color="red" role="note" title={t('backups.factoryReset.lost.title')}>
              <Stack gap="xs">
                <Text size="sm">{t('backups.factoryReset.lost.text')}</Text>
                <Text size="sm">{address && t('backups.factoryReset.lost.address', { address: new URL(address).origin })} {t('backups.factoryReset.lost.access')}</Text>
              </Stack>
            </Alert>
            <Text size="sm">{t('backups.factoryReset.after')}</Text>
            {error && (
              <Alert ref={errorRef} tabIndex={-1} color="red" role="alert">
                <Stack gap="xs" align="flex-start">
                  {error}
                  {offerFailed && <Button size="xs" variant="default" onClick={() => void loadOffer(outdated.current)}>{t('backups.factoryReset.dhcp.retry')}</Button>}
                </Stack>
              </Alert>
            )}
            <PasswordInput ref={currentRef} data-autofocus autoComplete="current-password" label={t('users.password.current')} maxLength={512} required disabled={busy}
              error={fieldError?.field === 'current' ? fieldError.message : undefined}
              value={password} onChange={(event) => { setPassword(event.currentTarget.value); clearFieldError('current'); }} />
            <PasswordInput ref={newRef} autoComplete="new-password" label={t('backups.factoryReset.newPassword')} description={t('users.password.rules')} maxLength={512} required disabled={busy}
              error={fieldError?.field === 'new' ? fieldError.message : undefined}
              value={newPassword} onChange={(event) => { setNewPassword(event.currentTarget.value); clearFieldError('new'); }} />
            <PasswordInput ref={confirmRef} autoComplete="new-password" label={t('backups.factoryReset.confirmPassword')} maxLength={512} required disabled={busy}
              error={fieldError?.field === 'confirm' ? fieldError.message : undefined}
              value={confirmation} onChange={(event) => { setConfirmation(event.currentTarget.value); clearFieldError('confirm'); }} />
            {dhcp && (
              <Stack gap="xs">
                <Switch label={t('backups.factoryReset.dhcp.label')} description={t('backups.factoryReset.dhcp.description')} disabled={busy}
                  checked={dhcp.enabled} onChange={(event) => changeDhcp({ enabled: event.currentTarget.checked })} />
                {dhcp.enabled && (
                  <Stack gap={4}>
                    <Group grow align="flex-start">
                      <TextInput ref={dhcpRef} label={t('backups.factoryReset.dhcp.first')} required disabled={busy} classNames={mono}
                        error={fieldError?.field === 'dhcp'} aria-errormessage={fieldError?.field === 'dhcp' ? rangeErrorId : undefined}
                        value={dhcp.first ?? ''} onChange={(event) => changeDhcp({ first: event.currentTarget.value })} />
                      <TextInput label={t('backups.factoryReset.dhcp.last')} required disabled={busy} classNames={mono}
                        error={fieldError?.field === 'dhcp'} aria-errormessage={fieldError?.field === 'dhcp' ? rangeErrorId : undefined}
                        value={dhcp.last ?? ''} onChange={(event) => changeDhcp({ last: event.currentTarget.value })} />
                    </Group>
                    {fieldError?.field === 'dhcp' && <Input.Error id={rangeErrorId}>{fieldError.message}</Input.Error>}
                  </Stack>
                )}
              </Stack>
            )}
            {droppedArguments.length > 0 && (
              <div>
                <UnstyledButton className="section-toggle" aria-expanded={argumentsOpen} aria-controls={argumentsId} onClick={() => setArgumentsOpen((o) => !o)}>
                  <AccordionChevron aria-hidden />
                  <Text size="sm" span>{t('backups.factoryReset.arguments.title')}</Text>
                </UnstyledButton>
                <Collapse expanded={argumentsOpen} id={argumentsId}>
                  <Stack gap="xs" pt="xs">
                    <Text size="sm" c="dimmed">{t('backups.factoryReset.arguments.text')}</Text>
                    <Code block style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{droppedArguments.join('\n')}</Code>
                  </Stack>
                </Collapse>
              </div>
            )}
            {busy && <Text ref={runningRef} tabIndex={-1} size="sm">{t('backups.factoryReset.running')}</Text>}
            <Group justify="flex-end">
              <Button variant="default" disabled={busy} onClick={close}>{t('common.cancel')}</Button>
              <Button color="red" loading={busy} disabled={dhcp === undefined} type="submit">{t('backups.factoryReset.submit')}</Button>
            </Group>
          </Stack>
        </form>}
      </Modal>
    </Paper>
  );
}
