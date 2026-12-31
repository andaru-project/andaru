import {
  AccordionChevron, Alert, Button, Fieldset, Group, Loader, Modal, Paper, PasswordInput, Select, Stack, Text, Textarea, TextInput, Title, UnstyledButton,
} from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { checkOidc, newOidcRole, oidcDraftOf, oidcErrors, oidcPayload, oidcUrls, storedClientSecret, type OidcDraft } from '../oidcEdit';
import type { OidcSettings, Role, SavedObject, Session } from '../types';
import { useResource } from '../useResource';
import { ReloadButton } from './ReloadButton';
import { SaveAlert } from './SaveAlert';
import { UrlRow } from './UrlRow';

const mono = { input: 'mono-input' };

interface SingleSignOnPanelProps {
  api: ApiClient;
  session: Session;
  onSaved(): void;
  onSessionLost(): void;
}

// SingleSignOnPanel is the settings of the OpenID Connect provider people sign in through, and the addresses to
// register there, shown before it is set up too: registering comes first.
export function SingleSignOnPanel({ api, session, onSaved, onSessionLost }: SingleSignOnPanelProps) {
  const load = useCallback(async () => {
    const [snapshot, oidc, roles] = await Promise.all([api.config(), api.oidc(), api.savedRoles()]);
    return { oidc, roles: (roles.items ?? []).map((item) => item.value), ...oidcUrls(snapshot.value) };
  }, [api]);
  const resource = useResource(load, onSessionLost);
  if (!resource.data) {
    return resource.error
      ? <Alert color="red" role="alert" title={t('oidc.loadFailed')}><Stack gap="xs" align="flex-start">{resource.error}<ReloadButton resource={resource} /></Stack></Alert>
      : <Loader aria-label={t('oidc.loading')} />;
  }
  const { oidc, roles, redirectUris, logoutUrl } = resource.data;
  return (
    <Stack className="details">
      <OidcForm api={api} initial={oidc} roles={roles} canEdit={session.capabilities.includes('configuration.write') && session.capabilities.includes('users.manage')} onSaved={onSaved} onSessionLost={onSessionLost} />
      <Paper component="section" withBorder p="md" aria-labelledby="oidc-register">
        <Stack gap="xs">
          <Title order={3} size="h5" id="oidc-register">{t('oidc.register.title')}</Title>
          <Text size="sm" c="dimmed">{t('oidc.register.help')}</Text>
          {redirectUris.map((uri) => <UrlRow key={uri} url={uri} />)}
          {logoutUrl && (
            <>
              <Title order={4} size="h6" mt="xs">{t('oidc.register.logout')}</Title>
              <Text size="sm" c="dimmed">{t('oidc.register.logoutHelp')}</Text>
              <UrlRow url={logoutUrl} />
            </>
          )}
        </Stack>
      </Paper>
    </Stack>
  );
}

interface OidcFormProps {
  api: ApiClient;
  initial: SavedObject<OidcSettings> | null;
  roles: Role[];
  canEdit: boolean;
  onSaved(): void;
  onSessionLost(): void;
}

function OidcForm({ api, initial, roles, canEdit, onSaved, onSessionLost }: OidcFormProps) {
  const [saved, setSaved] = useState(initial);
  const [draft, setDraft] = useState<OidcDraft>(() => oidcDraftOf(initial?.value));
  const [settingUp, setSettingUp] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  // Refused fields take the focus, once the request's end has enabled them.
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  useEffect(() => {
    if (errorFocusTick > 0) formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [errorFocusTick]);

  const stored = storedClientSecret(saved?.value);

  function adopt(value: SavedObject<OidcSettings> | null) {
    setSaved(value);
    setDraft(oidcDraftOf(value?.value));
    setSettingUp(false);
  }

  function patch(change: Partial<OidcDraft>) {
    setDraft((current) => ({ ...current, ...change }));
    setNotice('');
  }

  function patchRole(key: number, change: { group?: string; role?: string }) {
    patch({ roles: draft.roles.map((row) => (row.key === key ? { ...row, ...change } : row)) });
  }

  function refuse(fields: Map<string, string>, message: string) {
    setErrors(fields);
    setFailure(message);
    if (['scopes', 'groupsClaim', 'caCertificate'].some((field) => fields.has(field))) setAdvancedOpen(true);
    if (fields.size > 0) setErrorFocusTick((n) => n + 1);
  }

  // run makes one request of the form's, and says what it did or why it was refused.
  async function run(request: () => Promise<void>, done = '') {
    if (busy) return;
    setBusy(true);
    refuse(new Map(), '');
    setNotice('');
    try {
      await request();
      setNotice(done);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      const fields = oidcErrors(error);
      refuse(fields, error instanceof ApiError && [404, 412].includes(error.status) ? t('oidc.changed', { button: t(saved ? 'common.reset' : 'common.cancel') }) : saveFailure(error, fields, t('users.singleSignOn')));
      // A 503 can follow settings that were saved, whose removed roles some accounts kept: show what is saved now.
      if (error instanceof ApiError && error.status === 503) {
        const now = await api.oidc().catch(() => saved);
        if (now?.version !== saved?.version) {
          adopt(now);
          onSaved();
        }
      }
    } finally {
      setBusy(false);
      setRemoving(false);
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const found = checkOidc(draft, saved?.value);
    if (found.size > 0) return refuse(found, '');
    void run(async () => {
      adopt(await api.saveOidc(oidcPayload(draft, saved?.value), saved?.version ?? '0'));
      onSaved();
    }, t('oidc.saved'));
  }

  const remove = () => run(async () => {
    await api.deleteOidc(saved?.version ?? '0');
    adopt(null);
    onSaved();
  }, t('oidc.removed'));

  // What is saved now, whoever saved it.
  const reset = () => run(async () => adopt(await api.oidc()));

  if (!saved && !settingUp) {
    return (
      <>
        {failure && <SaveAlert>{failure}</SaveAlert>}
        {notice && <Alert role="status">{notice}</Alert>}
        <Paper component="section" withBorder p="md" aria-labelledby="oidc-off">
          <Stack gap="sm" align="flex-start">
            <Title order={3} size="h5" id="oidc-off">{t('oidc.off.title')}</Title>
            <Text size="sm" c="dimmed">{canEdit ? t('oidc.off.text') : t('oidc.readOnly')}</Text>
            {canEdit && <Button onClick={() => { setSettingUp(true); setNotice(''); }}>{t('oidc.off.setUp')}</Button>}
          </Stack>
        </Paper>
      </>
    );
  }

  const roleOptions = roles.map((role) => ({ value: role.id, label: role.name || role.id }));
  for (const { role } of draft.roles) {
    if (role && !roleOptions.some((option) => option.value === role)) roleOptions.push({ value: role, label: t('users.missingRole', { id: role }) });
  }
  return (
    <form ref={formRef} onSubmit={submit} noValidate>
      <Stack>
        {!canEdit && <Text size="sm" c="dimmed">{t('oidc.readOnly')}</Text>}
        {failure && <SaveAlert>{failure}</SaveAlert>}
        <Fieldset variant="unstyled" m={0} disabled={!canEdit || busy}>
          <Stack>
            <Paper component="section" withBorder p="md" aria-labelledby="oidc-provider">
              <Stack gap="sm">
                <Title order={3} size="h5" id="oidc-provider">{t('oidc.provider.title')}</Title>
                {/* eslint-disable-next-line jsx-a11y/no-autofocus -- the form opens by a press on the button it replaces */}
                <TextInput label={t('oidc.issuer')} description={t('oidc.issuer.help')} classNames={mono} autoFocus={settingUp} autoComplete="off" spellCheck={false} maxLength={512} required
                  value={draft.issuer} error={errors.get('issuer')} onChange={(event) => patch({ issuer: event.currentTarget.value })} />
                <TextInput label={t('oidc.clientId')} classNames={mono} autoComplete="off" spellCheck={false} maxLength={255} required
                  value={draft.clientId} error={errors.get('clientId')} onChange={(event) => patch({ clientId: event.currentTarget.value })} />
                {stored === 'unresolved' && !draft.clientSecret && (
                  <Alert color="orange" role="status" title={t('oidc.clientSecret.unresolvedTitle')}>{t('oidc.clientSecret.unresolved')}</Alert>
                )}
                <PasswordInput label={t('oidc.clientSecret')} autoComplete="new-password" required={stored !== 'set'}
                  description={stored === 'set' ? t(canEdit ? 'oidc.clientSecret.keep' : 'oidc.clientSecret.stored') : undefined}
                  value={draft.clientSecret} error={errors.get('clientSecret')} onChange={(event) => patch({ clientSecret: event.currentTarget.value })} />
              </Stack>
            </Paper>

            <Paper component="section" withBorder p="md" aria-labelledby="oidc-roles">
              <Stack gap="sm">
                <Title order={3} size="h5" id="oidc-roles">{t('oidc.roles.title')}</Title>
                <Text size="sm" c="dimmed">{t('oidc.roles.help')}</Text>
                {errors.get('roles') && <Text size="xs" className="error-text" role="alert">{errors.get('roles')}</Text>}
                {draft.roles.map((row, i) => (
                  <Group key={row.key} className="field-row" align="flex-start" wrap="nowrap">
                    <TextInput label={t('oidc.roles.group')} aria-label={t('oidc.roles.groupN', { n: i + 1 })} autoComplete="off" spellCheck={false} maxLength={1024}
                      value={row.group} error={errors.get(`roles/${i}/group`)} onChange={(event) => patchRole(row.key, { group: event.currentTarget.value })} />
                    <Select label={t('oidc.roles.role')} aria-label={t('oidc.roles.roleN', { n: i + 1 })} data={roleOptions} allowDeselect={false}
                      value={row.role || null} error={errors.get(`roles/${i}/role`)} onChange={(value) => patchRole(row.key, { role: value ?? '' })}
                      // The button sits beside the input box itself, so a label or an error does not misalign it.
                      inputContainer={(input) => (
                        <Group gap="xs" wrap="nowrap" align="center">
                          <div className="grow" style={{ minWidth: 0 }}>{input}</div>
                          {canEdit && (
                            <Button size="compact-xs" variant="subtle" color="red" className="no-shrink" aria-label={t('oidc.roles.removeN', { n: i + 1 })}
                              onClick={() => {
                                patch({ roles: draft.roles.filter((other) => other.key !== row.key) });
                                // Row errors go by position, so they no longer fit the rows once one is removed.
                                setErrors((current) => new Map([...current].filter(([field]) => !field.startsWith('roles/'))));
                              }}>
                              {t('common.remove')}
                            </Button>
                          )}
                        </Group>
                      )} />
                  </Group>
                ))}
                {canEdit && <Group><Button size="xs" variant="default" onClick={() => patch({ roles: [...draft.roles, newOidcRole()] })}>{t('oidc.roles.add')}</Button></Group>}
                {draft.roles.some((row) => row.role === 'administrator') && (
                  <Alert color="yellow" role="status" title={t('oidc.roles.administratorTitle')}>{t('oidc.roles.administrator')}</Alert>
                )}
              </Stack>
            </Paper>
          </Stack>
        </Fieldset>

        <Paper component="section" withBorder p="md" aria-labelledby="oidc-advanced">
          <Title order={3} size="h5" id="oidc-advanced">
            <UnstyledButton className="section-toggle" aria-expanded={advancedOpen} aria-controls="oidc-advanced-body" onClick={() => setAdvancedOpen((open) => !open)}>
              <AccordionChevron aria-hidden />
              <span>{t('oidc.advanced')}</span>
            </UnstyledButton>
          </Title>
          {/* Not Collapse: a refused field in here takes the focus, which needs it shown at once. */}
          <div id="oidc-advanced-body" hidden={!advancedOpen}>
            <Fieldset variant="unstyled" m={0} disabled={!canEdit || busy}>
              <Stack gap="sm" pt="sm">
                <TextInput label={t('oidc.scopes')} description={t('oidc.scopes.help')} classNames={mono} autoComplete="off" spellCheck={false}
                  value={draft.scopes} error={errors.get('scopes')} onChange={(event) => patch({ scopes: event.currentTarget.value })} />
                <TextInput label={t('oidc.groupsClaim')} description={t('oidc.groupsClaim.help')} classNames={mono} autoComplete="off" spellCheck={false} maxLength={128}
                  value={draft.groupsClaim} error={errors.get('groupsClaim')} onChange={(event) => patch({ groupsClaim: event.currentTarget.value })} />
                <Textarea label={t('oidc.caCertificate')} description={t('oidc.caCertificate.help')} classNames={mono} autosize minRows={3} maxRows={12} spellCheck={false}
                  value={draft.caCertificate} error={errors.get('caCertificate')} onChange={(event) => patch({ caCertificate: event.currentTarget.value })} />
              </Stack>
            </Fieldset>
          </div>
        </Paper>

        {canEdit && (
          <Group justify="flex-end" gap="xs">
            {saved && <Button color="red" variant="subtle" disabled={busy} onClick={() => setRemoving(true)}>{t('oidc.remove')}</Button>}
            <Button variant="default" disabled={busy} onClick={() => void reset()}>{saved ? t('common.reset') : t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{t('common.save')}</Button>
          </Group>
        )}
        {notice && <Alert role="status">{notice}</Alert>}
      </Stack>
      <Modal opened={removing} onClose={() => { if (!busy) setRemoving(false); }} title={t('oidc.remove.title')} centered closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
        <Stack>
          <Text size="sm">{t('oidc.remove.text')}</Text>
          <Group justify="flex-end">
            <Button variant="default" disabled={busy} onClick={() => setRemoving(false)}>{t('common.cancel')}</Button>
            <Button color="red" loading={busy} onClick={() => void remove()}>{t('oidc.remove.title')}</Button>
          </Group>
        </Stack>
      </Modal>
    </form>
  );
}
