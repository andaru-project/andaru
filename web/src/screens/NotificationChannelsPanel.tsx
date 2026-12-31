import {
  Alert,
  Badge,
  Button,
  Checkbox,
  Drawer,
  Fieldset,
  Group,
  Modal,
  PasswordInput,
  ScrollArea,
  Select,
  Stack,
  Switch,
  Table,
  TagsInput,
  Text,
  TextInput,
  VisuallyHidden,
} from '@mantine/core';
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, apiErrorMessage, saveFailure } from '../api';
import { t } from '../i18n';
import {
  buildChannelWrite,
  channelDraftOf,
  channelFieldErrors,
  channelKindDisplay,
  channelSecretsOf,
  existingChannelSecretsOf,
  isKnownChannelKind,
  knownNotificationSources,
  sharedSecretHolders,
  validateChannelDraft,
  type NotificationChannelDraft,
} from '../notificationChannels';
import { severityColor, severityLabel } from '../notifications';
import type {
  EmailChannelSecurity,
  NotificationChannel,
  NotificationChannelKind,
  NotificationChannelWrite,
  NotificationSeverity,
  SavedObject,
  SecretView,
  Snapshot,
} from '../types';
import { useResource } from '../useResource';
import { Loaded } from './Loaded';
import { LanguageSelect } from './LanguageSelect';
import { SaveAlert } from './SaveAlert';

interface NotificationChannelsPanelProps {
  api: ApiClient;
  canManage: boolean;
  onSaved?(): void;
  onSessionLost(): void;
}

interface EditorState {
  saved?: SavedObject<NotificationChannel>;
  existingNames: string[];
  existingSecrets: string[];
  sharedHoldersBySecret: Map<string, string[]>;
}

const kindOptions: Array<{ value: NotificationChannelKind; label: string }> = [
  { value: 'webhook', label: t('notifications.channels.kind.webhook') },
  { value: 'ntfy', label: t('notifications.channels.kind.ntfy') },
  { value: 'pushover', label: t('notifications.channels.kind.pushover') },
  { value: 'telegram', label: t('notifications.channels.kind.telegram') },
  { value: 'email', label: t('notifications.channels.kind.email') },
];

const emailSecurityOptions: Array<{ value: EmailChannelSecurity; label: string }> = [
  { value: 'tls', label: t('notifications.channels.security.tls') },
  { value: 'starttls', label: t('notifications.channels.security.starttls') },
];

const kindSpecificErrorFields = [
  'kind',
  'webhookUrl',
  'webhookAuth',
  'ntfyServer',
  'ntfyTopic',
  'ntfyToken',
  'pushoverToken',
  'pushoverUser',
  'telegramToken',
  'telegramChatId',
  'emailHost',
  'emailPort',
  'emailSecurity',
  'emailUsername',
  'emailPassword',
  'emailFrom',
  'emailTo',
  'language',
] as const;

const severityOptions: Array<{ value: NotificationSeverity; label: string }> = [
  { value: 'info', label: t('notifications.channels.severity.info') },
  { value: 'warning', label: t('notifications.channels.severity.warning') },
  { value: 'critical', label: t('notifications.channels.severity.critical') },
];

function severitySummary(minSeverity: NotificationSeverity | undefined): { severity: NotificationSeverity; label: string } {
  const sev = minSeverity ?? 'info';
  if (sev === 'critical') return { severity: sev, label: t('notifications.channels.summary.critical') };
  return { severity: sev, label: t('notifications.channels.summary.atLeast', { severity: severityLabel(sev) }) };
}

function channelTargetSummary(ch: NotificationChannel): string | undefined {
  if (ch.kind === 'ntfy' && ch.ntfy) return `${ch.ntfy.server.replace(/\/+$/, '')}/${ch.ntfy.topic}`;
  if (ch.kind === 'telegram' && ch.telegram) return ch.telegram.chatId;
  if (ch.kind === 'email' && ch.email) {
    const host = ch.email.host.includes(':') && !ch.email.host.startsWith('[') ? `[${ch.email.host}]` : ch.email.host;
    return `${host}:${ch.email.port}`;
  }
  return undefined;
}

interface SecretFieldProps {
  label: string;
  unresolvedTitle: string;
  unresolvedBody: string;
  existing?: SecretView;
  sharedHolders: string[];
  freshDescription: string;
  optionalPrefix?: string;
  unresolvedHint: string;
  freshPlaceholder: string;
  keepPlaceholder: string;
  toggleLabel: string;
  required?: boolean;
  value: string;
  error?: string;
  onChange(value: string): void;
  removeLabel?: string;
  removed?: boolean;
  onRemoveChange?(checked: boolean): void;
}

function SecretField({
  label,
  unresolvedTitle,
  unresolvedBody,
  existing,
  sharedHolders,
  freshDescription,
  optionalPrefix,
  unresolvedHint,
  freshPlaceholder,
  keepPlaceholder,
  toggleLabel,
  required,
  value,
  error,
  onChange,
  removeLabel,
  removed,
  onRemoveChange,
}: SecretFieldProps) {
  let description = freshDescription;
  if (existing) {
    const shared = sharedHolders.length > 0;
    const details = [
      existing.secret,
      ...(existing.unresolved && optionalPrefix ? [t('notifications.channels.secret.unresolved')] : []),
      ...(shared ? [t('notifications.channels.secret.sharedWith', { holders: sharedHolders.join(', ') })] : []),
    ].join(', ');
    const prefix = optionalPrefix ?? (existing.unresolved ? t('notifications.channels.secret.unresolvedPrefix') : t('notifications.channels.secret.stored'));
    const action = shared
      ? t('notifications.channels.secret.sharedAction')
      : existing.unresolved
        ? unresolvedHint
        : t('notifications.channels.secret.keepAction');
    description = t('notifications.channels.secret.description', { prefix, details, action });
  }

  return (
    <>
      {existing?.unresolved && !removed && (
        <Alert color="orange" role="status" title={unresolvedTitle}>
          {unresolvedBody}
        </Alert>
      )}
      <PasswordInput
        label={label}
        description={description}
        placeholder={existing && !existing.unresolved ? keepPlaceholder : freshPlaceholder}
        autoComplete="new-password"
        visibilityToggleFocusable
        visibilityToggleButtonProps={{ 'aria-label': toggleLabel }}
        aria-invalid={Boolean(error) || undefined}
        required={required}
        disabled={removed}
        value={value}
        error={error}
        onChange={(event) => onChange(event.currentTarget.value)}
      />
      {existing && removeLabel && onRemoveChange && (
        <Checkbox
          label={removeLabel}
          checked={Boolean(removed)}
          onChange={(event) => onRemoveChange(event.currentTarget.checked)}
        />
      )}
    </>
  );
}

function NotificationChannelEditor({
  saved,
  existingNames,
  existingSecrets,
  sharedHoldersBySecret,
  onSave,
  onClose,
  onRefresh,
  onSessionLost,
}: {
  saved?: SavedObject<NotificationChannel>;
  existingNames: string[];
  existingSecrets: string[];
  sharedHoldersBySecret: Map<string, string[]>;
  onSave(value: NotificationChannelWrite, saved?: SavedObject<NotificationChannel>): Promise<void>;
  onClose(): void;
  onRefresh(): void;
  onSessionLost(): void;
}) {
  const [draft, setDraft] = useState<NotificationChannelDraft>(() => channelDraftOf(saved?.value));
  const [errors, setErrors] = useState<Map<string, string>>(new Map());
  const [failure, setFailure] = useState('');
  const [failureFromFields, setFailureFromFields] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  const [failureFocusTick, setFailureFocusTick] = useState(0);
  const submittingRef = useRef(false);
  const openRef = useRef(true);
  const formRef = useRef<HTMLFormElement>(null);
  const failureRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    openRef.current = true;
    return () => { openRef.current = false; };
  }, []);

  useEffect(() => {
    if (failureFocusTick === 0) return;
    failureRef.current?.scrollIntoView?.({ block: 'nearest' });
    failureRef.current?.focus?.();
  }, [failureFocusTick]);

  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)');
    if (invalid) {
      invalid.scrollIntoView?.({ block: 'nearest' });
      invalid.focus?.();
    } else {
      failureRef.current?.scrollIntoView?.({ block: 'nearest' });
      failureRef.current?.focus?.();
    }
  }, [errorFocusTick]);

  const sameKind = saved?.value.kind === draft.kind;
  const unknownKind = !isKnownChannelKind(draft.kind);
  const existingWebhookUrl = sameKind ? saved?.value.webhook?.url : undefined;
  const existingWebhookAuth = sameKind ? saved?.value.webhook?.authorization : undefined;
  const existingNtfyToken = sameKind ? saved?.value.ntfy?.token : undefined;
  const existingPushoverToken = sameKind ? saved?.value.pushover?.token : undefined;
  const existingPushoverUser = sameKind ? saved?.value.pushover?.user : undefined;
  const existingTelegramToken = sameKind ? saved?.value.telegram?.token : undefined;
  const existingEmailPassword = sameKind ? saved?.value.email?.password : undefined;

  const sharedFor = (view?: SecretView) => (view?.secret ? (sharedHoldersBySecret.get(view.secret) ?? []) : []);
  const selectKindOptions = unknownKind
    ? [...kindOptions, { value: draft.kind, label: draft.kind }]
    : kindOptions;

  function patch(update: Partial<NotificationChannelDraft>) {
    setDraft((cur) => ({ ...cur, ...update }));
  }

  function clearFieldError(field: string) {
    setErrors((cur) => {
      if (!cur.has(field)) return cur;
      const next = new Map(cur);
      next.delete(field);
      return next;
    });
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submittingRef.current) return;
    setFailure('');
    setFailureFromFields(false);
    const localErrors = validateChannelDraft(draft, saved?.value, existingNames);
    if (localErrors.size > 0) {
      setErrors(localErrors);
      setErrorFocusTick((tick) => tick + 1);
      return;
    }

    submittingRef.current = true;
    setBusy(true);
    setErrors(new Map());
    const payload = buildChannelWrite(draft, saved?.value, existingSecrets);
    try {
      await onSave(payload, saved);
      if (openRef.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      onRefresh();
      if (!openRef.current) return;
      const fields = channelFieldErrors(error);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('notifications.channels.noun')));
      const fieldOnlyFailure = fields.size > 0 && !fields.has('');
      setFailureFromFields(fieldOnlyFailure);
      if (fieldOnlyFailure) {
        setErrorFocusTick((tick) => tick + 1);
      } else {
        setFailureFocusTick((tick) => tick + 1);
      }
    } finally {
      submittingRef.current = false;
      if (openRef.current) setBusy(false);
    }
  }

  return (
    <Drawer
      opened
      onClose={() => { if (!submittingRef.current) onClose(); }}
      closeOnClickOutside={!busy}
      closeOnEscape={!busy}
      position="right"
      size="md"
      title={saved ? t('notifications.channels.editTitle', { name: saved.value.name }) : t('notifications.channels.addTitle')}
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}
    >
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && (
            <SaveAlert ref={failureRef} tabIndex={-1} title={t('notifications.channels.notSaved')}>
              {failure}
            </SaveAlert>
          )}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput
                data-autofocus
                label={t('notifications.channels.name')}
                placeholder={t('notifications.channels.namePlaceholder')}
                maxLength={128}
                required
                value={draft.name}
                error={errors.get('name')}
                onChange={(event) => {
                  patch({ name: event.currentTarget.value });
                  clearFieldError('name');
                }}
              />
              <TextInput
                label={t('notifications.channels.note')}
                placeholder={t('notifications.channels.notePlaceholder')}
                maxLength={4096}
                value={draft.description}
                error={errors.get('description')}
                onChange={(event) => {
                  patch({ description: event.currentTarget.value });
                  clearFieldError('description');
                }}
              />
              <Switch
                label={t('notifications.channels.enabled')}
                description={t('notifications.channels.enabledDescription')}
                checked={draft.enabled}
                onChange={(event) => patch({ enabled: event.currentTarget.checked })}
              />
              <Select
                label={t('notifications.channels.kind')}
                description={unknownKind ? t('notifications.channels.kindUnknown') : undefined}
                allowDeselect={false}
                disabled={unknownKind}
                data={selectKindOptions}
                value={draft.kind}
                error={errors.get('kind')}
                onChange={(value) => {
                  if (value && value !== draft.kind && isKnownChannelKind(value)) {
                    patch({ kind: value });
                    const hadKindError = kindSpecificErrorFields.some((field) => errors.has(field));
                    const next = hadKindError ? new Map(errors) : errors;
                    if (hadKindError) {
                      for (const field of kindSpecificErrorFields) next.delete(field);
                      setErrors(next);
                    }
                    if ((hadKindError || failureFromFields) && next.size === 0) {
                      setFailure('');
                      setFailureFromFields(false);
                    }
                  }
                }}
              />
              <Select
                label={t('notifications.channels.minSeverity')}
                description={t('notifications.channels.minSeverityDescription')}
                allowDeselect={false}
                data={severityOptions}
                value={draft.minSeverity}
                error={errors.get('minSeverity')}
                onChange={(value) => {
                  if (value === 'info' || value === 'warning' || value === 'critical') patch({ minSeverity: value });
                  clearFieldError('minSeverity');
                }}
              />
              {draft.kind !== 'webhook' && !unknownKind && (
                <LanguageSelect
                  value={draft.language}
                  description={t('notifications.channels.languageDescription')}
                  error={errors.get('language')}
                  onChange={(language) => {
                    patch({ language });
                    clearFieldError('language');
                  }}
                />
              )}
              <TagsInput
                label={t('notifications.channels.sources')}
                description={t('notifications.channels.sourcesDescription')}
                placeholder={t('notifications.channels.allSources')}
                data={knownNotificationSources}
                value={draft.sources}
                error={errors.get('sources')}
                clearable
                onChange={(value) => {
                  patch({ sources: value });
                  clearFieldError('sources');
                }}
              />
              {draft.kind === 'webhook' && (
                <>
                  <SecretField
                    label={t('notifications.channels.webhookUrl.label')}
                    unresolvedTitle={t('notifications.channels.webhookUrl.unresolvedTitle')}
                    unresolvedBody={t('notifications.channels.webhookUrl.unresolvedBody', { secret: existingWebhookUrl?.secret ?? '' })}
                    existing={existingWebhookUrl}
                    sharedHolders={sharedFor(existingWebhookUrl)}
                    freshDescription={t('notifications.channels.webhookUrl.freshDescription')}
                    unresolvedHint={t('notifications.channels.webhookUrl.unresolvedHint')}
                    freshPlaceholder={t('notifications.channels.webhookUrl.freshPlaceholder')}
                    keepPlaceholder={t('notifications.channels.webhookUrl.keepPlaceholder')}
                    toggleLabel={t('notifications.channels.webhookUrl.toggleLabel')}
                    required={!existingWebhookUrl}
                    value={draft.webhookUrl}
                    error={errors.get('webhookUrl')}
                    onChange={(value) => {
                      patch({ webhookUrl: value });
                      clearFieldError('webhookUrl');
                    }}
                  />
                  <SecretField
                    label={t('notifications.channels.webhookAuth.label')}
                    unresolvedTitle={t('notifications.channels.webhookAuth.unresolvedTitle')}
                    unresolvedBody={t('notifications.channels.webhookAuth.unresolvedBody', { secret: existingWebhookAuth?.secret ?? '' })}
                    existing={existingWebhookAuth}
                    sharedHolders={sharedFor(existingWebhookAuth)}
                    freshDescription={t('notifications.channels.webhookAuth.freshDescription')}
                    optionalPrefix={t('notifications.channels.webhookAuth.optionalPrefix')}
                    unresolvedHint={t('notifications.channels.webhookAuth.unresolvedHint')}
                    freshPlaceholder={t('notifications.channels.webhookAuth.freshPlaceholder')}
                    keepPlaceholder={t('notifications.channels.webhookAuth.keepPlaceholder')}
                    toggleLabel={t('notifications.channels.webhookAuth.toggleLabel')}
                    value={draft.webhookAuth}
                    error={errors.get('webhookAuth')}
                    onChange={(value) => {
                      patch({ webhookAuth: value });
                      clearFieldError('webhookAuth');
                    }}
                    removeLabel={t('notifications.channels.webhookAuth.removeLabel')}
                    removed={draft.removeWebhookAuth}
                    onRemoveChange={(checked) => {
                      patch({ removeWebhookAuth: checked, ...(checked ? { webhookAuth: '' } : {}) });
                      clearFieldError('webhookAuth');
                    }}
                  />
                </>
              )}
              {draft.kind === 'ntfy' && (
                <>
                  <TextInput
                    label={t('notifications.channels.ntfyServer.label')}
                    description={t('notifications.channels.ntfyServer.description')}
                    placeholder={t('notifications.channels.ntfyServer.placeholder')}
                    required
                    value={draft.ntfyServer}
                    error={errors.get('ntfyServer')}
                    onChange={(event) => {
                      patch({ ntfyServer: event.currentTarget.value });
                      clearFieldError('ntfyServer');
                    }}
                  />
                  <TextInput
                    label={t('notifications.channels.ntfyTopic.label')}
                    description={t('notifications.channels.ntfyTopic.description')}
                    placeholder={t('notifications.channels.ntfyTopic.placeholder')}
                    maxLength={64}
                    required
                    value={draft.ntfyTopic}
                    error={errors.get('ntfyTopic')}
                    onChange={(event) => {
                      patch({ ntfyTopic: event.currentTarget.value });
                      clearFieldError('ntfyTopic');
                    }}
                  />
                  <SecretField
                    label={t('notifications.channels.ntfyToken.label')}
                    unresolvedTitle={t('notifications.channels.ntfyToken.unresolvedTitle')}
                    unresolvedBody={t('notifications.channels.ntfyToken.unresolvedBody', { secret: existingNtfyToken?.secret ?? '' })}
                    existing={existingNtfyToken}
                    sharedHolders={sharedFor(existingNtfyToken)}
                    freshDescription={t('notifications.channels.ntfyToken.freshDescription')}
                    optionalPrefix={t('notifications.channels.ntfyToken.optionalPrefix')}
                    unresolvedHint={t('notifications.channels.ntfyToken.unresolvedHint')}
                    freshPlaceholder={t('notifications.channels.ntfyToken.freshPlaceholder')}
                    keepPlaceholder={t('notifications.channels.ntfyToken.keepPlaceholder')}
                    toggleLabel={t('notifications.channels.ntfyToken.toggleLabel')}
                    value={draft.ntfyToken}
                    error={errors.get('ntfyToken')}
                    onChange={(value) => {
                      patch({ ntfyToken: value });
                      clearFieldError('ntfyToken');
                    }}
                    removeLabel={t('notifications.channels.ntfyToken.removeLabel')}
                    removed={draft.removeNtfyToken}
                    onRemoveChange={(checked) => {
                      patch({ removeNtfyToken: checked, ...(checked ? { ntfyToken: '' } : {}) });
                      clearFieldError('ntfyToken');
                    }}
                  />
                </>
              )}
              {draft.kind === 'pushover' && (
                <>
                  <SecretField
                    label={t('notifications.channels.pushoverToken.label')}
                    unresolvedTitle={t('notifications.channels.pushoverToken.unresolvedTitle')}
                    unresolvedBody={t('notifications.channels.pushoverToken.unresolvedBody', { secret: existingPushoverToken?.secret ?? '' })}
                    existing={existingPushoverToken}
                    sharedHolders={sharedFor(existingPushoverToken)}
                    freshDescription={t('notifications.channels.pushoverToken.freshDescription')}
                    unresolvedHint={t('notifications.channels.pushoverToken.unresolvedHint')}
                    freshPlaceholder={t('notifications.channels.pushoverToken.freshPlaceholder')}
                    keepPlaceholder={t('notifications.channels.pushoverToken.keepPlaceholder')}
                    toggleLabel={t('notifications.channels.pushoverToken.toggleLabel')}
                    required={!existingPushoverToken}
                    value={draft.pushoverToken}
                    error={errors.get('pushoverToken')}
                    onChange={(value) => {
                      patch({ pushoverToken: value });
                      clearFieldError('pushoverToken');
                    }}
                  />
                  <SecretField
                    label={t('notifications.channels.pushoverUser.label')}
                    unresolvedTitle={t('notifications.channels.pushoverUser.unresolvedTitle')}
                    unresolvedBody={t('notifications.channels.pushoverUser.unresolvedBody', { secret: existingPushoverUser?.secret ?? '' })}
                    existing={existingPushoverUser}
                    sharedHolders={sharedFor(existingPushoverUser)}
                    freshDescription={t('notifications.channels.pushoverUser.freshDescription')}
                    unresolvedHint={t('notifications.channels.pushoverUser.unresolvedHint')}
                    freshPlaceholder={t('notifications.channels.pushoverUser.freshPlaceholder')}
                    keepPlaceholder={t('notifications.channels.pushoverUser.keepPlaceholder')}
                    toggleLabel={t('notifications.channels.pushoverUser.toggleLabel')}
                    required={!existingPushoverUser}
                    value={draft.pushoverUser}
                    error={errors.get('pushoverUser')}
                    onChange={(value) => {
                      patch({ pushoverUser: value });
                      clearFieldError('pushoverUser');
                    }}
                  />
                </>
              )}
              {draft.kind === 'telegram' && (
                <>
                  <SecretField
                    label={t('notifications.channels.telegramToken.label')}
                    unresolvedTitle={t('notifications.channels.telegramToken.unresolvedTitle')}
                    unresolvedBody={t('notifications.channels.telegramToken.unresolvedBody', { secret: existingTelegramToken?.secret ?? '' })}
                    existing={existingTelegramToken}
                    sharedHolders={sharedFor(existingTelegramToken)}
                    freshDescription={t('notifications.channels.telegramToken.freshDescription')}
                    unresolvedHint={t('notifications.channels.telegramToken.unresolvedHint')}
                    freshPlaceholder={t('notifications.channels.telegramToken.freshPlaceholder')}
                    keepPlaceholder={t('notifications.channels.telegramToken.keepPlaceholder')}
                    toggleLabel={t('notifications.channels.telegramToken.toggleLabel')}
                    required={!existingTelegramToken}
                    value={draft.telegramToken}
                    error={errors.get('telegramToken')}
                    onChange={(value) => {
                      patch({ telegramToken: value });
                      clearFieldError('telegramToken');
                    }}
                  />
                  <TextInput
                    label={t('notifications.channels.telegramChatId.label')}
                    description={t('notifications.channels.telegramChatId.description')}
                    placeholder="-1001234567890"
                    maxLength={64}
                    required
                    value={draft.telegramChatId}
                    error={errors.get('telegramChatId')}
                    onChange={(event) => {
                      patch({ telegramChatId: event.currentTarget.value });
                      clearFieldError('telegramChatId');
                    }}
                  />
                </>
              )}
              {draft.kind === 'email' && (
                <>
                  <TextInput
                    label={t('notifications.channels.emailHost.label')}
                    description={t('notifications.channels.emailHost.description')}
                    placeholder={t('notifications.channels.emailHost.placeholder')}
                    maxLength={253}
                    required
                    value={draft.emailHost}
                    error={errors.get('emailHost')}
                    onChange={(event) => {
                      patch({ emailHost: event.currentTarget.value });
                      clearFieldError('emailHost');
                    }}
                  />
                  <Select
                    label={t('notifications.channels.emailSecurity.label')}
                    description={t('notifications.channels.emailSecurity.description')}
                    allowDeselect={false}
                    data={emailSecurityOptions}
                    value={draft.emailSecurity}
                    error={errors.get('emailSecurity')}
                    onChange={(value) => {
                      if (value === 'tls' || value === 'starttls') {
                        const port = draft.emailPort.trim();
                        const nextPort = value === 'tls' && port === '587'
                          ? '465'
                          : value === 'starttls' && port === '465'
                            ? '587'
                            : draft.emailPort;
                        patch({ emailSecurity: value, emailPort: nextPort });
                        clearFieldError('emailSecurity');
                        if (nextPort !== draft.emailPort) clearFieldError('emailPort');
                      }
                    }}
                  />
                  <TextInput
                    label={t('notifications.channels.emailPort.label')}
                    description={t('notifications.channels.emailPort.description')}
                    placeholder={draft.emailSecurity === 'tls' ? '465' : '587'}
                    inputMode="numeric"
                    required
                    value={draft.emailPort}
                    error={errors.get('emailPort')}
                    onChange={(event) => {
                      patch({ emailPort: event.currentTarget.value });
                      clearFieldError('emailPort');
                    }}
                  />
                  <TextInput
                    label={t('notifications.channels.emailFrom.label')}
                    description={t('notifications.channels.emailFrom.description')}
                    placeholder={t('notifications.channels.emailFrom.placeholder')}
                    maxLength={512}
                    required
                    value={draft.emailFrom}
                    error={errors.get('emailFrom')}
                    onChange={(event) => {
                      patch({ emailFrom: event.currentTarget.value });
                      clearFieldError('emailFrom');
                    }}
                  />
                  <TagsInput
                    label={t('notifications.channels.emailTo.label')}
                    description={t('notifications.channels.emailTo.description')}
                    placeholder={t('notifications.channels.emailTo.placeholder')}
                    splitChars={[]}
                    required
                    clearable
                    value={draft.emailTo}
                    error={errors.get('emailTo')}
                    onChange={(value) => {
                      patch({ emailTo: value });
                      clearFieldError('emailTo');
                    }}
                  />
                  <TextInput
                    label={t('notifications.channels.emailUsername.label')}
                    description={t('notifications.channels.emailUsername.description')}
                    placeholder={t('notifications.channels.emailUsername.placeholder')}
                    autoComplete="off"
                    maxLength={256}
                    value={draft.emailUsername}
                    error={errors.get('emailUsername')}
                    onChange={(event) => {
                      patch({ emailUsername: event.currentTarget.value });
                      clearFieldError('emailUsername');
                      clearFieldError('emailPassword');
                    }}
                  />
                  <SecretField
                    label={t('notifications.channels.emailPassword.label')}
                    unresolvedTitle={t('notifications.channels.emailPassword.unresolvedTitle')}
                    unresolvedBody={t('notifications.channels.emailPassword.unresolvedBody', { secret: existingEmailPassword?.secret ?? '' })}
                    existing={existingEmailPassword}
                    sharedHolders={sharedFor(existingEmailPassword)}
                    freshDescription={t('notifications.channels.emailPassword.freshDescription')}
                    optionalPrefix={t('notifications.channels.emailPassword.optionalPrefix')}
                    unresolvedHint={t('notifications.channels.emailPassword.unresolvedHint')}
                    freshPlaceholder={t('notifications.channels.emailPassword.freshPlaceholder')}
                    keepPlaceholder={t('notifications.channels.emailPassword.keepPlaceholder')}
                    toggleLabel={t('notifications.channels.emailPassword.toggleLabel')}
                    value={draft.emailPassword}
                    error={errors.get('emailPassword')}
                    onChange={(value) => {
                      patch({ emailPassword: value });
                      clearFieldError('emailPassword');
                      clearFieldError('emailUsername');
                    }}
                    removeLabel={t('notifications.channels.emailPassword.removeLabel')}
                    removed={draft.removeEmailPassword}
                    onRemoveChange={(checked) => {
                      patch({ removeEmailPassword: checked, ...(checked ? { emailPassword: '' } : {}) });
                      clearFieldError('emailPassword');
                      clearFieldError('emailUsername');
                    }}
                  />
                </>
              )}
              {unknownKind && (
                <Alert color="gray" role="status" title={t('notifications.channels.readOnly.title')}>
                  {t('notifications.channels.readOnly.text', { kind: draft.kind })}
                </Alert>
              )}
              <Text size="xs" c="dimmed">
                {t('notifications.channels.saveNote')}
              </Text>
            </Stack>
          </Fieldset>
          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={() => { if (!submittingRef.current) onClose(); }}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{saved ? t('notifications.channels.save') : t('notifications.channels.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

export function NotificationChannelsPanel({ api, canManage, onSaved, onSessionLost }: NotificationChannelsPanelProps) {
  const load = useCallback(() => api.notificationChannels(), [api]);
  const resource = useResource(load, onSessionLost);

  const [busy, setBusy] = useState<{ kind: 'open' | 'test'; id: string } | null>(null);
  const [testNotice, setTestNotice] = useState('');
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [deleting, setDeleting] = useState<SavedObject<NotificationChannel> | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);
  const [actionError, setActionError] = useState('');
  const busyRef = useRef(false);
  const deletingRef = useRef(false);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  function readOptionalSnapshot(): Promise<Snapshot | undefined> {
    return api.config().catch((error: unknown) => {
      if (error instanceof ApiError && error.status === 401) throw error;
      // Non-fatal: still avoid colliding with loaded channel secret names.
      return undefined;
    });
  }

  async function openCreate() {
    if (!canManage || busyRef.current || deletingRef.current) return;
    busyRef.current = true;
    setBusy({ kind: 'open', id: 'new' });
    setActionError('');
    setTestNotice('');
    try {
      const [list, snapshot] = await Promise.all([api.notificationChannels(), readOptionalSnapshot()]);
      const channels = list.items.map((item) => item.value);
      if (!mountedRef.current) return;
      setEditor({
        existingNames: channels.map((c) => c.name),
        existingSecrets: existingChannelSecretsOf(channels, snapshot),
        sharedHoldersBySecret: new Map(),
      });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (!mountedRef.current) return;
      setActionError(apiErrorMessage(error));
    } finally {
      busyRef.current = false;
      if (mountedRef.current) setBusy(null);
    }
  }

  async function openEdit(id: string) {
    if (!canManage || busyRef.current || deletingRef.current) return;
    busyRef.current = true;
    setBusy({ kind: 'open', id });
    setActionError('');
    setTestNotice('');
    try {
      const [current, list, snapshot] = await Promise.all([
        api.notificationChannel(id),
        api.notificationChannels(),
        readOptionalSnapshot(),
      ]);
      const channels = list.items.map((item) => item.value);
      if (!mountedRef.current) return;
      const sharedHoldersBySecret = new Map<string, string[]>();
      for (const { view } of channelSecretsOf(current.value)) {
        if (view.secret) {
          sharedHoldersBySecret.set(view.secret, sharedSecretHolders(view.secret, current.value.id, channels));
        }
      }
      setEditor({
        saved: current,
        existingNames: channels.map((c) => c.name),
        existingSecrets: existingChannelSecretsOf(channels, snapshot),
        sharedHoldersBySecret,
      });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (!mountedRef.current) return;
      if (error instanceof ApiError && error.status === 404) {
        void resource.reload();
        setActionError(t('notifications.channels.gone'));
      } else {
        setActionError(apiErrorMessage(error));
      }
    } finally {
      busyRef.current = false;
      if (mountedRef.current) setBusy(null);
    }
  }

  async function sendTest(channel: NotificationChannel) {
    if (!canManage || busyRef.current || deletingRef.current) return;
    busyRef.current = true;
    setBusy({ kind: 'test', id: channel.id });
    setActionError('');
    setTestNotice('');
    try {
      const result = await api.testNotificationChannel(channel.id);
      if (!mountedRef.current) return;
      setTestNotice(t('notifications.channels.testQueued', { name: channel.name, job: result.job }));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (!mountedRef.current) return;
      if (error instanceof ApiError && error.status === 404) {
        void resource.reload();
        setActionError(t('notifications.channels.gone'));
      } else {
        if (error instanceof ApiError && error.status === 409) {
          void resource.reload();
        }
        setActionError(apiErrorMessage(error));
      }
    } finally {
      busyRef.current = false;
      if (mountedRef.current) setBusy(null);
    }
  }

  async function saveChannel(value: NotificationChannelWrite, saved?: SavedObject<NotificationChannel>) {
    await api.saveNotificationChannel(value, saved);
    onSaved?.();
    if (mountedRef.current) await resource.reload();
  }

  async function confirmDelete() {
    if (!deleting || deletingRef.current || busyRef.current) return;
    deletingRef.current = true;
    setDeletingBusy(true);
    setActionError('');
    try {
      await api.deleteNotificationChannel(deleting.value.id, deleting.version);
      onSaved?.();
      if (mountedRef.current) await resource.reload();
      if (mountedRef.current) setDeleting(null);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        onSessionLost();
        return;
      }
      if (error instanceof ApiError && (error.status === 404 || error.status === 412)) {
        if (mountedRef.current) await resource.reload();
        if (!mountedRef.current) return;
        setDeleting(null);
        setActionError(
          error.status === 412
            ? t('notifications.channels.changedElsewhere')
            : t('notifications.channels.alreadyDeleted'),
        );
        return;
      }
      if (!mountedRef.current) return;
      setDeleting(null);
      setActionError(apiErrorMessage(error));
    } finally {
      deletingRef.current = false;
      if (mountedRef.current) setDeletingBusy(false);
    }
  }

  async function refreshEditorContext() {
    if (!mountedRef.current) return;
    void resource.reload();
    try {
      const [list, snapshot] = await Promise.all([api.notificationChannels(), readOptionalSnapshot()]);
      if (!mountedRef.current) return;
      const channels = list.items.map((item) => item.value);
      const existingNames = channels.map((c) => c.name);
      const existingSecrets = existingChannelSecretsOf(channels, snapshot);
      setEditor((cur) => (cur ? { ...cur, existingNames, existingSecrets } : cur));
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) onSessionLost();
    }
  }

  const isBusyFor = (kind: 'open' | 'test', id: string) => busy?.kind === kind && busy.id === id;

  return (
    <Stack>
      <Group justify="space-between" align="flex-end" wrap="wrap">
        <Text size="sm" c="dimmed">
          {t('notifications.channels.intro')}
        </Text>
        <Group gap="xs">
          {canManage && (
            <Button
              size="xs"
              loading={isBusyFor('open', 'new')}
              disabled={busy !== null && !isBusyFor('open', 'new')}
              onClick={() => void openCreate()}
            >
              {t('notifications.channels.add')}
            </Button>
          )}
          <Button size="xs" variant="default" loading={resource.loading} onClick={() => { setActionError(''); setTestNotice(''); void resource.reload(); }}>
            {t('notifications.refresh')}
          </Button>
        </Group>
      </Group>

      {testNotice && (
        <Alert color="blue" role="status" title={t('notifications.channels.testQueuedTitle')} withCloseButton closeButtonLabel={t('notifications.channels.testQueuedDismiss')} onClose={() => setTestNotice('')}>
          {testNotice}
        </Alert>
      )}

      {actionError && (
        <Alert color="red" role="alert" title={t('notifications.channels.actionFailed')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setActionError('')}>
          {actionError}
        </Alert>
      )}

      <Loaded resource={resource} what={t('notifications.channels.what')}>
        {(list) => {
          const sorted = [...list.items].sort((a, b) => a.value.name.localeCompare(b.value.name, undefined, { sensitivity: 'base' }));
          if (sorted.length === 0) {
            return (
              <Alert role="status" title={t('notifications.channels.none.title')}>
                {canManage
                  ? t('notifications.channels.none.manage')
                  : t('notifications.channels.none.text')}
              </Alert>
            );
          }

          return (
            <ScrollArea type="auto">
              <Table className="data-table" verticalSpacing="xs" withTableBorder>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>{t('notifications.channels.column.channel')}</Table.Th>
                    <Table.Th>{t('notifications.channels.column.kind')}</Table.Th>
                    <Table.Th>{t('notifications.channels.column.status')}</Table.Th>
                    <Table.Th>{t('notifications.channels.column.filter')}</Table.Th>
                    <Table.Th>{t('notifications.channels.column.secrets')}</Table.Th>
                    {canManage && <Table.Th><VisuallyHidden>{t('common.actions')}</VisuallyHidden></Table.Th>}
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {sorted.map((item) => {
                    const ch = item.value;
                    const enabled = ch.enabled ?? true;
                    const sev = severitySummary(ch.filter?.minSeverity);
                    const sources = ch.filter?.sources ?? [];
                    const secrets = channelSecretsOf(ch);
                    const hasUnresolved = secrets.some(({ view }) => Boolean(view.unresolved));
                    const targetSummary = channelTargetSummary(ch);
                    return (
                      <Table.Tr key={ch.id}>
                        <Table.Td data-label={t('notifications.channels.column.channel')}>
                          <Group gap="xs" wrap="wrap">
                            <Text fw={600}>{ch.name}</Text>
                            {hasUnresolved && <Badge size="xs" color="orange" variant="light">{t('notifications.channels.secret.unresolvedPrefix')}</Badge>}
                          </Group>
                          {ch.description && <Text size="sm" c="dimmed">{ch.description}</Text>}
                        </Table.Td>
                        <Table.Td data-label={t('notifications.channels.column.kind')} data-column="kind">
                          <Stack gap={2} align="flex-start">
                            <Badge size="sm" variant="default" className="plain-badge">{channelKindDisplay(ch.kind)}</Badge>
                            {targetSummary && <Text size="xs" c="dimmed" className="channel-target">{targetSummary}</Text>}
                          </Stack>
                        </Table.Td>
                        <Table.Td data-label={t('notifications.channels.column.status')}>
                          <Badge variant="dot" color={enabled ? 'green' : 'gray'}>{enabled ? t('notifications.channels.enabled') : t('notifications.channels.disabled')}</Badge>
                        </Table.Td>
                        <Table.Td data-label={t('notifications.channels.column.filter')}>
                          <Group gap="xs" wrap="wrap">
                            <Badge size="xs" className="plain-badge" color={severityColor[sev.severity]} variant={sev.severity === 'critical' ? 'filled' : 'light'}>
                              {sev.label}
                            </Badge>
                            {sources.length === 0 ? (
                              <Text size="sm" c="dimmed">{t('notifications.channels.allSources')}</Text>
                            ) : (
                              sources.map((src) => <Badge key={src} size="xs" variant="outline" className="plain-badge">{src}</Badge>)
                            )}
                          </Group>
                        </Table.Td>
                        <Table.Td data-label={t('notifications.channels.column.secrets')}>
                          {secrets.length === 0 ? (
                            <Text size="sm" c="dimmed">{t('notifications.channels.secrets.none')}</Text>
                          ) : (
                            <Stack gap={2}>
                              {secrets.map(({ label, view, optional }) => (
                                <Text key={`${label}:${view.secret}`} size={optional ? 'xs' : 'sm'} c={optional ? 'dimmed' : undefined}>
                                  {label}: {view.unresolved ? <Text span inherit className="error-text">{t('notifications.channels.secret.unresolved')}</Text> : view.isSet ? t('notifications.channels.secret.set') : t('notifications.channels.secret.missing')}
                                </Text>
                              ))}
                            </Stack>
                          )}
                        </Table.Td>
                        {canManage && (
                          <Table.Td>
                            <Group gap="xs" wrap="nowrap">
                              <Button
                                size="xs"
                                variant="default"
                                loading={isBusyFor('test', ch.id)}
                                disabled={busy !== null && !isBusyFor('test', ch.id)}
                                aria-label={t('notifications.channels.testLabel', { name: ch.name })}
                                onClick={() => void sendTest(ch)}
                              >
                                {t('notifications.test.send')}
                              </Button>
                              <Button
                                size="xs"
                                variant="default"
                                loading={isBusyFor('open', ch.id)}
                                disabled={busy !== null && !isBusyFor('open', ch.id)}
                                aria-label={t('common.editItem', { name: ch.name })}
                                onClick={() => void openEdit(ch.id)}
                              >
                                {t('common.edit')}
                              </Button>
                              <Button
                                size="xs"
                                variant="light"
                                color="red"
                                disabled={busy !== null}
                                aria-label={t('common.deleteItem', { name: ch.name })}
                                onClick={() => {
                                  if (busyRef.current || deletingRef.current) return;
                                  setActionError('');
                                  setTestNotice('');
                                  setDeleting(item);
                                }}
                              >
                                {t('common.delete')}
                              </Button>
                            </Group>
                          </Table.Td>
                        )}
                      </Table.Tr>
                    );
                  })}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          );
        }}
      </Loaded>

      {editor && (
        <NotificationChannelEditor
          key={editor.saved ? `${editor.saved.value.id}:${editor.saved.version}` : 'new'}
          saved={editor.saved}
          existingNames={editor.existingNames}
          existingSecrets={editor.existingSecrets}
          sharedHoldersBySecret={editor.sharedHoldersBySecret}
          onSave={saveChannel}
          onClose={() => setEditor(null)}
          onRefresh={() => { void refreshEditorContext(); }}
          onSessionLost={onSessionLost}
        />
      )}

      <Modal
        opened={deleting !== null}
        onClose={() => { if (!deletingRef.current) setDeleting(null); }}
        closeOnClickOutside={!deletingBusy}
        closeOnEscape={!deletingBusy}
        closeButtonProps={{ 'aria-label': t('common.close'), disabled: deletingBusy }}
        lockScroll={false}
        title={t('notifications.channels.delete.title')}
      >
        <Stack>
          <Text size="sm">
            {t('notifications.channels.delete.before')}{' '}<Text span fw={600}>{deleting?.value.name}</Text>{t('notifications.channels.delete.after')}
          </Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={deletingBusy} onClick={() => { if (!deletingRef.current) setDeleting(null); }}>{t('common.cancel')}</Button>
            <Button color="red" loading={deletingBusy} onClick={() => void confirmDelete()}>{t('notifications.channels.delete.confirm')}</Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
