// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Group,
  Loader,
  Modal,
  NumberInput,
  PasswordInput,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  VisuallyHidden,
} from '@mantine/core';
import { use, useEffect, useRef, useState, type FormEvent } from 'react';
import { engineText, t } from '../../i18n';
import { formatTimestamp, useTimeZone } from '../../timezone';
import { api, type TargetConfig } from '../api';
import { DriverBadge } from '../components/Badges';
import { PartNotice } from '../components/Reading';
import { FailedReadsContext, useUnread } from '../reading';
import { CardHeader } from '../components/ui';
import {
  driverForms,
  driverValues,
  mustReplaceSecrets,
  pollSecondsRange,
  targetDraft,
  targetErrors,
  targetWrite,
  visibleFields,
  localTarget,
  type TargetDraft,
  type TargetField,
} from '../targets';

const nameOf = (target: TargetConfig) => target.name || target.id;
const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error));

interface Props {
  /** Null before they are read. */
  targets: TargetConfig[] | null;
  canWrite: boolean;
  onChanged(): void;
}

export function TargetsPanel({ targets, canWrite, onChanged }: Props) {
  const { failed } = use(FailedReadsContext);
  // The engine has not read which ones are saved.
  const unknown = useUnread().some((u) => u.id === '');
  const [editing, setEditing] = useState<{ saved?: TargetConfig } | null>(null);
  const [removing, setRemoving] = useState<TargetConfig | null>(null);
  const devices = (targets ?? []).filter((target) => target.id !== localTarget);

  return (
    <Card withBorder radius="md" p={0}>
      <CardHeader>
        <div>
          <Title order={3} size="h4">{t('netplane.targets.title')}</Title>
          <Text size="sm" c="dimmed">{t('netplane.targets.description')}</Text>
        </div>
        {canWrite && targets && <Button size="xs" onClick={() => setEditing({})}>{t('netplane.targets.add')}</Button>}
      </CardHeader>
      <PartNotice parts={['targets']} />
      {!targets ? !failed.targets && <Loader m="md" size="sm" aria-label={t('netplane.targets.loading')} /> : devices.length === 0 ? (
        <Text size="sm" c="dimmed" p="md">{t(unknown ? 'netplane.reading.stillReading' : 'netplane.targets.empty')}</Text>
      ) : (
        <Table.ScrollContainer minWidth={760} type="native">
          <Table className="np-data-table">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t('common.name')}</Table.Th>
                <Table.Th>{t('netplane.targets.field.driver')}</Table.Th>
                <Table.Th>{t('netplane.targets.field.endpoint')}</Table.Th>
                <Table.Th>{t('netplane.targets.column.status')}</Table.Th>
                {canWrite && <Table.Th><VisuallyHidden>{t('common.actions')}</VisuallyHidden></Table.Th>}
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {devices.map((target) => (
                <Table.Tr key={target.id}>
                  <Table.Td fw={700}>{nameOf(target)}</Table.Td>
                  <Table.Td><DriverBadge driver={target.driver} /></Table.Td>
                  <Table.Td ff="monospace" fz="xs">{target.endpoint}</Table.Td>
                  <Table.Td><TargetState target={target} /></Table.Td>
                  {canWrite && (
                    <Table.Td>
                      <Group gap="xs" wrap="nowrap" justify="flex-end">
                        <Button size="xs" variant="default" aria-label={t('common.editItem', { name: nameOf(target) })} onClick={() => setEditing({ saved: target })}>{t('common.edit')}</Button>
                        <Button size="xs" variant="light" color="red" aria-label={t('common.removeItem', { label: nameOf(target) })} onClick={() => setRemoving(target)}>{t('common.remove')}</Button>
                      </Group>
                    </Table.Td>
                  )}
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
      {editing && <TargetDialog saved={editing.saved} onClose={() => setEditing(null)} onSaved={onChanged} />}
      {removing && <RemoveDialog target={removing} onClose={() => setRemoving(null)} onRemoved={onChanged} />}
    </Card>
  );
}

function TargetState({ target: { enabled, status } }: { target: TargetConfig }) {
  const timeZone = useTimeZone();
  if (!enabled) return <Badge size="xs" variant="dot" color="gray">{t('common.disabled')}</Badge>;
  if (!status) return <Badge size="xs" variant="dot" color="gray">{t('netplane.targets.state.waiting')}</Badge>;
  const { last_attempt: at, last_error: error } = status;
  return (
    <Stack gap={2} align="flex-start">
      <Badge size="xs" variant="dot" color={error ? 'red' : 'green'}>{t(error ? 'netplane.targets.state.failed' : 'netplane.targets.state.polled')}</Badge>
      {at && <Text size="xs" c="dimmed">{formatTimestamp(at, timeZone)}</Text>}
      {error && <Text size="xs" style={{ overflowWrap: 'anywhere' }}>{engineText(error)}</Text>}
    </Stack>
  );
}

function TargetDialog({ saved, onClose, onSaved }: { saved?: TargetConfig; onClose(): void; onSaved(): void }) {
  const [draft, setDraft] = useState(() => targetDraft(saved));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const form = useRef<HTMLFormElement>(null);

  // The first refused field takes the focus.
  useEffect(() => {
    if (Object.keys(errors).length > 0) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [errors]);

  const patch = (update: Partial<TargetDraft>) => setDraft((current) => ({ ...current, ...update }));
  const mustReplace = mustReplaceSecrets(draft, saved);
  const fields = visibleFields(draft, saved);
  const drivers = Object.entries(driverForms).map(([value, { name }]) => ({ value, label: name }));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setFailure('');
    const refused = targetErrors(draft, saved);
    setErrors(refused);
    if (Object.keys(refused).length > 0) return;
    setBusy(true);
    try {
      await api.saveTarget(targetWrite(draft, saved));
      onClose();
    } catch (error) {
      setFailure(errorText(error));
      setBusy(false);
    } finally {
      onSaved(); // after a failure too: the change may have been made though its answer was lost
    }
  }

  return (
    <Modal opened onClose={onClose} closeOnClickOutside={false} closeOnEscape={!busy} withCloseButton={!busy} closeButtonProps={{ 'aria-label': t('common.close') }}
      title={saved ? t('netplane.targets.editTitle', { name: nameOf(saved) }) : t('netplane.targets.add')} centered size="lg">
      <form ref={form} onSubmit={(event) => void submit(event)} noValidate>
        <Stack>
          {failure && <Alert color="red" role="alert">{failure}</Alert>}
          <TextInput data-autofocus required maxLength={128} label={t('common.name')} disabled={busy} error={errors.name} value={draft.name} onChange={(event) => patch({ name: event.currentTarget.value })} />
          <Select required label={t('netplane.targets.field.driver')} description={t('netplane.targets.field.driver.description')} allowDeselect={false} disabled={busy} error={errors.driver}
            data={drivers} value={draft.driver || null}
            onChange={(driver) => { setErrors({}); if (driver) patch({ driver, values: driverValues(driver, driver === saved?.driver ? saved.settings : undefined) }); }} />
          {draft.driver in driverForms && (
            <>
              <TextInput required label={t('netplane.targets.field.endpoint')} description={t(draft.driver === 'snmp' ? 'netplane.targets.field.endpoint.host' : 'netplane.targets.field.endpoint.url')}
                placeholder={driverForms[draft.driver].endpointPlaceholder} disabled={busy} error={errors.endpoint} value={draft.endpoint} onChange={(event) => patch({ endpoint: event.currentTarget.value })} />
              {saved && !mustReplace && (
                <Checkbox label={t('netplane.targets.replaceSecrets')} description={t('netplane.targets.replaceSecrets.description')} disabled={busy} checked={draft.replaceSecrets} onChange={(event) => patch({ replaceSecrets: event.currentTarget.checked })} />
              )}
              {saved && mustReplace && fields.some((field) => field.secret) && <Text size="sm">{t('netplane.targets.secretsNeeded')}</Text>}
              {fields.map((field) => (
                <TargetInput key={field.key} field={field} value={draft.values[field.key]} disabled={busy} error={errors[field.key]}
                  onChange={(value) => setDraft((current) => ({ ...current, values: { ...current.values, [field.key]: value } }))} />
              ))}
              <NumberInput required label={t('netplane.targets.field.pollInterval')} min={pollSecondsRange.minimum} max={pollSecondsRange.maximum} clampBehavior="none" allowNegative={false} disabled={busy} error={errors.pollSeconds}
                value={draft.pollSeconds} onChange={(value) => patch({ pollSeconds: String(value) })} />
              <Switch label={t('common.enabled')} description={t('netplane.targets.field.enabled.description')} disabled={busy} checked={draft.enabled} onChange={(event) => patch({ enabled: event.currentTarget.checked })} />
            </>
          )}
          <Group justify="flex-end">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{t('common.save')}</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function TargetInput({ field, value, disabled, error, onChange }: { field: TargetField; value: string | boolean; disabled: boolean; error?: string; onChange(value: string | boolean): void }) {
  const { label, description, required, options } = field;
  if (typeof value === 'boolean') {
    return <Switch label={label} description={description} disabled={disabled} error={error} aria-invalid={Boolean(error) || undefined} checked={value} onChange={(event) => onChange(event.currentTarget.checked)} />;
  }
  if (options) {
    // A spelling the engine also takes, saved through the API (SHA1, AES128), stays a choice.
    const data = options.some((option) => option.value === value) ? options : [...options, { value, label: value }];
    return <Select label={label} description={description} allowDeselect={false} disabled={disabled} data={data} value={value} onChange={(next) => onChange(next ?? '')} />;
  }
  const props = { label, description, required, disabled, error, 'aria-invalid': Boolean(error) || undefined, value, onChange: (event: { currentTarget: { value: string } }) => onChange(event.currentTarget.value) };
  return field.masked
    ? <PasswordInput {...props} autoComplete="new-password" visibilityToggleFocusable visibilityToggleButtonProps={{ 'aria-label': t('netplane.targets.showSecret', { label }) }} />
    : <TextInput {...props} autoComplete="off" />;
}

function RemoveDialog({ target, onClose, onRemoved }: { target: TargetConfig; onClose(): void; onRemoved(): void }) {
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);

  async function remove() {
    setBusy(true);
    setFailure('');
    try {
      await api.deleteTarget(target);
      onClose();
    } catch (error) {
      setFailure(errorText(error));
      setBusy(false);
    } finally {
      onRemoved(); // as after a save
    }
  }

  return (
    <Modal opened onClose={onClose} closeOnClickOutside={!busy} closeOnEscape={!busy} withCloseButton={!busy} closeButtonProps={{ 'aria-label': t('common.close') }} title={t('netplane.targets.removeTitle', { name: nameOf(target) })} centered>
      <Stack>
        {failure && <Alert color="red" role="alert">{failure}</Alert>}
        <Text size="sm">{t('netplane.targets.removeText')}</Text>
        <Group justify="flex-end">
          <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
          <Button color="red" loading={busy} onClick={() => void remove()}>{t('common.remove')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
